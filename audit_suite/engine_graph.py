# -*- coding: utf-8 -*-
"""引擎 B:压缩覆盖图(RLE 区间段 + 二分定位)。

与 engine_naive 独立实现:不逐条保存槽位轨迹,而是把连续同构的槽位压成
区间段 (start_time, end_time_exclusive, fact),查询时用 bisect 定位。
两套引擎对外暴露完全相同的查询 API 与裁决结构,便于在十万条规模上对照。

fact 是 *可合并* 的槽位事实(不含每槽唯一的时刻/编号,保证 RLE 能压段):
  (kind, visible_categories, late_flag)
  kind ∈ STOPPED|FILTERED|LOSS_OPEN|DUP_ONLY|PRIMARY|LOSS_FILLED
精确收包时刻 recv 存放在旁路表 _recv[(sid, seq)],过滤生效边界判定时按编号取回,
因此压段不丢失任何语义。类别级状态在组合阶段由 fact + 过滤规则现场推导,
与 naive 的推导规则一致。
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .model import (
    AuditInput, EventClass, Sensor,
    expected_slots, is_filtered,
    NO_EVENT, EVENT_PRESENT, STOPPED, FILTERED, LOSS_OPEN, LOSS_FILLED, DUP_ONLY,
    PROVABLE_STATES,
)


@dataclass(frozen=True)
class Segment:
    start: int
    end: int                       # 半开
    fact: Tuple[object, ...]       # (kind, visible_tuple, recv, dup_count, missing)
    first_seq: int
    last_seq: int


@dataclass(frozen=True)
class GraphClassRow:
    cid: str
    category: str
    time: int
    state: str
    explain: str
    provable: bool
    member_states: Tuple[Tuple[str, int, str], ...]
    missing_seqs: Tuple[Tuple[str, int], ...]


class GraphEngine:
    name = "graph"

    def __init__(self, ai: AuditInput):
        self.ai = ai
        self._pk: Dict[Tuple[str, int], list] = {}
        for p in ai.packets:
            self._pk.setdefault((p.sid, p.seq), []).append(p)
        self._drop = {(d.sid, d.seq): d for d in ai.filter_drops}
        # 每传感器:段列表 + 时间索引 + (时间->编号) 映射
        self.segments: Dict[str, List[Segment]] = {}
        self._starts: Dict[str, List[int]] = {}
        self._time_seq: Dict[str, Dict[int, int]] = {}
        # 旁路表:精确收包时刻(不参与 RLE 等价判定)
        self._recv: Dict[Tuple[str, int], Optional[int]] = {}
        self.timeline_rows: Dict[str, List[GraphClassRow]] = {}
        for sensor in ai.sensors:
            self._build_sensor_graph(sensor)
        for ec in ai.event_classes:
            self._build_class(ec)

    # ------------------------------------------------------------------
    # 第一步:逐传感器把槽位事实压缩为 RLE 段
    # ------------------------------------------------------------------
    def _build_sensor_graph(self, sensor: Sensor) -> None:
        slots = expected_slots(sensor, self.ai.horizon)
        tick = sensor.period
        segs: List[Segment] = []
        # 可变运行缓冲:同构且时间相邻的槽位持续延展,事实变化时落段重开
        run_start = run_end = -1
        run_fact: Optional[Tuple[object, ...]] = None
        run_first_seq = run_last_seq = -1
        for t, seq in slots:
            fact = self._slot_fact(sensor, t, seq)
            if run_fact is not None and fact == run_fact and run_end == t:
                run_end = t + tick
                run_last_seq = seq
            else:
                if run_fact is not None:
                    segs.append(Segment(run_start, run_end, run_fact,
                                        run_first_seq, run_last_seq))
                run_start, run_end = t, t + tick
                run_fact, run_first_seq, run_last_seq = fact, seq, seq
        if run_fact is not None:
            segs.append(Segment(run_start, run_end, run_fact,
                                run_first_seq, run_last_seq))
        self.segments[sensor.sid] = segs
        self._starts[sensor.sid] = [s.start for s in segs]
        self._time_seq[sensor.sid] = {t: seq for t, seq in slots}

    def _slot_fact(self, sensor: Sensor, t: int, seq: int) -> Tuple[object, ...]:
        """返回可合并事实 (kind, visible_categories, late);精确 recv 入旁路表。"""
        key = (sensor.sid, seq)
        packets = sorted(self._pk.get(key, []), key=lambda p: p.recv)
        primaries = [p for p in packets if not p.duplicate]

        if not primaries:
            drop = self._drop.get(key)
            if drop is not None:
                self._recv[key] = None
                return ("FILTERED", (), False)
            if any(o.buffer_id == sensor.buffer_id and o.start <= t < o.end
                   for o in self.ai.buffer_outages):
                self._recv[key] = None
                return ("LOSS_OPEN", (), False)
            if packets:
                self._recv[key] = packets[0].recv
                return ("DUP_ONLY", (), False)
            self._recv[key] = None
            return ("LOSS_OPEN", (), False)

        first = min(primaries, key=lambda p: p.recv)
        self._recv[key] = first.recv
        visible = tuple(c for c in first.categories
                        if not is_filtered(sensor, c, first.recv))
        late = first.recv > t
        kind = "LOSS_FILLED" if late else "PRIMARY"
        return (kind, visible, late)

    def _fact_at(self, sid: str, t: int) -> Optional[Tuple[object, ...]]:
        starts = self._starts.get(sid)
        if not starts:
            return None
        i = bisect_right(starts, t) - 1
        if i < 0:
            return None
        seg = self.segments[sid][i]
        if seg.start <= t < seg.end:
            return seg.fact
        return None

    def _seq_at(self, sid: str, t: int) -> Optional[int]:
        return self._time_seq[sid].get(t)

    # ------------------------------------------------------------------
    # 第二步:类别时间线(同样的合取/择一规则,基于段查询而非逐条轨迹)
    # ------------------------------------------------------------------
    def _category_state(self, sensor: Sensor, fact: Tuple[object, ...],
                        category: str, t: int, seq: int) -> str:
        kind, visible, _late = fact
        if kind in ("FILTERED", "LOSS_OPEN", "DUP_ONLY", "STOPPED"):
            return {"FILTERED": FILTERED, "LOSS_OPEN": LOSS_OPEN,
                    "DUP_ONLY": DUP_ONLY, "STOPPED": STOPPED}[kind]
        recv = self._recv.get((sensor.sid, seq), t)
        if is_filtered(sensor, category, recv if recv is not None else t):
            return FILTERED
        if category in visible:
            return EVENT_PRESENT
        return LOSS_FILLED if kind == "LOSS_FILLED" else NO_EVENT

    def _build_class(self, ec: EventClass) -> None:
        members = [self.ai.sensor(s) for s in ec.sensors]
        times = sorted({t for s in members for t in self._time_seq[s.sid]})
        rows: List[GraphClassRow] = []
        for t in times:
            member_states: List[Tuple[str, int, str]] = []
            missing: List[Tuple[str, int]] = []
            for s in members:
                seq = self._seq_at(s.sid, t)
                if seq is None:
                    member_states.append((s.sid, -1, STOPPED))
                    continue
                fact = self._fact_at(s.sid, t)
                st = self._category_state(s, fact, ec.category, t, seq)
                member_states.append((s.sid, seq, st))
                if st not in PROVABLE_STATES:
                    missing.append((s.sid, seq))
            rows.append(self._combine(ec, t, member_states, missing))
        self.timeline_rows[ec.cid] = rows

    def _combine(self, ec: EventClass, t: int,
                 member_states: List[Tuple[str, int, str]],
                 missing: List[Tuple[str, int]]) -> GraphClassRow:
        if ec.mode == "ALL":
            blocked = [m for m in member_states if m[2] not in PROVABLE_STATES]
            if blocked:
                return GraphClassRow(ec.cid, ec.category, t, blocked[0][2],
                                     "合取约束被阻断:" + ";".join(
                                         f"{sid}#seq{seq}={st}" for sid, seq, st in blocked),
                                     False, tuple(member_states), tuple(missing))
        else:
            prov = [m for m in member_states if m[2] in PROVABLE_STATES]
            if not prov:
                return GraphClassRow(ec.cid, ec.category, t, member_states[0][2],
                                     "择一约束无任何可证通道:" + ";".join(
                                         f"{sid}#seq{seq}={st}" for sid, seq, st in member_states),
                                     False, tuple(member_states), tuple(missing))
        if any(st == EVENT_PRESENT for _, _, st in member_states):
            return GraphClassRow(ec.cid, ec.category, t, EVENT_PRESENT,
                                 "可证周期内至少一个通道观察到该类别", True,
                                 tuple(member_states), ())
        filled = [f"{sid}#seq{seq}" for sid, seq, st in member_states if st == LOSS_FILLED]
        tail = f"(其中补报槽位:{','.join(filled)})" if filled else ""
        return GraphClassRow(ec.cid, ec.category, t, NO_EVENT,
                             "全部必需通道可证且未见该类别" + tail, True,
                             tuple(member_states), ())

    # ------------------------------------------------------------------
    # 查询 API(与 NaiveEngine 同构;键为约束 cid)
    # ------------------------------------------------------------------
    def timeline(self, cid: str) -> List[GraphClassRow]:
        return self.timeline_rows[cid]

    def first_unprovable(self, cid: str) -> Optional[GraphClassRow]:
        for tr in self.timeline_rows[cid]:
            if not tr.provable:
                return tr
        return None

    def _tick_of(self, cid: str) -> int:
        ec = next(e for e in self.ai.event_classes if e.cid == cid)
        return min(self.ai.sensor(s).period for s in ec.sensors)

    def provable_runs(self, cid: str) -> List[Tuple[int, int, int]]:
        """半开区间可证连续段:末端取段后首个周期时刻,而非末槽位时刻。"""
        rows = self.timeline_rows[cid]
        runs: List[Tuple[int, int, int]] = []
        i = 0
        while i < len(rows):
            if not rows[i].provable:
                i += 1
                continue
            start = rows[i].time
            j = i
            while j + 1 < len(rows) and rows[j + 1].provable:
                j += 1
            n = j - i + 1
            end_excl = (rows[j + 1].time if j + 1 < len(rows)
                        else rows[j].time + self._tick_of(cid))
            runs.append((start, end_excl, n))
            i = j + 1
        return runs

    def _earliest_min_window(self, ec: EventClass) -> Optional[Dict[str, int]]:
        rows = self.timeline_rows[ec.cid]
        run: List[int] = []
        for idx, tr in enumerate(rows):
            if tr.provable:
                run.append(tr.time)
                if len(run) == ec.required_span:
                    end_excl = (rows[idx + 1].time if idx + 1 < len(rows)
                                else tr.time + self._tick_of(ec.cid))
                    return {"start": run[0], "end_exclusive": end_excl,
                            "slots": ec.required_span}
            else:
                run = []
        return None

    def min_provable_window(self, ec: EventClass) -> Dict[str, object]:
        runs = self.provable_runs(ec.cid)
        first_bad = self.first_unprovable(ec.cid)
        earliest_min = self._earliest_min_window(ec)
        qualifying = [r for r in runs if r[2] >= ec.required_span]
        shortest_run = None
        if qualifying:
            a, b, n = min(qualifying, key=lambda r: r[2])
            shortest_run = {"start": a, "end_exclusive": b, "slots": n,
                            "theoretical_min_slots": ec.required_span}
        return {
            "cid": ec.cid,
            "category": ec.category,
            "mode": ec.mode,
            "required_span": ec.required_span,
            "theoretical_min_window_slots": ec.required_span,
            "earliest_min_window": earliest_min,
            "shortest_qualifying_run": shortest_run,
            "first_unprovable": None if first_bad is None else {
                "time": first_bad.time,
                "state": first_bad.state,
                "explain": first_bad.explain,
                "missing_seqs": list(first_bad.missing_seqs),
            },
            "provable_runs": [{"start": a, "end_exclusive": b, "slots": n}
                              for a, b, n in runs],
        }

    def verdict_in_window(self, cid: str, start: int, end: int) -> Dict[str, object]:
        rows = [tr for tr in self.timeline_rows[cid] if start <= tr.time < end]
        if not rows:
            return {"cid": cid, "window": [start, end], "verdict": "EMPTY",
                    "provable": False, "states": {}}
        states: Dict[str, int] = {}
        for tr in rows:
            states[tr.state] = states.get(tr.state, 0) + 1
        if all(tr.provable for tr in rows):
            verdict = "EVENT_PRESENT" if any(tr.state == EVENT_PRESENT for tr in rows) \
                else "NO_EVENT_PROVABLE"
        else:
            verdict = "CANNOT_CONCLUDE"
        return {"cid": cid, "window": [start, end], "verdict": verdict,
                "provable": all(tr.provable for tr in rows), "states": states}

    def shortest_counterexample(self, ec: EventClass) -> Optional[Dict[str, object]]:
        bad = self.first_unprovable(ec.cid)
        if bad is None:
            return None
        prefix = sum(1 for tr in self.timeline_rows[ec.cid]
                     if tr.time < bad.time and tr.provable)
        return {
            "cid": ec.cid,
            "category": ec.category,
            "mode": ec.mode,
            "first_bad_time": bad.time,
            "provable_prefix_slots": prefix,
            "counterexample_window": [bad.time, bad.time + 1],
            "state": bad.state,
            "explain": bad.explain,
            "missing_seqs": list(bad.missing_seqs),
            "member_states": list(bad.member_states),
        }

    # 压缩度量
    def compression_stats(self) -> Dict[str, Dict[str, int]]:
        out: Dict[str, Dict[str, int]] = {}
        for sid, segs in self.segments.items():
            total_slots = sum(s.last_seq - s.first_seq + 1 for s in segs)
            out[sid] = {"segments": len(segs), "slots": total_slots,
                        "compression_ratio": round(total_slots / max(1, len(segs)), 3)}
        return out
