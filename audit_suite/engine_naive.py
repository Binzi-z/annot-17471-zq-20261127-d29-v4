# -*- coding: utf-8 -*-
"""引擎 A:原始逐条检查(naive)。

对每个传感器的每个期望槽位/编号逐一对照收包日志、过滤丢弃日志与缓冲中断,
再按事件类别的合取(ALL)/择一(ANY)约束聚合成类别时间线。
本引擎保留 *逐条轨迹* (slot_trace / class_trace),独立验证器据此逐条还原。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .model import (
    AuditInput, EventClass, Sensor,
    expected_slots, is_filtered,
    NO_EVENT, EVENT_PRESENT, STOPPED, FILTERED, LOSS_OPEN, LOSS_FILLED, DUP_ONLY,
    PROVABLE_STATES,
)


@dataclass(frozen=True)
class SlotTrace:
    sid: str
    seq: int
    slot_time: int
    on_shift: bool
    state: str
    explain: str
    duplicate_count: int
    recv: Optional[int]
    late: bool
    visible_categories: Tuple[str, ...]
    missing: bool                 # 该编号是否最终缺失(无独立首帧)


@dataclass(frozen=True)
class ClassTrace:
    cid: str
    category: str
    time: int
    state: str
    explain: str
    provable: bool
    # 合取模式下各通道的槽位状态;择一模式下记录所有可证/阻断通道
    member_states: Tuple[Tuple[str, int, str], ...]
    missing_seqs: Tuple[Tuple[str, int], ...]


def _on_shift(sensor: Sensor, t: int) -> bool:
    return any(sh.contains(t) for sh in sensor.shifts)


def _buffer_in_outage(ai: AuditInput, sensor: Sensor, t: int) -> bool:
    return any(o.buffer_id == sensor.buffer_id and o.start <= t < o.end
               for o in ai.buffer_outages)


class NaiveEngine:
    name = "naive"

    def __init__(self, ai: AuditInput):
        self.ai = ai
        # 收包索引:(sid, seq) -> [Packet]
        self._pk: Dict[Tuple[str, int], list] = {}
        for p in ai.packets:
            self._pk.setdefault((p.sid, p.seq), []).append(p)
        self._drop = {(d.sid, d.seq): d for d in ai.filter_drops}
        self.slot_trace: Dict[str, List[SlotTrace]] = {}
        self.class_trace: Dict[str, List[ClassTrace]] = {}
        self._build_slot_traces()
        self._build_class_timelines()

    # ------------------------------------------------------------------
    # 第一步:逐传感器、逐期望槽位判定
    # ------------------------------------------------------------------
    def _build_slot_traces(self) -> None:
        for sensor in self.ai.sensors:
            rows: List[SlotTrace] = []
            slots = expected_slots(sensor, self.ai.horizon)
            for t, seq in slots:
                rows.append(self._judge_slot(sensor, t, seq))
            self.slot_trace[sensor.sid] = rows

    def _judge_slot(self, sensor: Sensor, t: int, seq: int) -> SlotTrace:
        key = (sensor.sid, seq)
        packets = sorted(self._pk.get(key, []), key=lambda p: p.recv)
        on_shift = _on_shift(sensor, t)
        dup_cnt = sum(1 for p in packets if p.duplicate)

        # 班表外的期望槽位(理论上 expected_slots 不会产生,这里做防御性判定)
        if not on_shift:
            return SlotTrace(sensor.sid, seq, t, False, STOPPED,
                             "槽位不在任何班表半开区间内,停采",
                             dup_cnt, None, False, (), True)

        primaries = [p for p in packets if not p.duplicate]

        if not primaries:
            # 无独立首帧:区分 过滤 / 缓冲中断 / 仅重复 / 纯丢包
            drop = self._drop.get(key)
            if drop is not None:
                return SlotTrace(sensor.sid, seq, t, True, FILTERED,
                                 f"帧类别 {list(drop.categories)} 全部被过滤,丢弃日志在 t={drop.dropped_at}",
                                 dup_cnt, None, False, (), True)
            if _buffer_in_outage(self.ai, sensor, t):
                return SlotTrace(sensor.sid, seq, t, True, LOSS_OPEN,
                                 f"共享缓冲 {sensor.buffer_id} 在该周期中断,帧未上行且未补报",
                                 dup_cnt, None, False, (), True)
            if packets and all(p.duplicate for p in packets):
                return SlotTrace(sensor.sid, seq, t, True, DUP_ONLY,
                                 f"编号 {seq} 仅收到 {dup_cnt} 条重复帧,无独立首帧",
                                 dup_cnt, packets[0].recv, False, (), True)
            return SlotTrace(sensor.sid, seq, t, True, LOSS_OPEN,
                             f"编号 {seq} 无任何收包,丢包且复核时点未补",
                             dup_cnt, None, False, (), True)

        # 有独立首帧:取最早首帧,迟到即"丢包后补报"
        first = min(primaries, key=lambda p: p.recv)
        late = first.recv > t
        visible = tuple(c for c in first.categories
                        if not is_filtered(sensor, c, first.recv))
        base = LOSS_FILLED if late else None

        # 针对该传感器涉及的每个类别分别落状态(此处先产出与类别无关的可见集合,
        # 类别级判定在 class 时间线里完成;trace 行记录原始帧事实)。
        explain = (f"独立首帧 recv={first.recv}" +
                   ("(迟到补报)" if late else "(准时)") +
                   (f",重复帧 {dup_cnt} 条" if dup_cnt else "") +
                   f",过滤后可见类别 {list(visible)}")
        return SlotTrace(sensor.sid, seq, t, True,
                         "PRIMARY" if base is None else LOSS_FILLED,
                         explain, dup_cnt, first.recv, late, visible, False)

    # ------------------------------------------------------------------
    # 第二步:类别时间线(合取 ALL / 择一 ANY),同一采样周期对齐
    # ------------------------------------------------------------------
    def _slot_lookup(self) -> Dict[Tuple[str, int], SlotTrace]:
        idx: Dict[Tuple[str, int], SlotTrace] = {}
        for sid, rows in self.slot_trace.items():
            for r in rows:
                idx[(sid, r.seq)] = r
        return idx

    def _state_for_category(self, sensor: Sensor, tr: SlotTrace, category: str) -> str:
        if tr.state in (STOPPED, FILTERED, LOSS_OPEN, DUP_ONLY):
            return tr.state
        # 有首帧(PRIMARY / LOSS_FILLED):按过滤后可见类别判定
        if is_filtered(sensor, category, tr.recv if tr.recv is not None else tr.slot_time):
            return FILTERED
        present = category in tr.visible_categories
        if present:
            return EVENT_PRESENT
        return LOSS_FILLED if tr.state == LOSS_FILLED else NO_EVENT

    def _build_class_timelines(self) -> None:
        idx = self._slot_lookup()
        for ec in self.ai.event_classes:
            members = [self.ai.sensor(s) for s in ec.sensors]
            # 同一采样周期:用各传感器槽位时间的并集对齐(同周期同相位时一一对应)
            times = sorted({r.slot_time for s in members
                            for r in self.slot_trace[s.sid]})
            seq_at_time = {s.sid: {r.slot_time: r.seq for r in self.slot_trace[s.sid]}
                           for s in members}
            timeline: List[ClassTrace] = []
            for t in times:
                member_states: List[Tuple[str, int, str]] = []
                missing: List[Tuple[str, int]] = []
                for s in members:
                    seq = seq_at_time[s.sid].get(t)
                    if seq is None:
                        # 该传感器此周期无期望槽位 -> 班表外停采
                        member_states.append((s.sid, -1, STOPPED))
                        continue
                    tr = idx[(s.sid, seq)]
                    st = self._state_for_category(s, tr, ec.category)
                    member_states.append((s.sid, seq, st))
                    if st not in PROVABLE_STATES:
                        missing.append((s.sid, seq))
                timeline.append(self._combine(ec, t, member_states, missing))
            self.class_trace[ec.cid] = timeline

    def _combine(self, ec: EventClass, t: int,
                 member_states: List[Tuple[str, int, str]],
                 missing: List[Tuple[str, int]]) -> ClassTrace:
        if ec.mode == "ALL":
            blocked = [(sid, seq, st) for sid, seq, st in member_states
                       if st not in PROVABLE_STATES]
            if blocked:
                state = blocked[0][2]
                explain = "合取约束被阻断:" + ";".join(
                    f"{sid}#seq{seq}={st}" for sid, seq, st in blocked)
                return ClassTrace(ec.cid, ec.category, t, state, explain, False,
                                  tuple(member_states), tuple(missing))
        else:  # ANY:任一可证即补齐
            prov = [(sid, seq, st) for sid, seq, st in member_states
                    if st in PROVABLE_STATES]
            if not prov:
                explain = "择一约束无任何可证通道:" + ";".join(
                    f"{sid}#seq{seq}={st}" for sid, seq, st in member_states)
                return ClassTrace(ec.cid, ec.category, t, member_states[0][2], explain,
                                  False, tuple(member_states), tuple(missing))
        # 可证:任一可证成员出现 EVENT_PRESENT 即在场,否则可证未发现
        any_present = any(st == EVENT_PRESENT for _, _, st in member_states)
        if any_present:
            return ClassTrace(ec.cid, ec.category, t, EVENT_PRESENT,
                              "可证周期内至少一个通道观察到该类别", True,
                              tuple(member_states), ())
        filled = [f"{sid}#seq{seq}" for sid, seq, st in member_states
                  if st == LOSS_FILLED]
        tail = f"(其中补报槽位:{','.join(filled)})" if filled else ""
        return ClassTrace(ec.cid, ec.category, t, NO_EVENT,
                          "全部必需通道可证且未见该类别" + tail, True,
                          tuple(member_states), ())

    # ------------------------------------------------------------------
    # 查询 API(与 GraphEngine 完全一致;键为约束 cid)
    # ------------------------------------------------------------------
    def timeline(self, cid: str) -> List[ClassTrace]:
        return self.class_trace[cid]

    def first_unprovable(self, cid: str) -> Optional[ClassTrace]:
        for tr in self.timeline(cid):
            if not tr.provable:
                return tr
        return None

    def provable_runs(self, cid: str) -> List[Tuple[int, int, int]]:
        """返回 [(start_time, end_time_exclusive, length_in_slots), ...] 的可证连续段。

        end_time_exclusive 取该段之后第一个周期时刻(下一时间线行或末槽位 + 周期),
        严格遵循半开区间语义,而非最后一个槽位时刻。
        """
        rows = self.timeline(cid)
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
            if j + 1 < len(rows):
                end_excl = rows[j + 1].time
            else:
                end_excl = rows[j].time + self._tick_of(cid)
            runs.append((start, end_excl, n))
            i = j + 1
        return runs

    def _tick_of(self, cid: str) -> int:
        ec = next(e for e in self.ai.event_classes if e.cid == cid)
        return min(self.ai.sensor(s).period for s in ec.sensors)

    def _earliest_min_window(self, ec: EventClass) -> Optional[Dict[str, int]]:
        """沿时间线找最早的、恰好 required_span 个连续可证槽位的子窗口。"""
        rows = self.timeline(ec.cid)
        run: List[int] = []
        for tr in rows:
            if tr.provable:
                run.append(tr.time)
                if len(run) == ec.required_span:
                    idx = rows.index(tr)
                    end_excl = (rows[idx + 1].time if idx + 1 < len(rows)
                                else tr.time + self._tick_of(ec.cid))
                    return {"start": run[0], "end_exclusive": end_excl,
                            "slots": ec.required_span}
            else:
                run = []
        return None

    def min_provable_window(self, ec: EventClass) -> Dict[str, object]:
        """每类事件的最小可证观察窗口与首个不可证点。"""
        runs = self.provable_runs(ec.cid)
        first_bad = self.first_unprovable(ec.cid)
        earliest_min = self._earliest_min_window(ec)
        qualifying = [r for r in runs if r[2] >= ec.required_span]
        if qualifying:
            best = min(qualifying, key=lambda r: r[2])
            shortest_run = {"start": best[0], "end_exclusive": best[1],
                            "slots": best[2],
                            "theoretical_min_slots": ec.required_span}
        else:
            shortest_run = None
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
        rows = [tr for tr in self.timeline(cid) if start <= tr.time < end]
        if not rows:
            return {"cid": cid, "window": [start, end], "verdict": "EMPTY",
                    "provable": False, "states": {}}
        provable = all(tr.provable for tr in rows)
        states: Dict[str, int] = {}
        for tr in rows:
            states[tr.state] = states.get(tr.state, 0) + 1
        if provable:
            verdict = "EVENT_PRESENT" if any(tr.state == EVENT_PRESENT for tr in rows) \
                else "NO_EVENT_PROVABLE"
        else:
            verdict = "CANNOT_CONCLUDE"
        return {"cid": cid, "window": [start, end], "verdict": verdict,
                "provable": provable, "states": states}

    def shortest_counterexample(self, ec: EventClass) -> Optional[Dict[str, object]]:
        """最短的首个不可证反例:从视域起点起,可证前缀之后第一个阻断周期。"""
        bad = self.first_unprovable(ec.cid)
        if bad is None:
            return None
        prefix = sum(1 for tr in self.timeline(ec.cid)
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
