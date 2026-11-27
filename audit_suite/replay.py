# -*- coding: utf-8 -*-
"""双工作者固定屏障交错重放。

两个工作者线程在 *固定屏障* (threading.Barrier(2)) 处汇合,阶段推进对双方确定:
  阶段 0  cutoff=7  : 过滤未生效、补报未到达 —— 重放当时的"未观察到"结论;
  屏障 B1 后:工作者 1 的过滤策略生效(C_GAS 自 t=8 起过滤);
  屏障 B2 后:工作者 2 补入 A#seq4 的丢包迟到报告,并接入漏报复核真值;
  阶段 2  cutoff=21 : 据实重算,逐条给出可修正 / 不可修正的结论。

停采空窗(班表缺口 t in [9,12))不随任何策略改变,始终永久不可证。
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .model import (
    AuditInput, Sensor, Shift, FilterRule, Packet, FilterDrop,
    TruthEvent, EventClass, expected_slots,
    FILTERED, LOSS_OPEN, LOSS_FILLED, DUP_ONLY, STOPPED, NO_EVENT,
    EVENT_PRESENT, PROVABLE_STATES, STATE_CN,
)
from .engine_naive import NaiveEngine


def build_replay_scenario() -> AuditInput:
    s_a = Sensor(
        sid="A", group="G1", buffer_id="BUF-A", period=4, phase=0,
        shifts=(Shift(0, 9), Shift(12, 21)),
        filters=(FilterRule("C_GAS", effective_at=8),),
    )
    s_b = Sensor("B", group="G1", buffer_id="BUF-B", period=4, phase=0,
                 shifts=(Shift(0, 21),))
    horizon = (0, 24)
    packets = [
        Packet("A", 1, 0, ()),
        Packet("A", 2, 4, ("C_FIRE",)),
        # seq3 的过滤丢弃在 t=8 由工作者 1 阶段揭示
        Packet("A", 4, 15, ()),                      # 工作者 2 在 B2 后补入
        Packet("A", 5, 16, ("C_FIRE",), duplicate=True),
        Packet("A", 5, 17, ("C_FIRE",), duplicate=True),
        # seq6 永远缺失
    ]
    drops = [FilterDrop("A", 3, 8, ("C_GAS",))]
    # 补全通道 B 全程供帧(独立缓冲),作为合取/择一的有效第二通道
    b_packets = [Packet("B", seq, t,
                        (("C_INTRUSION",) if seq == 4 else ()))
                 for t, seq in expected_slots(s_b, horizon)]
    packets = packets + b_packets
    truth = [TruthEvent("A", 4, "C_GAS", observed=False)]  # 实采漏报复核来源
    classes = [
        EventClass("rp_fire_all", "C_FIRE", ("A", "B"), "ALL", 2),
        EventClass("rp_gas_any", "C_GAS", ("A", "B"), "ANY", 1),
    ]
    return AuditInput(horizon, [s_a, s_b], packets, drops, [], truth, classes)


def cutoff_view(ai: AuditInput, cutoff: int) -> AuditInput:
    """历史复核时点视图。

    视域末端收敛到 cutoff:cutoff 之后的槽位属于"尚未到达",不得出现在时间线上,
    更不能被判成丢包;只保留 cutoff 当时可见的帧、丢弃日志与已生效过滤规则。
    """
    horizon = (ai.horizon[0], cutoff)
    sensors = [
        Sensor(s.sid, s.group, s.buffer_id, s.period, s.phase, s.shifts,
               tuple(f for f in s.filters if f.effective_at <= cutoff))
        for s in ai.sensors
    ]
    packets = [p for p in ai.packets if p.recv <= cutoff]
    drops = [d for d in ai.filter_drops if d.dropped_at <= cutoff]
    truth = [e for e in ai.truth]   # 复核真值在阶段 2 才接入,由调用方控制
    return AuditInput(horizon, sensors, packets, drops,
                      list(ai.buffer_outages), truth, ai.event_classes)


@dataclass
class PhaseReport:
    phase: str
    cutoff: int
    barrier_arrivals: Dict[str, int]
    changes: List[str]
    slot_states_A: List[Dict[str, Any]]
    window_verdicts: List[Dict[str, Any]]
    conclusions: List[str]


@dataclass
class Correction:
    target: str
    past_phase: str
    past_conclusion: str
    past_basis: str
    now_conclusion: str
    evidence: str
    correctable: bool
    cause: str


class BarrierReplay:
    def __init__(self, ai: AuditInput):
        self.base = ai
        self.barrier = threading.Barrier(2)
        self.lock = threading.Lock()
        self.arrivals = {"worker1": 0, "worker2": 0}
        self.phase_log: List[str] = []
        # 工作者产出的阶段变更(屏障之间各自动作)
        self.changes: Dict[str, List[str]] = {0: [], 1: [], 2: []}

    def _worker1_filter(self) -> None:
        # B1 前:无动作;到达 B1 后过滤策略正式生效(规则已在输入中,阶段视图按 cutoff 揭示)
        self._arrive("worker1", 0, "B1 前待命")
        with self.lock:
            self.changes[1].append("工作者1:C_GAS 过滤策略自 t=8 生效,seq3 列入过滤丢弃")
        self._arrive("worker1", 1, "B2 前保持过滤")
        self._arrive("worker1", 2, "收尾")

    def _worker2_fill(self) -> None:
        self._arrive("worker2", 0, "B1 前待命")
        self._arrive("worker2", 1, "B1 过,准备补报")
        with self.lock:
            self.changes[2].append("工作者2:补入 A#seq4 迟到报告(recv=15),并接入漏报复核真值")
        self._arrive("worker2", 2, "收尾")

    def _arrive(self, who: str, phase: int, note: str) -> None:
        n = self.barrier.wait()
        with self.lock:
            self.arrivals[who] += 1
            self.phase_log.append(f"{who} 屏障到达(剩余放行编号={n}):{note}")

    def run(self) -> Dict[str, Any]:
        t1 = threading.Thread(target=self._worker1_filter, name="worker1")
        t2 = threading.Thread(target=self._worker2_fill, name="worker2")
        t1.start(); t2.start()
        t1.join(); t2.join()

        phase_specs = [
            ("阶段0_过滤与补报均未发生", 7, 0),
            ("阶段1_过滤生效_补报未到", 11, 1),
            ("阶段2_补报与复核真值接入", 21, 2),
        ]
        reports: List[PhaseReport] = []
        engines: Dict[int, NaiveEngine] = {}
        for name, cutoff, idx in phase_specs:
            view = cutoff_view(self.base, cutoff)
            if idx < 2:
                view.truth = []        # 复核真值阶段 2 才可见
            eng = NaiveEngine(view)
            engines[idx] = eng
            reports.append(self._snapshot(name, cutoff, idx, eng))

        corrections = self._corrections(engines)
        return {
            "barrier_arrivals": dict(self.arrivals),
            "barrier_log": list(self.phase_log),
            "phases": [self._phase_dict(r) for r in reports],
            "corrections": [c.__dict__ for c in corrections],
        }

    def _snapshot(self, name: str, cutoff: int, idx: int,
                  eng: NaiveEngine) -> PhaseReport:
        slot_rows: List[Dict[str, Any]] = []
        for tr in eng.slot_trace["A"]:
            slot_rows.append({
                "seq": tr.seq, "time": tr.slot_time, "state": tr.state,
                "state_cn": STATE_CN.get(tr.state, tr.state),
                "explain": tr.explain, "late": tr.late,
                "duplicate_count": tr.duplicate_count, "missing": tr.missing,
            })
        # 班表缺口的停采槽位(无期望编号)显式补一行,便于解释停采
        slot_rows.append({
            "seq": None, "time": "gap[9,12)", "state": STOPPED,
            "state_cn": STATE_CN[STOPPED],
            "explain": "两班之间无采样,任何策略都无法补齐",
            "late": False, "duplicate_count": 0, "missing": True,
        })
        verdicts = []
        for ec in self.base.event_classes:
            for w in ((0, 9), (12, 21)):
                verdicts.append(eng.verdict_in_window(ec.cid, w[0], w[1]))
        conclusions = self._conclusions(eng)
        return PhaseReport(name, cutoff, dict(self.arrivals),
                           list(self.changes[idx]), slot_rows, verdicts, conclusions)

    def _conclusions(self, eng: NaiveEngine) -> List[str]:
        out: List[str] = []
        for ec in self.base.event_classes:
            bad = eng.first_unprovable(ec.cid)
            if bad is None:
                out.append(f"[{ec.category}/{ec.mode}] 全视域可证,可下未发现结论")
            else:
                out.append(f"[{ec.category}/{ec.mode}] 首个不可证点 t={bad.time}:"
                           f"{STATE_CN.get(bad.state, bad.state)};{bad.explain}")
        return out

    def _corrections(self, engines: Dict[int, NaiveEngine]) -> List[Correction]:
        e0, e2 = engines[0], engines[2]
        truth_map = {(e.sid, e.seq): e for e in self.base.truth}
        out: List[Correction] = []
        old = {(r.seq): r for r in e0.slot_trace["A"]}
        for tr in e2.slot_trace["A"]:
            prev = old.get(tr.seq)
            past_text = ("阶段0 尚未到采样时刻(未来槽位)" if prev is None
                         else f"阶段0 判定:{STATE_CN.get(prev.state, prev.state)}")
            past_basis = "无" if prev is None else prev.explain
            now_text = STATE_CN.get(tr.state, tr.state)
            evidence = tr.explain
            correctable = tr.state in PROVABLE_STATES
            cause = tr.state
            truth = truth_map.get(("A", tr.seq))
            if truth is not None and not truth.observed:
                # 实采漏报:即使补报帧声称无事件,复核真值推翻"未发现"
                now_text = (f"复核真值推翻未发现:{truth.category} 实际发生但漏报"
                            f"(补报帧内容不含该类别)")
                evidence += ";漏报复核来源 truth ledger 记录 observed=False"
                correctable = True
                cause = "TRUTH_OVERRIDE"
            if prev is not None and prev.state == tr.state and truth is None:
                continue
            out.append(Correction(
                target=f"A#seq{tr.seq}@t={tr.slot_time}",
                past_phase="阶段0", past_conclusion=past_text, past_basis=past_basis,
                now_conclusion=now_text, evidence=evidence,
                correctable=correctable, cause=cause,
            ))
        # 停采缺口:永久不可修正
        out.append(Correction(
            target="A 班表缺口 [9,12)", past_phase="阶段0",
            past_conclusion=STATE_CN[STOPPED], past_basis="两班之间无采样",
            now_conclusion=STATE_CN[STOPPED],
            evidence="过滤生效与丢包补报均不产生新采样点",
            correctable=False, cause=STOPPED,
        ))
        return out

    @staticmethod
    def _phase_dict(r: PhaseReport) -> Dict[str, Any]:
        return {
            "phase": r.phase, "cutoff": r.cutoff,
            "barrier_arrivals": r.barrier_arrivals, "changes": r.changes,
            "slot_states_A": r.slot_states_A,
            "window_verdicts": r.window_verdicts,
            "conclusions": r.conclusions,
        }
