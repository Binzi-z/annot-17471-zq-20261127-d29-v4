# -*- coding: utf-8 -*-
"""确定性合成输入:小网格枚举场景 + 十万条收包摘要生成器。

只使用标准库 random.Random(固定种子),保证任意机器、任意次重放完全一致。
"""
from __future__ import annotations

import random
from typing import Dict, List, Tuple

from .model import (
    AuditInput, Sensor, Shift, FilterRule, Packet, FilterDrop,
    BufferOutage, TruthEvent, EventClass, expected_slots,
)

CATS = ("C_FIRE", "C_GAS", "C_INTRUSION")


# ---------------------------------------------------------------------------
# 小网格场景:手工构造,每条成因都可在整数格上肉眼复核
# ---------------------------------------------------------------------------
def scenario_small_grid() -> AuditInput:
    """多传感器同组 + 采样跨界 + 丢包后补报 + 过滤 + 重复 + 停采。"""
    s_a = Sensor(
        sid="A", group="G1", buffer_id="BUF-A", period=4, phase=0,
        shifts=(Shift(0, 9), Shift(12, 21)),       # 班表边界 9/12 处停采
        filters=(FilterRule("C_GAS", effective_at=8),),
    )
    s_b = Sensor(
        sid="B", group="G1", buffer_id="BUF-B", period=4, phase=0,
        shifts=(Shift(0, 21),),
        filters=(),
    )
    horizon = (0, 24)
    packets: List[Packet] = []
    drops: List[FilterDrop] = []

    # A 的期望槽位:0,4,8 | 12,16,20(seq 1..6,跨界后编号连续)
    a_slots = expected_slots(s_a, horizon)
    # 1) seq1 t=0 准时无事件;2) seq2 t=4 准时带 C_FIRE;
    # 3) seq3 t=8 仅 C_GAS -> 被过滤,进丢弃日志;
    # 4) seq4 t=12 丢包后于 t=15 补报(无事件);
    # 5) seq5 t=16 只有重复帧;6) seq6 t=20 纯丢包未补
    packets += [
        Packet("A", 1, 0, ()),
        Packet("A", 2, 4, ("C_FIRE",)),
    ]
    drops.append(FilterDrop("A", 3, 8, ("C_GAS",)))
    packets.append(Packet("A", 4, 15, ()))                 # 迟到补报
    packets += [Packet("A", 5, 16, ("C_FIRE",), duplicate=True),
                Packet("A", 5, 17, ("C_FIRE",), duplicate=True)]
    # seq6 无任何收包

    # B 全程采样,槽位 0,4,8,12,16,20(seq 1..6),用于补齐 A 的空窗
    b_slots = expected_slots(s_b, horizon)
    for i, (t, seq) in enumerate(b_slots, start=1):
        cats = ("C_INTRUSION",) if seq == 4 else ()
        packets.append(Packet("B", seq, t, cats))

    classes = [
        EventClass("fire_all", "C_FIRE", ("A", "B"), "ALL", required_span=2),
        EventClass("gas_any", "C_GAS", ("A", "B"), "ANY", required_span=2),
        EventClass("intr_any", "C_INTRUSION", ("A", "B"), "ANY", required_span=1),
    ]
    truth = [
        # A 在 t=12(seq4)实际采集到 C_GAS 但漏报,补报帧也不含 —— 复核来源
        TruthEvent("A", 4, "C_GAS", observed=False),
    ]
    return AuditInput(horizon, [s_a, s_b], packets, drops, [], truth, classes)


def scenario_shared_buffer() -> AuditInput:
    """共享缓冲 vs 独立缓冲的对照:同一次缓冲中断,两种拓扑结论相反。"""
    common_shifts = (Shift(0, 25),)
    # 共享缓冲:X、Y 共用 BUF-S;独立缓冲:P、Q 各用各的
    sx = Sensor("X", "G2", "BUF-S", 5, 0, common_shifts)
    sy = Sensor("Y", "G2", "BUF-S", 5, 0, common_shifts)
    sp = Sensor("P", "G3", "BUF-P", 5, 0, common_shifts)
    sq = Sensor("Q", "G3", "BUF-Q", 5, 0, common_shifts)
    horizon = (0, 25)
    outages = [BufferOutage("BUF-S", 10, 16), BufferOutage("BUF-P", 10, 16)]
    outage_map: Dict[str, Tuple[int, int]] = {o.buffer_id: (o.start, o.end) for o in outages}
    packets: List[Packet] = []
    for s in (sx, sy, sp, sq):
        for t, seq in expected_slots(s, horizon):
            # 仅当该传感器 *自身缓冲* 处于中断区间才缺帧;
            # Q 用 BUF-Q 无中断,持续供帧,从而能在择一约束下补齐 P。
            win = outage_map.get(s.buffer_id)
            if win is not None and win[0] <= t < win[1]:
                continue
            packets.append(Packet(s.sid, seq, t, ()))
    classes = [
        EventClass("shared_buf_any", "C_FIRE", ("X", "Y"), "ANY", 1),
        EventClass("indep_buf_any", "C_FIRE", ("P", "Q"), "ANY", 1),
    ]
    return AuditInput(horizon, [sx, sy, sp, sq], packets, [], outages, [], classes)


def scenario_conjunction() -> AuditInput:
    """合取约束的最短反例:一个通道在 t=8 过滤,合取立即不可证。"""
    s1 = Sensor("M", "G4", "BUF-M", 4, 0, (Shift(0, 20),),
                (FilterRule("C_GAS", 8),))
    s2 = Sensor("N", "G4", "BUF-N", 4, 0, (Shift(0, 20),))
    horizon = (0, 20)
    packets: List[Packet] = []
    drops = [FilterDrop("M", 3, 8, ("C_GAS",))]
    for t, seq in expected_slots(s1, horizon):
        if seq == 3:
            continue
        packets.append(Packet("M", seq, t, ()))
    for t, seq in expected_slots(s2, horizon):
        packets.append(Packet("N", seq, t, ()))
    classes = [EventClass("gas_all", "C_GAS", ("M", "N"), "ALL", 2),
               EventClass("gas_any", "C_GAS", ("M", "N"), "ANY", 2)]
    return AuditInput(horizon, [s1, s2], packets, drops, [], [], classes)


# ---------------------------------------------------------------------------
# 十万条合成收包摘要
# ---------------------------------------------------------------------------
def build_large_audit(seed: int = 20261128,
                      sensors_n: int = 10,
                      slots_per_sensor: int = 10000) -> AuditInput:
    """生成约十万条收包摘要:10 传感器 × 10000 期望槽位。

    注入确定性扰动:迟到补报、纯丢包、重复帧、过滤丢弃、停采班表缺口、缓冲中断。
    """
    rng = random.Random(seed)
    period = 2
    sensors: List[Sensor] = []
    horizon = (0, slots_per_sensor * period + 40)
    packets: List[Packet] = []
    drops: List[FilterDrop] = []
    outages: List[BufferOutage] = []

    for k in range(sensors_n):
        sid = f"S{k:02d}"
        # 每个传感器挖两个班表缺口(停采),并给半数传感器加过滤规则
        end = slots_per_sensor * period
        shifts = (Shift(0, 4000), Shift(4080, 8000), Shift(8080, end))
        filters = (FilterRule(CATS[k % 3], effective_at=6000),) if k % 2 == 0 else ()
        sensors.append(Sensor(sid, f"G{k % 4}", f"BUF-{k % 3}", period, 0,
                              shifts, filters))

    # 缓冲中断:每个共享缓冲各一次
    for b in range(3):
        outages.append(BufferOutage(f"BUF-{b}", 5000, 5010))

    for s in sensors:
        for t, seq in expected_slots(s, horizon):
            roll = rng.random()
            # 配置了过滤规则的传感器:约 3% 槽位整条帧被过滤丢弃
            if s.filters and roll < 0.03:
                drops.append(FilterDrop(s.sid, seq, t, (s.filters[0].category,)))
                continue
            if roll < 0.05:           # 纯丢包,不补
                continue
            if roll < 0.08:           # 迟到补报
                packets.append(Packet(s.sid, seq, t + 1, _pick_cats(rng, t)))
                continue
            if roll < 0.10:           # 重复帧(无独立首帧)
                packets.append(Packet(s.sid, seq, t, _pick_cats(rng, t),
                                      duplicate=True))
                continue
            packets.append(Packet(s.sid, seq, t, _pick_cats(rng, t)))

    classes = [
        EventClass("lg_fire_all", CATS[0], ("S00", "S01"), "ALL", 8),
        EventClass("lg_gas_any", CATS[1], ("S02", "S03"), "ANY", 8),
        EventClass("lg_intr_all", CATS[2], ("S04", "S05", "S06"), "ALL", 4),
    ]
    return AuditInput(horizon, sensors, packets, drops, outages, [], classes)


def _pick_cats(rng: random.Random, t: int) -> Tuple[str, ...]:
    if rng.random() < 0.06:
        return (CATS[(t // 2) % 3],)
    return ()


# ---------------------------------------------------------------------------
# 单项采样策略修改:只改一个参数,返回新 AuditInput(深结构重建)
# ---------------------------------------------------------------------------
def mutate_one_strategy(ai: AuditInput, kind: str) -> AuditInput:
    """kind: period | phase | shift_boundary | filter_timing。只动一处。"""
    sensors: List[Sensor] = []
    for s in ai.sensors:
        if kind == "period":
            sensors.append(Sensor(s.sid, s.group, s.buffer_id,
                                  s.period + (1 if s.period == 2 else -1),
                                  s.phase, s.shifts, s.filters))
        elif kind == "phase":
            sensors.append(Sensor(s.sid, s.group, s.buffer_id, s.period,
                                  (s.phase + 1) % s.period, s.shifts, s.filters))
        elif kind == "shift_boundary":
            shifts = tuple(Shift(sh.start, sh.end + (4 if i == 0 else 0))
                           for i, sh in enumerate(s.shifts))
            sensors.append(Sensor(s.sid, s.group, s.buffer_id, s.period,
                                  s.phase, shifts, s.filters))
        elif kind == "filter_timing":
            filters = tuple(FilterRule(f.category, f.effective_at + 200)
                            for f in s.filters)
            sensors.append(Sensor(s.sid, s.group, s.buffer_id, s.period,
                                  s.phase, s.shifts, filters))
        else:
            raise ValueError(kind)
    return AuditInput(ai.horizon, sensors, ai.packets, ai.filter_drops,
                      ai.buffer_outages, ai.truth, ai.event_classes)


def packet_summary(ai: AuditInput) -> Dict[str, int]:
    primaries = sum(1 for p in ai.packets if not p.duplicate)
    dups = len(ai.packets) - primaries
    expected = sum(len(expected_slots(s, ai.horizon)) for s in ai.sensors)
    return {
        "expected_slots": expected,
        "packets_total": len(ai.packets),
        "primary_packets": primaries,
        "duplicate_packets": dups,
        "filter_drops": len(ai.filter_drops),
        "missing_unfilled": expected - len({(p.sid, p.seq) for p in ai.packets}),
    }
