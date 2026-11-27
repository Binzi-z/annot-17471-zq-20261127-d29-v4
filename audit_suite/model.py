# -*- coding: utf-8 -*-
"""观测面可证性模型:输入数据结构与状态语义。

设计原则(事故复盘的认识论约束):
  * 时间使用整数格,班表与采样周期均为左闭右开半开区间 [start, end)。
  * "未发现此类行为"只允许在 *可证覆盖* 的槽位序列上下结论;
    停采、过滤、未补齐的丢包、仅有重复帧的槽位一律不可下该结论。
  * 四类"没有观察到"的成因必须可区分:
      1. 没有报事件(且观测面完整) -> NO_EVENT,可证;
      2. 停采(班表外/采样缺口)    -> STOPPED,不可证;
      3. 过滤掉此类(类别被滤除)    -> FILTERED,不可证;
      4. 采集器重复上报(无独立首帧)-> DUP_ONLY,不可证;
    另有丢包族:LOSS_OPEN(未补,不可证) / LOSS_FILLED(迟到补报,恢复可证)。
  * 期望槽位与期望编号由班表、周期、相位 *确定性推导*,收包日志只负责对照。
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Tuple, Any

# ---------------------------------------------------------------------------
# 槽位状态(单传感器、单槽位、针对某一事件类别 c 的判定)
# ---------------------------------------------------------------------------
# 可证状态
NO_EVENT = "NO_EVENT"          # 实际收到独立首帧,该帧不含类别 c —— 唯一可下"未发现"的状态
EVENT_PRESENT = "EVENT_PRESENT"  # 实际收到独立首帧,该帧含类别 c
# 不可证状态(必须分别解释)
STOPPED = "STOPPED"            # 停采:班表外的时间,无采样
FILTERED = "FILTERED"          # 过滤:该类别在某时刻起被采集器过滤,帧被丢弃
LOSS_OPEN = "LOSS_OPEN"        # 丢包未补:期望编号无任何收包(复核时点仍缺)
LOSS_FILLED = "LOSS_FILLED"    # 丢包后补报:迟到帧补齐,可证性恢复
DUP_ONLY = "DUP_ONLY"          # 重复上报:该编号只有 duplicates 帧、没有独立首帧

PROVABLE_STATES = frozenset((NO_EVENT, EVENT_PRESENT, LOSS_FILLED))
UNPROVABLE_STATES = frozenset((STOPPED, FILTERED, LOSS_OPEN, DUP_ONLY))

STATE_CN = {
    NO_EVENT: "无事件(观测完整,可证未发现)",
    EVENT_PRESENT: "事件在场",
    STOPPED: "停采(班表外,不可证)",
    FILTERED: "过滤掉此类(不可证)",
    LOSS_OPEN: "丢包未补(不可证)",
    LOSS_FILLED: "丢包已补报(恢复可证)",
    DUP_ONLY: "仅重复上报无独立首帧(不可证)",
    "PRIMARY": "准时独立首帧(观测完整)",
}

# 成因大类(用于"分别解释"汇总)
CAUSE_CN = {
    "no_event": "没有报事件且观测面完整(可证)",
    "stopped": "停采:班表外或采样缺口",
    "filtered": "过滤:该事件类别被过滤策略丢弃",
    "loss_open": "丢包未补:期望编号缺失且无补报",
    "loss_filled": "丢包后补报:迟到帧已补齐",
    "dup_only": "采集器重复上报:仅重复帧、无独立首帧",
    "event_present": "事件在场",
}


@dataclass(frozen=True)
class Shift:
    """班表半开区间 [start, end),单位为整数时间格。"""
    start: int
    end: int

    def contains(self, t: int) -> bool:
        return self.start <= t < self.end


@dataclass(frozen=True)
class FilterRule:
    """过滤规则:自 effective_at 起(含),类别 category 被采集器丢弃。

    过滤是按 *帧的类别* 生效的:一帧携带多个类别时,被过滤类别从该帧的
    可见类别集合中移除;若帧的全部类别都被过滤,则整条帧进入过滤丢弃日志,
    该槽位对相应类别判为 FILTERED。
    """
    category: str
    effective_at: int


@dataclass(frozen=True)
class Sensor:
    sid: str
    group: str                 # 多传感器同组标识
    buffer_id: str             # 共享缓冲标识:相同 buffer_id 即共用一个上行缓冲
    period: int                # 采样周期(整数格)
    phase: int                 # 采样相位:期望时刻 t 满足 (t - phase) % period == 0
    shifts: Tuple[Shift, ...]
    filters: Tuple[FilterRule, ...] = ()


@dataclass(frozen=True)
class Packet:
    """实际收包记录。

    seq   : 期望连续编号(从 1 开始),由期望槽位顺序确定性推导。
    recv  : 实际收到时刻(整数格);recv > 槽位时刻即迟到补报。
    categories : 该帧实际携带的事件类别(过滤前的原始采集内容)。
    duplicate  : True 表示采集器重复上报帧(无独立信息)。
    """
    sid: str
    seq: int
    recv: int
    categories: Tuple[str, ...]
    duplicate: bool = False


@dataclass(frozen=True)
class FilterDrop:
    """过滤丢弃日志:帧因全部类别被过滤而未落库(复核来源之一)。"""
    sid: str
    seq: int
    dropped_at: int
    categories: Tuple[str, ...]


@dataclass(frozen=True)
class BufferOutage:
    """上行缓冲中断区间 [start, end):共享同一缓冲的传感器同时出现空窗。"""
    buffer_id: str
    start: int
    end: int


@dataclass(frozen=True)
class TruthEvent:
    """复核真值(实际采样但漏报的复核来源):槽位确实发生了类别 category。"""
    sid: str
    seq: int
    category: str
    observed: bool             # True=已在帧中体现;False=实际采集到但漏报


@dataclass(frozen=True)
class EventClass:
    """事件类别与必需观察通道的约束。

    cid  : 约束唯一标识(同一类别可同时存在合取与择一两条约束,故不能用类别名作键)。
    mode = ALL  : 同一采样周期内 *合取*,所有通道都可证才可下结论;
    mode = ANY  : 同一采样周期内 *择一*,任一通道可证即可(覆盖可补齐)。
    required_span: 下"未发现"结论所需的最小连续可证槽位数(最小可证窗口长度)。
    """
    cid: str
    category: str
    sensors: Tuple[str, ...]
    mode: str                  # "ALL" 或 "ANY"
    required_span: int


@dataclass
class AuditInput:
    horizon: Tuple[int, int]               # 全量复核视域 [start, end)
    sensors: List[Sensor]
    packets: List[Packet]
    filter_drops: List[FilterDrop] = field(default_factory=list)
    buffer_outages: List[BufferOutage] = field(default_factory=list)
    truth: List[TruthEvent] = field(default_factory=list)
    event_classes: List[EventClass] = field(default_factory=list)

    def sensor(self, sid: str) -> Sensor:
        for s in self.sensors:
            if s.sid == sid:
                return s
        raise KeyError(sid)


# ---------------------------------------------------------------------------
# 纯规格函数:期望槽位与期望编号(两套引擎与独立验证器都必须遵循同一推导)
# ---------------------------------------------------------------------------
def expected_slots(sensor: Sensor, horizon: Tuple[int, int]) -> List[Tuple[int, int]]:
    """返回 [(slot_time, seq), ...],按时间升序,编号从 1 连续递增。

    采样跨界语义:槽位时刻 t 必须同时落在班表的某个半开区间内;
    班表边界 end 本身不属于班表(end 起的槽位归入下一班或停采)。
    """
    h0, h1 = horizon
    out: List[Tuple[int, int]] = []
    seq = 0
    for shift in sorted(sensor.shifts, key=lambda x: x.start):
        lo = max(shift.start, h0)
        hi = min(shift.end, h1)
        if lo >= hi:
            continue
        # 不小于 lo 且满足相位的第一个采样时刻
        first = lo + ((sensor.phase - lo) % sensor.period)
        t = first
        while t < hi:
            seq += 1
            out.append((t, seq))
            t += sensor.period
    return out


def slot_time_of_seq(sensor: Sensor, horizon: Tuple[int, int], seq: int) -> int | None:
    for t, s in expected_slots(sensor, horizon):
        if s == seq:
            return t
    return None


def is_filtered(sensor: Sensor, category: str, at: int) -> bool:
    return any(f.category == category and at >= f.effective_at for f in sensor.filters)


def to_jsonable(obj: Any) -> Any:
    """把 dataclass/元组结构转为可 json 序列化的原生类型。"""
    if hasattr(obj, "__dataclass_fields__"):
        return {k: to_jsonable(v) for k, v in asdict(obj).items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, dict):
        return {k: to_jsonable(v) for k, v in obj.items()}
    return obj


def input_to_dict(ai: AuditInput) -> Dict[str, Any]:
    return to_jsonable(ai)
