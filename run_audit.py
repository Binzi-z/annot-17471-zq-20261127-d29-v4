# -*- coding: utf-8 -*-
"""离线核验主编排(Windows Python 3.12,仅标准库)。

执行顺序:
  1. 小整数时间格场景(同组/跨界/补报/共享缓冲/合取择一),两引擎逐条对照;
  2. 每类事件的最小可证观察窗口、首个不可证点、最短反例与缺失编号;
  3. 实际采样但漏报的复核来源:独立缓冲可补齐 vs 共享缓冲不可叠加;
  4. 十万条合成收包摘要:压缩覆盖图 vs 原始逐条检查,耗时/压缩比/一致性;
  5. 单项采样策略修改触及窗口统计;
  6. 双工作者固定屏障交错重放;
  7. 导出 audit_export.json 并以子进程调用 independent_verify.py 独立还原。
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from audit_suite.model import (
    AuditInput, EventClass, input_to_dict, STATE_CN,
    NO_EVENT, EVENT_PRESENT, PROVABLE_STATES,
)
from audit_suite.engine_naive import NaiveEngine
from audit_suite.engine_graph import GraphEngine
from audit_suite import scenarios as sc
from audit_suite.replay import BarrierReplay, build_replay_scenario

ROOT = Path(__file__).resolve().parent
EXPORT = ROOT / "audit_export.json"


# ---------------------------------------------------------------------------
# 两引擎等价性:类别时间线逐条、窗口裁决、反例全量比对
# ---------------------------------------------------------------------------
def assert_engines_equivalent(ai: AuditInput, tag: str) -> Dict[str, Any]:
    n = NaiveEngine(ai)
    g = GraphEngine(ai)
    diffs: List[str] = []
    rows_compared = 0
    for ec in ai.event_classes:
        tn, tg = n.timeline(ec.cid), g.timeline(ec.cid)
        if len(tn) != len(tg):
            diffs.append(f"{tag}/{ec.cid} 行数 {len(tn)} != {len(tg)}")
            continue
        for a, b in zip(tn, tg):
            rows_compared += 1
            if (a.time, a.state, a.provable, a.missing_seqs) != \
               (b.time, b.state, b.provable, b.missing_seqs):
                diffs.append(f"{tag}/{ec.cid} t={a.time} "
                             f"naive={a.state}/{a.provable} graph={b.state}/{b.provable}")
        for w in ((0, 9), (12, 21), (0, ai.horizon[1])):
            vn, vg = (n.verdict_in_window(ec.cid, *w),
                      g.verdict_in_window(ec.cid, *w))
            if (vn["verdict"], vn["states"]) != (vg["verdict"], vg["states"]):
                diffs.append(f"{tag}/{ec.cid} 窗口{w}裁决不一致")
        cn, cg = n.shortest_counterexample(ec), g.shortest_counterexample(ec)
        if (cn is None) != (cg is None) or (cn and cg and
            (cn["first_bad_time"], cn["missing_seqs"]) !=
            (cg["first_bad_time"], cg["missing_seqs"])):
            diffs.append(f"{tag}/{ec.cid} 反例不一致")
    return {"tag": tag, "rows_compared": rows_compared,
            "equivalent": not diffs, "diffs": diffs}


def explain_four_causes(ai: AuditInput) -> Dict[str, Any]:
    """四类"没有观察到"成因分别解释(取小网格传感器 A 的槽位轨迹)。"""
    eng = NaiveEngine(ai)
    causes: Dict[str, List[Dict[str, Any]]] = {
        "no_event": [], "stopped": [], "filtered": [],
        "dup_only": [], "loss_open": [], "loss_filled": [],
    }
    for tr in eng.slot_trace["A"]:
        if tr.state == "PRIMARY" and not tr.visible_categories:
            causes["no_event"].append({"seq": tr.seq, "time": tr.slot_time,
                                       "explain": tr.explain})
        elif tr.state == "FILTERED":
            causes["filtered"].append({"seq": tr.seq, "time": tr.slot_time,
                                       "explain": tr.explain})
        elif tr.state == "DUP_ONLY":
            causes["dup_only"].append({"seq": tr.seq, "time": tr.slot_time,
                                       "explain": tr.explain})
        elif tr.state == "LOSS_OPEN":
            causes["loss_open"].append({"seq": tr.seq, "time": tr.slot_time,
                                        "explain": tr.explain})
        elif tr.state == "LOSS_FILLED":
            causes["loss_filled"].append({"seq": tr.seq, "time": tr.slot_time,
                                          "explain": tr.explain})
    causes["stopped"].append({
        "seq": None, "time": "gap[9,12)",
        "explain": "班表半开区间 [0,9) 与 [12,21) 之间无采样时刻,停采空窗",
    })
    return causes


def window_report(ai: AuditInput) -> List[Dict[str, Any]]:
    n, g = NaiveEngine(ai), GraphEngine(ai)
    out = []
    for ec in ai.event_classes:
        wn, wg = n.min_provable_window(ec), g.min_provable_window(ec)
        assert wn == wg, f"两引擎最小窗口不一致:{ec.cid}"
        out.append(wn)
    return out


def counterexample_report(ai: AuditInput) -> Dict[str, Any]:
    eng = NaiveEngine(ai)
    return {ec.cid: eng.shortest_counterexample(ec) for ec in ai.event_classes}


# ---------------------------------------------------------------------------
# 复核来源:共享缓冲 vs 独立缓冲
# ---------------------------------------------------------------------------
def buffer_review(ai: AuditInput) -> Dict[str, Any]:
    eng = NaiveEngine(ai)
    res = {}
    for ec in ai.event_classes:
        bad = eng.first_unprovable(ec.cid)
        members = ",".join(ec.sensors)
        shared = len({ai.sensor(s).buffer_id for s in ec.sensors}) == 1
        res[ec.cid] = {
            "category": ec.category,
            "channels": members,
            "shared_buffer": shared,
            "mode": ec.mode,
            "first_unprovable": None if bad is None else {
                "time": bad.time, "state": bad.state,
                "missing_seqs": list(bad.missing_seqs), "explain": bad.explain,
            },
            "can_complement": bad is None,
            "rule": ("共用缓冲 -> 中断同时打穿两个通道,择一也不能叠加覆盖"
                     if shared else
                     "独立缓冲 -> 未中断通道可补齐另一通道的空窗(择一即可证)"),
        }
    return res


# ---------------------------------------------------------------------------
# 实际采样但漏报的复核来源(truth ledger)
# ---------------------------------------------------------------------------
def missed_report_review(ai: AuditInput) -> List[Dict[str, Any]]:
    """对每条 observed=False 的复核真值,核对收包面为何无法独立发现该事件。"""
    eng = NaiveEngine(ai)
    out: List[Dict[str, Any]] = []
    for e in ai.truth:
        tr = next((r for r in eng.slot_trace.get(e.sid, []) if r.seq == e.seq), None)
        frame_state = None if tr is None else tr.state
        frame_visible = [] if tr is None else list(tr.visible_categories)
        out.append({
            "truth": {"sid": e.sid, "seq": e.seq, "category": e.category,
                      "observed": e.observed},
            "frame_state": frame_state,
            "frame_visible_categories": frame_visible,
            "frame_contains_category": e.category in frame_visible,
            "finding": ("收包面不含该类别 -> 仅凭帧只能下可证'未发现',"
                        "必须由独立复核台账(truth ledger)才能推翻,证实为实采漏报"),
        })
    return out


# ---------------------------------------------------------------------------
# 十万条基准
# ---------------------------------------------------------------------------
def benchmark() -> Dict[str, Any]:
    ai = sc.build_large_audit()
    summary = sc.packet_summary(ai)

    t0 = time.perf_counter()
    n = NaiveEngine(ai)
    t_naive = time.perf_counter() - t0

    t0 = time.perf_counter()
    g = GraphEngine(ai)
    t_graph = time.perf_counter() - t0

    equiv = assert_engines_equivalent(ai, "large100k")
    total_segments = sum(v["segments"] for v in g.compression_stats().values())
    total_slots = sum(v["slots"] for v in g.compression_stats().values())

    # 策略触及窗口:改一项策略后,各约束可证连续段(端点区间)集合的差异
    touch = {}
    base_runs = {ec.cid: n.provable_runs(ec.cid) for ec in ai.event_classes}
    for kind in ("period", "phase", "shift_boundary", "filter_timing"):
        ai2 = sc.mutate_one_strategy(ai, kind)
        n2 = NaiveEngine(ai2)
        per_cat = {}
        changed_windows = 0
        for ec in ai.event_classes:
            before = {(a, b): ln for a, b, ln in base_runs[ec.cid]}
            after = {(a, b): ln for a, b, ln in n2.provable_runs(ec.cid)}
            changed = sorted(set(before) ^ set(after))
            per_cat[ec.cid] = {
                "category": ec.category,
                "runs_before": len(before), "runs_after": len(after),
                "changed_window_count": len(changed),
                "sample_changed": [list(x) for x in changed[:5]],
            }
            changed_windows += len(changed)
        touch[kind] = {"total_windows_touched": changed_windows, "per_category": per_cat}

    return {
        "packet_summary": summary,
        "timing_seconds": {"naive": round(t_naive, 4), "graph": round(t_graph, 4),
                           "speedup": round(t_naive / max(1e-9, t_graph), 2)},
        "engine_equivalence": equiv,
        "compression": {
            "total_slots": total_slots,
            "total_segments": total_segments,
            "overall_ratio": round(total_slots / max(1, total_segments), 2),
            "per_sensor": g.compression_stats(),
        },
        "strategy_touch": touch,
    }


# ---------------------------------------------------------------------------
# 导出(供独立验证器)
# ---------------------------------------------------------------------------
def build_export(small: AuditInput, shared: AuditInput, conj: AuditInput,
                 replay_doc: Dict[str, Any]) -> Dict[str, Any]:
    n = NaiveEngine(small)
    g = GraphEngine(small)
    return {
        "schema": "audit-coverage/v1",
        "input": input_to_dict(small),
        "timelines": {
            "naive_timeline": {
                ec.cid: [r.__dict__ for r in n.timeline(ec.cid)]
                for ec in small.event_classes
            },
            "graph_timeline": {
                ec.cid: [r.__dict__ for r in g.timeline(ec.cid)]
                for ec in small.event_classes
            },
        },
        "counterexamples": counterexample_report(small),
        "min_windows": window_report(small),
        "buffer_review_input": input_to_dict(shared),
        "conjunction_input": input_to_dict(conj),
        "replay": replay_doc,
    }


def run_independent_verifier() -> Dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "independent_verify.py"), str(EXPORT)],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
    )
    return {"returncode": proc.returncode, "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip()}


def main() -> int:
    report: Dict[str, Any] = {}

    small = sc.scenario_small_grid()
    shared = sc.scenario_shared_buffer()
    conj = sc.scenario_conjunction()

    report["1_equivalence_small_grid"] = assert_engines_equivalent(small, "small")
    report["2_four_causes"] = explain_four_causes(small)
    report["3_min_windows_and_first_unprovable"] = window_report(small)
    report["4_counterexamples"] = counterexample_report(small)
    report["5_conjunction_vs_alternative"] = counterexample_report(conj)
    report["6_buffer_review_missed_report"] = buffer_review(shared)
    report["6b_missed_report_truth_ledger"] = missed_report_review(small)

    print("== 十万条合成收包摘要基准(可能耗时数秒)==")
    bench = benchmark()
    report["7_benchmark_100k"] = bench

    print("== 双工作者固定屏障交错重放 ==")
    replay_doc = BarrierReplay(build_replay_scenario()).run()
    report["8_barrier_replay"] = replay_doc

    EXPORT.write_text(
        json.dumps(build_export(small, shared, conj, replay_doc),
                   ensure_ascii=False, indent=2),
        encoding="utf-8")
    report["9_export_path"] = str(EXPORT)

    print("== 子进程独立验证 ==")
    verdict = run_independent_verifier()
    report["10_independent_verify"] = verdict

    (ROOT / "audit_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    # 控制台摘要
    print(json.dumps({
        "small_equivalent": report["1_equivalence_small_grid"]["equivalent"],
        "bench_equivalent": bench["engine_equivalence"]["equivalent"],
        "timing": bench["timing_seconds"],
        "compression": {k: bench["compression"][k]
                        for k in ("total_slots", "total_segments", "overall_ratio")},
        "verify_returncode": verdict["returncode"],
        "verify_stdout": verdict["stdout"],
    }, ensure_ascii=False, indent=2))
    if verdict["returncode"] != 0 or not bench["engine_equivalence"]["equivalent"]:
        print("存在核验失败,详见 audit_report.json", file=sys.stderr)
        return 1
    print("全流程通过;完整报告 audit_report.json,导出审计包 audit_export.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
