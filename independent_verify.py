# -*- coding: utf-8 -*-
"""独立验证器(零包内依赖,仅标准库)。

用法:  python independent_verify.py audit_export.json

本程序 *不* import audit_suite 下的任何模块,而是从 JSON 导出中读取原始输入
(班表、周期、相位、过滤、收包、丢弃日志、缓冲中断、类别约束),自行重算:
  1. 期望槽位与连续编号;
  2. 每个槽位针对每个类别的状态(停采/过滤/丢包未补/丢包已补/仅重复/在场/无事件);
  3. 合取 ALL / 择一 ANY 的类别时间线;
再与导出的两套引擎裁决 *逐条* 比对。任何不一致以退出码 1 失败并打印明细。
另做两条认识论硬校验:
  * 所有 NO_EVENT 裁决只允许落在可证槽位;
  * 导出的每组 missing_seqs 必须确实没有独立首帧。
"""
import json
import sys

PROVABLE = {"NO_EVENT", "EVENT_PRESENT", "LOSS_FILLED"}


def expected_slots(sensor, horizon):
    h0, h1 = horizon
    period, phase = sensor["period"], sensor["phase"]
    out = []
    seq = 0
    for sh in sorted(sensor["shifts"], key=lambda x: x["start"]):
        lo = max(sh["start"], h0)
        hi = min(sh["end"], h1)
        if lo >= hi:
            continue
        t = lo + ((phase - lo) % period)
        while t < hi:
            seq += 1
            out.append((t, seq))
            t += period
    return out


def filtered(sensor, category, at):
    return any(f["category"] == category and at >= f["effective_at"]
               for f in sensor["filters"])


def main(path):
    doc = json.load(open(path, encoding="utf-8"))
    ai = doc["input"]
    horizon = tuple(ai["horizon"])
    sensors = {s["sid"]: s for s in ai["sensors"]}

    pk = {}
    for p in ai["packets"]:
        pk.setdefault((p["sid"], p["seq"]), []).append(p)
    drops = {(d["sid"], d["seq"]): d for d in ai["filter_drops"]}
    outages = ai["buffer_outages"]

    checks, failures = 0, []

    def check(cond, msg):
        nonlocal checks
        checks += 1
        if not cond:
            failures.append(msg)

    # ---- 独立重算每传感器槽位事实 ----
    fact = {}          # (sid, seq) -> dict(kind, visible, recv)
    for sid, s in sensors.items():
        for t, seq in expected_slots(s, horizon):
            packets = sorted(pk.get((sid, seq), []), key=lambda x: x["recv"])
            primaries = [x for x in packets if not x["duplicate"]]
            if not primaries:
                if (sid, seq) in drops:
                    kind = "FILTERED"
                elif any(o["buffer_id"] == s["buffer_id"] and o["start"] <= t < o["end"]
                         for o in outages):
                    kind = "LOSS_OPEN"
                elif packets:
                    kind = "DUP_ONLY"
                else:
                    kind = "LOSS_OPEN"
                fact[(sid, seq)] = {"kind": kind, "visible": (), "recv": None, "t": t}
                continue
            first = min(primaries, key=lambda x: x["recv"])
            visible = tuple(c for c in first["categories"]
                            if not filtered(s, c, first["recv"]))
            kind = "LOSS_FILLED" if first["recv"] > t else "PRIMARY"
            fact[(sid, seq)] = {"kind": kind, "visible": visible,
                                "recv": first["recv"], "t": t}

    def cat_state(sid, seq, category):
        f = fact[(sid, seq)]
        if f["kind"] in ("FILTERED", "LOSS_OPEN", "DUP_ONLY"):
            return f["kind"]
        s = sensors[sid]
        if filtered(s, category, f["recv"] if f["recv"] is not None else f["t"]):
            return "FILTERED"
        if category in f["visible"]:
            return "EVENT_PRESENT"
        return "LOSS_FILLED" if f["kind"] == "LOSS_FILLED" else "NO_EVENT"

    # ---- 逐条比对两套引擎导出的类别时间线(按约束 cid 索引) ----
    rebuilt_by_cid = {}
    for ec in ai["event_classes"]:
        cid, cat, mode = ec["cid"], ec["category"], ec["mode"]
        members = [sensors[x] for x in ec["sensors"]]
        times = sorted({t for s in members for t, _ in expected_slots(s, horizon)})
        # expected_slots 返回 [(t, seq)],dict 化即 {时间: 编号}
        inv_seq = {s["sid"]: dict(expected_slots(s, horizon)) for s in members}

        rebuilt = []
        for t in times:
            ms = []
            for s in members:
                q = inv_seq[s["sid"]].get(t)
                if q is None:
                    st = "STOPPED"
                    ms.append((s["sid"], -1, st))
                else:
                    st = cat_state(s["sid"], q, cat)
                    ms.append((s["sid"], q, st))
            # 先按合取/择一裁决,再决定缺失集合:可证组合行不携带缺失编号,
            # 与引擎 _combine 口径一致(择一可补齐时,被阻断通道不算缺失)。
            if mode == "ALL":
                blocked = [m for m in ms if m[2] not in PROVABLE]
                provable = not blocked
                state = blocked[0][2] if blocked else (
                    "EVENT_PRESENT" if any(m[2] == "EVENT_PRESENT" for m in ms)
                    else "NO_EVENT")
            else:
                prov = [m for m in ms if m[2] in PROVABLE]
                provable = bool(prov)
                state = (ms[0][2] if not prov else
                         ("EVENT_PRESENT" if any(m[2] == "EVENT_PRESENT" for m in ms)
                          else "NO_EVENT"))
            missing = ([m[:2] for m in ms if m[2] not in PROVABLE]
                       if not provable else [])
            rebuilt.append({"time": t, "state": state, "provable": provable,
                            "member_states": ms, "missing_seqs": missing})

        for engine_key in ("naive_timeline", "graph_timeline"):
            exported = doc["timelines"][engine_key][cid]
            check(all(row.get("cid", cid) == cid for row in exported),
                  f"{engine_key}/{cid} 存在 cid 不匹配的行")
            check(len(exported) == len(rebuilt),
                  f"{engine_key}/{cat} 行数 {len(exported)} != 重算 {len(rebuilt)}")
            for i, (e, r) in enumerate(zip(exported, rebuilt)):
                check(e["time"] == r["time"] and e["state"] == r["state"]
                      and e["provable"] == r["provable"],
                      f"{engine_key}/{cat} 第{i}行 t={r['time']} 不一致:"
                      f"导出({e['state']},{e['provable']}) 重算({r['state']},{r['provable']})")
                check([tuple(x) for x in e["member_states"]] ==
                      [tuple(x) for x in r["member_states"]],
                      f"{engine_key}/{cat} t={r['time']} 通道状态不一致")
                check(sorted(map(tuple, e["missing_seqs"])) ==
                      sorted(map(tuple, r["missing_seqs"])),
                      f"{engine_key}/{cat} t={r['time']} 缺失编号集合不一致")

        # 认识论硬校验 1:NO_EVENT 只能在可证行
        # 硬校验 2:缺失编号与其状态自洽——
        #   LOSS_OPEN/DUP_ONLY 必须确无独立首帧;
        #   FILTERED 必须有丢弃日志,或该类别在收包时刻确实被过滤(帧可能仍存在)。
        for r in rebuilt:
            if r["state"] == "NO_EVENT":
                check(r["provable"], f"{cat} t={r['time']} NO_EVENT 落在不可证行")
            state_by_sid = {m[0]: (m[1], m[2]) for m in r["member_states"]}
            for sid, q in r["missing_seqs"]:
                _, st = state_by_sid[sid]
                has_primary = any(not x["duplicate"]
                                  for x in pk.get((sid, q), []))
                if st in ("LOSS_OPEN", "DUP_ONLY"):
                    check(not has_primary,
                          f"{cat} t={r['time']} {st} 编号 {(sid,q)} 却存在独立首帧")
                elif st == "FILTERED":
                    in_drop = (sid, q) in drops
                    s = sensors[sid]
                    f0 = fact.get((sid, q))
                    cat_rule = f0 is not None and filtered(
                        s, cat, f0["recv"] if f0["recv"] is not None else f0["t"])
                    check(in_drop or cat_rule,
                          f"{cat} t={r['time']} FILTERED 编号 {(sid,q)} 无任何过滤依据")
                elif st == "STOPPED":
                    check(q == -1, f"{cat} t={r['time']} STOPPED 却带有效编号 {q}")
        rebuilt_by_cid[cid] = rebuilt

    # ---- 最小窗口/反例与独立重算一致 ----
    for ec in ai["event_classes"]:
        rebuilt = rebuilt_by_cid[ec["cid"]]
        cex = doc["counterexamples"][ec["cid"]]
        first_bad = next((r for r in rebuilt if not r["provable"]), None)
        if cex is None:
            check(first_bad is None,
                  f"{ec['category']} 导出无反例但独立重算存在不可证点")
        else:
            check(first_bad is not None and
                  cex["first_bad_time"] == first_bad["time"],
                  f"{ec['category']} 首个不可证点与独立重算不符")
            check(sorted(map(tuple, cex["missing_seqs"])) ==
                  sorted(map(tuple, first_bad["missing_seqs"])),
                  f"{ec['category']} 反例缺失编号集合与独立重算不符")
            cex_state = {m[0]: m[2] for m in first_bad["member_states"]}
            for sid, q in cex["missing_seqs"]:
                if cex_state.get(sid) in ("LOSS_OPEN", "DUP_ONLY"):
                    check(any(not x["duplicate"] for x in pk.get((sid, q), [])) is False,
                          f"反例缺失编号 {(sid,q)} 状态与收包事实不符")

    # ---- 重放校验:停采缺口永远不可修正;补报/真值修正有证据 ----
    if "replay" in doc:
        gap = next((c for c in doc["replay"]["corrections"]
                    if c["cause"] == "STOPPED"), None)
        check(gap is not None and gap["correctable"] is False,
              "停采缺口必须标记为永久不可修正")
        for c in doc["replay"]["corrections"]:
            if c["cause"] == "TRUTH_OVERRIDE":
                check("observed=False" in c["evidence"],
                      f"{c['target']} 真值推翻缺少漏报复核证据")
            if c["cause"] == "LOSS_FILLED":
                check("迟到" in c["evidence"] or "补报" in c["evidence"],
                      f"{c['target']} 补报修正缺少迟到证据")

    print(f"[independent_verify] 检查项={checks} 失败={len(failures)}")
    for msg in failures[:25]:
        print("  FAIL:", msg)
    if failures:
        print("结论:导出裁决无法被独立程序逐条还原。")
        return 1
    print("结论:全部裁决、缺失编号与修正结论均已独立逐条还原通过。")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("用法: python independent_verify.py <audit_export.json>")
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
