# -*- coding: utf-8 -*-
"""核验套件回归测试(仅标准库,与 tests/test_fixture.py 并列)。

覆盖题面的关键认识论不变量:
  * 两引擎(逐条 / 压缩图)在全部场景裁决一致;
  * NO_EVENT 只落在可证槽位;
  * 四类"没有观察到"成因可区分且互不混淆;
  * 合取/择一对同一过滤阻断给出相反可证性;
  * 共享缓冲不可叠加、独立缓冲可补齐;
  * 迟到补报恢复可证,仅重复帧与未补丢包不可证;
  * 半开窗口末端 = 段后首个周期时刻;
  * 双工作者屏障重放的可修正/不可修正边界。
"""
import unittest

from audit_suite.model import (
    NO_EVENT, FILTERED, LOSS_OPEN, LOSS_FILLED, DUP_ONLY, PROVABLE_STATES,
)
from audit_suite.engine_naive import NaiveEngine
from audit_suite.engine_graph import GraphEngine
from audit_suite import scenarios as sc
from audit_suite.replay import BarrierReplay, build_replay_scenario


class EngineEquivalence(unittest.TestCase):
    def _assert_same(self, ai):
        n, g = NaiveEngine(ai), GraphEngine(ai)
        for ec in ai.event_classes:
            tn, tg = n.timeline(ec.cid), g.timeline(ec.cid)
            self.assertEqual(len(tn), len(tg))
            for a, b in zip(tn, tg):
                self.assertEqual((a.time, a.state, a.provable, a.missing_seqs),
                                 (b.time, b.state, b.provable, b.missing_seqs))
            self.assertEqual(n.provable_runs(ec.cid), g.provable_runs(ec.cid))
            self.assertEqual(n.min_provable_window(ec), g.min_provable_window(ec))

    def test_small_grid(self):
        self._assert_same(sc.scenario_small_grid())

    def test_shared_buffer(self):
        self._assert_same(sc.scenario_shared_buffer())

    def test_conjunction(self):
        self._assert_same(sc.scenario_conjunction())

    def test_large_100k(self):
        self._assert_same(sc.build_large_audit())


class FourCausesDistinguished(unittest.TestCase):
    def setUp(self):
        self.eng = NaiveEngine(sc.scenario_small_grid())

    def test_state_per_seq(self):
        by_seq = {tr.seq: tr.state for tr in self.eng.slot_trace["A"]}
        self.assertEqual(by_seq[1], "PRIMARY")
        self.assertEqual(by_seq[3], FILTERED)
        self.assertEqual(by_seq[4], LOSS_FILLED)
        self.assertEqual(by_seq[5], DUP_ONLY)
        self.assertEqual(by_seq[6], LOSS_OPEN)

    def test_no_event_only_on_provable(self):
        for ec in self.eng.ai.event_classes:
            for row in self.eng.timeline(ec.cid):
                if row.state == NO_EVENT:
                    self.assertIn(NO_EVENT, PROVABLE_STATES)
                    self.assertTrue(row.provable)


class ConjunctionVsAlternative(unittest.TestCase):
    def test_filter_blocks_all_but_not_any(self):
        eng = NaiveEngine(sc.scenario_conjunction())
        all_cex = eng.shortest_counterexample(next(e for e in eng.ai.event_classes
                                                   if e.mode == "ALL"))
        any_cex = eng.shortest_counterexample(next(e for e in eng.ai.event_classes
                                                   if e.mode == "ANY"))
        self.assertEqual(all_cex["state"], FILTERED)
        self.assertEqual(all_cex["missing_seqs"], [("M", 3)])
        self.assertIsNone(any_cex)


class BufferTopology(unittest.TestCase):
    def test_shared_vs_independent(self):
        eng = NaiveEngine(sc.scenario_shared_buffer())
        by_cid = {ec.cid: eng.first_unprovable(ec.cid) for ec in eng.ai.event_classes}
        self.assertIsNotNone(by_cid["shared_buf_any"])     # 共用缓冲:择一也救不回
        self.assertIsNone(by_cid["indep_buf_any"])         # 独立缓冲:可补齐


class HalfOpenWindow(unittest.TestCase):
    def test_end_is_next_tick_not_last_slot(self):
        eng = NaiveEngine(sc.scenario_small_grid())
        ec = next(e for e in eng.ai.event_classes if e.cid == "fire_all")
        w = eng.min_provable_window(ec)
        # 槽位 t=0,4(周期 4),半开末端必须是 8 而不是 4
        self.assertEqual(w["earliest_min_window"]["end_exclusive"], 8)
        self.assertEqual(w["earliest_min_window"]["slots"], ec.required_span)


class BarrierReplayTest(unittest.TestCase):
    def test_correction_boundary(self):
        doc = BarrierReplay(build_replay_scenario()).run()
        self.assertEqual(doc["barrier_arrivals"], {"worker1": 3, "worker2": 3})
        by_target = {c["target"]: c for c in doc["corrections"]}
        # 漏报复核真值可据实修正;过滤/重复/未补/停采不可修正
        self.assertTrue(by_target["A#seq4@t=12"]["correctable"])
        self.assertEqual(by_target["A#seq4@t=12"]["cause"], "TRUTH_OVERRIDE")
        self.assertFalse(by_target["A#seq3@t=8"]["correctable"])
        self.assertFalse(by_target["A 班表缺口 [9,12)"]["correctable"])
        # 阶段 0 历史视域收敛,不应把未来槽位判成丢包
        phase0 = doc["phases"][0]
        self.assertTrue(all("全视域可证" in c for c in phase0["conclusions"]))


if __name__ == "__main__":
    unittest.main()
