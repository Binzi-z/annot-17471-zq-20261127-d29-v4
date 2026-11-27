# 审计空窗的观测覆盖核验

题面见 `task/PROMPT.txt`。本套件用 **Windows Python 3.12 标准库(零第三方依赖)** 做离线核验,
回答一个事故复盘的核心问题:在哪些区间观测面是完整的、可以下"未发现此类行为"的结论,
哪些区间不能,以及不能的**确切成因**。

## 核心原则(认识论约束)

时间统一为整数格,班表与采样周期均为左闭右开半开区间 `[start, end)`。
期望槽位与连续编号由班表、采样周期、相位**确定性推导**,收包日志只负责对照。

"没有观察到"被拆成必须分别解释的状态,只有第一种可下"未发现"结论:

| 状态 | 含义 | 可证性 |
|---|---|---|
| `NO_EVENT` | 收到独立首帧且不含该类别 | 可证"未发现" |
| `EVENT_PRESENT` | 收到独立首帧且含该类别 | 事件在场 |
| `STOPPED` | 班表外/两班之间停采 | 不可证 |
| `FILTERED` | 该类别被过滤策略丢弃 | 不可证 |
| `LOSS_OPEN` | 期望编号缺帧且复核时点未补 | 不可证 |
| `LOSS_FILLED` | 丢包后迟到补报,可证性恢复 | 可证 |
| `DUP_ONLY` | 只有采集器重复帧、无独立首帧 | 不可证 |

合取(`ALL`,所有必需通道同周期可证)与择一(`ANY`,任一通道可证即可)在
`EventClass.mode` 中区分;同一类别可同时存在两条约束,故每条约束有唯一 `cid`。

## 目录与运行

```
audit_suite/
  model.py          数据结构 + 期望槽位/编号推导(纯规格,两引擎与验证器共同遵循)
  engine_naive.py   引擎A:原始逐条检查,保留逐条轨迹
  engine_graph.py   引擎B:RLE 压缩覆盖图 + bisect 定位(精确 recv 存旁路表,不参与压段)
  scenarios.py      小网格枚举场景 + 十万条确定性合成 + 单项采样策略变异
  replay.py         双工作者固定屏障(threading.Barrier)交错重放
run_audit.py        主编排:跑全部场景、基准、重放,导出 JSON 并子进程调用验证器
independent_verify.py  独立验证器:不 import 包内模块,自行重算后逐条还原导出裁决
tests/              unittest 回归(含原有 fixture 布局测试)
```

```powershell
python run_audit.py                 # 端到端,产出 audit_report.json 与 audit_export.json
python independent_verify.py audit_export.json   # 独立程序逐条还原(退出码 0 即通过)
python -m unittest discover -s tests -v          # 11 项回归测试
```

## 各项交付与对应结论位置(`audit_report.json`)

1. **四类成因分别解释** → `2_four_causes`(无事件/停采/过滤/仅重复,另含未补丢包与补报)。
2. **每类事件最小可证窗口与首个不可证点** → `3_min_windows_and_first_unprovable`;
   `earliest_min_window` 给恰好 `required_span` 个连续可证槽位的最早半开窗口,
   末端严格为段后首个周期时刻(如槽位 t=0,4、周期4 → 窗口 `[0,8)`)。
3. **最短首个不可证反例与缺失编号** → `4_counterexamples`、`5_conjunction_vs_alternative`;
   合取在 t=8 被单通道过滤阻断(缺失 `M#seq3`),同类别择一约束则全程可证。
4. **独立程序逐条还原** → `independent_verify.py` 重算槽位数学,逐条比对两套引擎的
   时间线、状态、缺失编号、反例,并做认识论硬校验(NO_EVENT 必落在可证行;
   缺失编号与其状态自洽)。
5. **十万条合成收包摘要** → `7_benchmark_100k`:两引擎逐条裁决一致,
   报告压缩段数/槽位数/压缩比、各自耗时与加速比。
6. **改一项采样策略触及的窗口** → `7_benchmark_100k.strategy_touch`,
   分别统计周期/相位/班表边界/过滤时点四种单参数变异导致端点变化的可证窗口数。
7. **实采漏报复核来源** → `6b_missed_report_truth_ledger` 与重放真值台账:
   补报帧不含该类别时,仅凭帧只能下可证"未发现",必须由独立台账推翻。
8. **共享 vs 独立缓冲** → `6_buffer_review_missed_report`:
   共享缓冲中断同时打穿两通道,**择一也不能叠加**;独立缓冲下未中断通道可补齐空窗。
9. **双工作者固定屏障重放** → `8_barrier_replay`:三阶段 cutoff 视图重放历史
   "未观察到"结论;过滤生效、丢包补入、真值接入分别给出可据实修正/不可修正,
   班表停采缺口任何策略都无法补齐。

所有合成数据由固定种子 `random.Random(20261128)` 生成,任意机器重跑结果一致。
