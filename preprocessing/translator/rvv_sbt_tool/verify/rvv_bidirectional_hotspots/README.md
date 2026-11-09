# 双向 RVV 辅助热点与全状态回归

三个点积函数用于局部 profiling 与逐指令回归；主 GEMM 夹具见
[`ggml_gemm_q3_K_64x1_q8_K` 四形状、8线程](../rvv_q3_gemm/README.md)。
翻译按单条源指令读取、执行并提交模拟状态。历史原始数据和性能报告单独归档，
不随源码分发；下列工具需要实际输入和目标环境，源码检出不代表历史测量已复现。

| 短名 | 提取函数 | 源指令数 |
|---|---|---:|
| f32 | `ggml_vec_dot_f32` | 22 |
| f16 | `ggml_vec_dot_f16` | 23 |
| q5 | `ggml_vec_dot_q5_0_q8_0_generic` | 159 |

历史实验源 ELF 身份见[验证记录](../../../../../docs/validation/measured-artifacts.json)；以下固定地址与提取数据只适用于该输入。
反汇编及指纹见 [source-snapshot.json](source-snapshot.json)。保留完整标量控制流，
函数内部跳转按源PC重新绑定局部标签；不支持的提取依赖在生成时拒绝。

夹具使用一个线程、`nrc=1`、N=256/2048/8192。当前运行脚本按 K3 的
正向 CPU0/X100、VLEN256、2.2GHz 和反向 CPU8/A100、VLEN1024、1.8GHz 检查环境。
计时使用 CLOCK_MONOTONIC_RAW，先检查独立参考、输入和 canary。
其他机器需要先核对这些环境约束；点积结果不能替代主 GEMM 的四形状测量。

生成当前翻译与逐指令状态门禁：

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0 PYTHONPATH=.:src \
  python3 verify/rvv_bidirectional_hotspots/prepare.py \
  --sources verify/rvv_bidirectional_hotspots/source-snapshot.json --out /path/to/payload
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:src \
  python3 verify/rvv_bidirectional_hotspots/statecheck.py \
  --direction forward --out /path/to/state-forward
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:src \
  python3 verify/rvv_bidirectional_hotspots/statecheck.py \
  --direction reverse --out /path/to/state-reverse
```

将生成的 payload 放入符合上述条件的目标环境，在该目录执行构建、检查和测量：

```sh
python3 run.py build
python3 run.py check
python3 run.py pilot
python3 run.py measure --samples 50
```

比较两个源码版本时，用 `prepare.py --translator-root` 分别在实验目录的
`baseline/` 与 `optimized/` 下生成并构建两份 payload，再用
`paired.py --baseline /path/to/experiment/baseline --candidate /path/to/experiment/optimized`
交错运行。`summarize.py /path/to/experiment` 读取 `baseline/measure.jsonl` 和
`optimized/paired.jsonl`；它要求完整的基线组合和50对样本，不能仅用一个源码目录
生成历史统计。

`statecheck.c` 比较整个模拟状态、相关内存、非输出GPR/FPR、标量输出、FCSR、
实际vcsr/vstart及栈/状态/内存canary。先在源核运行native生成reference，再在目标核
运行candidate比较。目标物理向量临时组遵守现有clobber合同，源逻辑向量状态逐条提交。
原生参考和执行日志需要实际运行后取得，并与当次环境、源码及二进制指纹一起保存。

### Active batch-state protocol

New timing records carry `protocol="batch-fcsr-v2"`. Each batch clears `fflags`
after its start-clock conversion and snapshots `fcsr` immediately after the kernel
loop, before the end-clock conversion. This validates the measured kernel flags
without confusing them with harness floating-point work. The two CSR operations
are per batch and are included in the timing protocol. Paired manifests include
the selected measurement plan and
remain `complete=false` until every requested pair has succeeded.
