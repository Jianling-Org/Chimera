# 双向 RVV 主 Q3_K GEMM 验证

本目录提供 `ggml_gemm_q3_K_64x1_q8_K` 的提取输入、双向翻译、构建、运行和
统计工具。三个辅助点积函数见 [rvv_bidirectional_hotspots](../rvv_bidirectional_hotspots/README.md)。
历史原始数据和性能报告单独归档，不随源码分发；运行这些工具需要实际参考输入和
符合脚本约束的目标环境，检出源码本身不代表复现了历史性能。

| 用途 | M×N×K | 每个 worker 的 nr/nc |
|---|---|---|
| FFN gate/up | 32×5632×2048 | 32/704 |
| FFN down | 32×2048×5632 | 32/256 |
| Attention Q/output | 32×2048×2048 | 32/256 |
| Attention K/V | 32×256×2048 | 16/64 |

夹具使用8线程静态列/行分块、Q3_Kx64/Q8_Kx4量化布局、固定 seed、独立参考和
`bs=N+16`。当前运行脚本按 K3 环境检查：正向模拟源 VLEN1024，目标为
CPU0–7/X100、VLEN256、2.2 GHz；反向模拟源 VLEN256，目标为
CPU8–15/A100、VLEN1024、1.8 GHz。其他机器需要先核对脚本的 affinity、VLEN
与频率约束，不能直接套用这些目标参数。

历史实验输入身份见[验证记录](../../../../../docs/validation/measured-artifacts.json)。该输入的函数入口 `0x5ad99e`，1140条指令、356条RVV指令、3580B机器码。
当前提取与历史、IME比较中复用的原生 RVV kernel 机器码逐字节相同。
`prepare.py` 根据 [workload.json](workload.json) 核对提取的机器码指纹。
同一函数在源 VLEN1024/256 下分别走 VL64/VL16 分支，保持两种源语义。

翻译按源 PC 重新绑定局部标签，并逐条提交模拟状态。准备阶段使用严格模式，
遇到不支持的提取依赖或指令会拒绝。生成物是否能构建、执行并通过状态检查，
需要在相应目标环境中实际验证。

夹具计时包含 kernel 与 LLVM OpenMP 调度，packing、TLS 初始化、环境门禁和
校验在计时外。使用 CLOCK_MONOTONIC_RAW、3次预热、独立 pilot 校准约100ms批次、
50个保留样本。
计时前后核对每worker的CPU、单核affinity、硬件vlenb、频率和未重置的TLS canary。

先准备与 `workload.json` 指纹一致的四份 `.ref` 独立参考，再生成当前翻译。
这些参考文件不包含在源码分发中，`--references` 必须指向实际输入目录：

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0 PYTHONPATH=.:src \
  python3 verify/rvv_q3_gemm/prepare.py --references /path/to/historical \
  --out /path/to/payload
```

在板端独立目录编译。`kernel.S`通过incbin保留原生机器码：

```sh
gcc -march=rv64gcv_zfh_zvfh_zba_zbb_zbs_zfa_zicond_zihintntl -mabi=lp64d -c kernel.S -o native-kernel.o
gcc -march=rv64gcv_zfh_zvfh_zba_zbb_zbs_zfa_zicond_zihintntl -mabi=lp64d -c forward.S -o forward-kernel.o
gcc -march=rv64gcv_zfh_zvfh_zba_zbb_zbs_zfa_zicond_zihintntl -mabi=lp64d -c reverse.S -o reverse-kernel.o
sh build.sh "$PWD/native-kernel.o" "$PWD/forward-kernel.o" "$PWD/reverse-kernel.o" 3
python3 run.py --implementations native256 native1024 forward reverse --phase pilot
sh build.sh "$PWD/native-kernel.o" "$PWD/forward-kernel.o" "$PWD/reverse-kernel.o" 50
python3 run.py --implementations forward reverse --phase full
```

取得目标环境生成的完整50样本记录后，在本机计算统计：

```sh
python3 verify/rvv_q3_gemm/summarize.py /path/to/results
```

统计保留慢样本。跨方向耗时包含目标硬件和源 VLEN 分支差异，比较版本时应在同一
方向、同一输入及硬件条件下交错测量。函数参考/canary 门禁与逐指令全状态差分
分别运行，主函数输出检查不能替代寄存器、CSR 回归。


进程内消融使用两套独立 TLS 状态和 AB/BA 顺序。先以 `--translator-root` 指定优化前源码生成基线对象，候选对象使用当前源码生成。板端在同一 payload 目录中执行：

```sh
sh build_paired.sh forward /path/to/baseline-forward.o /path/to/candidate-forward.o 50
python3 run_paired.py --direction forward --samples 50
sh build_paired.sh reverse /path/to/baseline-reverse.o /path/to/candidate-reverse.o 50
python3 run_paired.py --direction reverse --samples 50
```

两份对象只重命名函数和 TLS 符号，并统一 `.text` 为4 KiB入口对齐；两份独立 TLS 状态对象均按 4 KiB 对齐，控制布局差异。原对象保留。每个样本单独核对所有 worker 和输出/输入/canary，原始 batch 时间与每次调用时间均保留。20对消融将 build 和 run 的样本数都改为20。计算配对统计：

```sh
python3 verify/rvv_q3_gemm/summarize_paired.py /path/to/results
```

主 GEMM 的逐指令 MAC 门禁通过 `statecheck.py` 生成 C、native/translated 汇编、case 清单和指纹：

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0 python3 verify/rvv_q3_gemm/statecheck.py \
  --direction forward --out /path/to/state-forward
PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0 python3 verify/rvv_q3_gemm/statecheck.py \
  --direction reverse --out /path/to/state-reverse
```

源原生参考需要在对应源核生成，再在对应目标核运行候选进行比较。参考文件应放在
板端 ext4。正向非零模拟 `vstart` 使用独立 scalar restart oracle，并以原生零
`vstart` 情形交叉检查。每次运行应保留实际工具链、环境、输入指纹和原始结果；
历史归档不替代当前生成物的执行检查。
