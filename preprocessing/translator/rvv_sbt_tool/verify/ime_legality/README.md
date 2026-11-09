# A100 IME 验证工具

本目录保存 A100 原生 IME 与正式 RVV 展开序列的差分工具和指令配置矩阵生成器。
生产入口和支持合同见 [IME_RVV.md](../../docs/IME_RVV.md)；独立 C 参考及 QEMU 执行见
[ime_rvv](../ime_rvv/README.md)。

## 当前状态

- 已登记 **46 种指令形式、34 个助记符**，每条独立按严格 1:N 展开。
- 目标为 VLEN=1024、合法 vtype、零 vstart 和可用 ABI 栈。普通/滑窗 Int8 支持 m1、mf4；其余族只支持 m1。
- HP/FP 必须声明 `float_format="fp16"` 或 `"bf16"`。声明不切换硬件格式，也不自动跟随机器模式变化。
- **BF16 是软件候选支持**，不承诺原生 BF16 等价；独立参考和目标 RVV 检查不能替代原生格式确认。
  工具链的 `mcpm` 别名编码为 `0x7c1`，用户态读该编码会 SIGILL；其硬件 BF16 位义和安全切换接口仍未确认。

## 代码与工具

| 位置 | 职责 |
|---|---|
| `src/riscv/extensions/spacemit_ime/` | 生产校验、lowering 和寄存器帧；不依赖本验证目录 |
| `encoding.py` | 46 种形式的操作数编码，与 LLVM 编码金样核对 |
| `probe.c`、`assembly.py` | 原生单指令执行、精确 fault 恢复和完整状态捕获 |
| `probe_support.py` | 各正式差分套件共用的构建、控制器生成和原始状态读取 |
| `cases.py` | 生成配对执行的请求状态和用例清单 |
| `narrow_diff.py`、`integer_layout_diff.py`、`mf4_diff.py` | 窄化、整数/pack/upack、mf4 的正式差分 |
| `sp_diff.py`、`hp_diff.py`、`fp_diff.py` | 稀疏、缩放、浮点的正式差分 |
| `floating_reference.py` | 独立整数浮点 oracle；不调用生产算法 |

正式套件保留原脚本入口，共用 `probe_support.py`；各族覆盖和结果断言仍由对应套件负责。

## 差分最低检查

成功案例使用相同原始输入，比较全部 32 个向量寄存器；非目的字节、GPR、FPR、sp 和配置 CSR 必须保持。
HP/FP 还必须精确满足 `fflags = old_flags | raised_flags` 并保留 frm。
拒绝只接受精确待测 PC 或已识别的 guard PC，任意 fault、超时、缺少成功状态、数量或哈希不符都失败。
全 VL 指所有实际 `VL=0..VLMAX`；写入请求后的 WARL 读回单独记录。

## 复现与维护边界

从模块根目录运行工具，并显式指定本次输出目录，例如：

```sh
python3 verify/ime_legality/integer_layout_diff.py prepare --out /tmp/ime-integer-layout
```

将准备目录复制到 Linux/RISC-V 板端，在 K3 的 CPU 8 上执行整数套件的 pilot：

```sh
cd /tmp/ime-integer-layout
gcc -O2 -march=rv64gcv -mabi=lp64d paired_probe.c runner.S -o paired-probe
taskset -c 8 ./paired-probe pilot/cases.tsv pilot-native.jsonl pilot-native.states translated.bin sequences.tsv 0
taskset -c 8 ./paired-probe pilot/cases.tsv pilot-translated.jsonl pilot-translated.states translated.bin sequences.tsv 1
```

将原始结果放回准备目录后，在模块根目录复核。

```sh
python3 verify/ime_legality/integer_layout_diff.py analyze --out /tmp/ime-integer-layout --prefix pilot
```

完整整数套件用 `cases.tsv` 和 `full-*` 文件名。HP/FP 的 `generate` 和 `build`
需指定格式，其生成的控制器还接收对应批次的 `inputs.bin`。各族参数见 `--help`。
重跑使用新目录，记录本次输入、原始输出、源码哈希和工具版本。
历史板级原始结果已单独归档，不随源码分发；检出源码本身不代表已经完成目标机验证。

寄存器、数据和 CSR 是分轴及关键组合扫描，不是所有输入位模式或完整笛卡尔积的证明。
板端复现需要确认实际 CPU、硬件配置和源浮点格式，单次检查不覆盖所有芯片修订、并发信号或跨核迁移压力。
完整状态保证针对源指令结束边界；展开中段恢复、unwind、Runtime 迁移和任意大型应用集成仍在合同外。
原生非法的 layout 目的/源重叠保留为软件扩展，由 QEMU 检查，不承诺相同 trap。
