<!-- SPDX-License-Identifier: Apache-2.0 -->

# 双向 RVV 冷热双入口

## RVV256 到 RVV1024 的入口与状态合同

每条源指令仍独立完成并提交完整的源寄存器、CSR 和内存效果。源向量寄存器的
权威副本仍是紧凑的 32 B × 32 状态区，状态对象和 CSR 布局不变。

- 冷入口独立检查源/目标 vlenb、源 vstart，恢复硬件 vcsr，并从已提交状态建立缓存。
- 热入口仅接受已证明满足条件的内部边。缓存是已提交状态的副本，写操作立即提交，
  不跨源指令延迟写回。普通 handler 执行后修复它影响的缓存槽位。
- v7 保存完整源 VL。私有执行配置为 e8/mf8、e16/mf4、e32/mf2 或 e64/m1，
  VLMAX=16、TU/MU。源 VL≤16 的已选形态可省去重复 `vset` 和 VL 临时 GPR；
  大 VL 的完整值仍由状态区和 v7 保存，不以硬件选择的短 VL 替代。
- store、向量 CSR 写、tp 写和不保持条件的标量结果转回冷入口。

`translate()`、`translate_function()` 和 `translate_program()` 自动选择符合条件的
函数。raw/helper、含调用或未知跳转、局部跳转超范围、需要跨函数恢复 veneer 的函数
继续走单入口。程序末尾的跨函数 fallthrough 也保持原路径。双入口尺寸上界仍须小于
1 MiB−64。程序热 `ret` 跳到同源 PC 的冷 `ret`，共用现有查询和 no-link 元数据。

## RVV1024 到 RVV256 的入口

两向复用 `translation/dual_entry.py` 的入口图，后端各自定义 ready 条件和符号前缀。
正向使用 `chimera_rvv256_warm_*`，同样导出 ABI v2 的反向别名。热边可复用已提交的
源 vstart=0；store、CSR 写和 tp 写使后续回到冷入口。冷入口保留原有非零 vstart
检查或已支持的 MAC 后缀语义，逐指令提交不变。

默认正向不缓存跨指令数据。采用紧凑静态配置、CSR 页基址复用、等价 VLMAX 编码比较，
并让 Initial-Exec TLS 装载与寄存器保存重叠。

## Offset-map ABI v2

有别名时生成 ABI v2，无别名时生成原 ABI v1。原始地址到译后地址的正向表始终指向
冷入口；反向表允许冷入口、热入口和函数入口 stub 指回同一个源 PC。

offline 导出、发布校验、重建回读、Runtime 加载和注册表均支持 v1/v2。
每个 variant 必须且只能有一份 offset-map ELF，manifest ABI 必须匹配 ELF 中的
ABI 值。别名必须关联已有的 canonical entry，反向地址不得冲突。
安全点补丁对同一个安全源 PC 的冷/热入口和 stub 一并处理。

新产物需要配套 Runtime，旧 Runtime 只接受 ABI v1。状态 TLS ABI 没有改变。

## 热 MAC 两 GPR 复用

在源 vstart 已为零的 e16/m1 `vmacc.vx` 热路径中，设置目标 vtype 后复用 VL 临时 GPR
作为源地址，并用另一个 GPR 保留目的地址；结果仍在当前源指令内立即写回。冷入口的非零
vstart 后缀执行保持原样。

## 当前验证与边界

本地验证包括缓存/配置/入口回归、offset-map 与安全点集成、重建后别名保留、
Runtime 的 module registry 和 translation control C 测试，以及 bare-metal QEMU
的 VLEN256 原生与 VLEN1024 译后对照。QEMU 对照覆盖 VL=0/1/7/16、分支循环、
掩码操作、缓存和普通 handler 交替，以及污染硬件向量状态与 CSR 后的中间冷入口重入；
比较全部 32 个源向量寄存器和完整源 CSR 区域。该夹具验证非 TLS 状态寻址和指令边界的执行语义。
