# 翻译器已知问题

## 共享对象中跨函数翻译调用的重定位（源码已修复，目标机未验收）

状态：源码层面已修复（`8ad8348d1`，2026-10-11）；旧译后产物需重新生成；目标机链接/加载未在本仓验收。

使用 `-fPIC -shared` 编译翻译后的汇编时，指向全局翻译函数的直接
`jal *_translated` 曾产生无效的 RISC-V 重定位：

```text
relocation R_RISCV_JAL against `*_translated' which may bind externally can not be used when making a shared object
```

原因是翻译目标符号具有全局可见性，可能被外部抢占，`R_RISCV_JAL` 的直接
跳转范围和绑定约束因此不满足。

**当前实现**：跨函数跳转不再发射直接 `jal`，而是发射 `call <name>_translated`，
同时给每个翻译函数定义加 `.protected` 可见性
（`src/riscv/extensions/rvv/translation/emitter.py`），使库内调用绑定到当前
翻译库自身。回归测试 `tests/test_translated_symbol_binding.py` 断言：
protected 时 ELF 符号为 `FUNC/GLOBAL/PROTECTED`，且
`callee_translated` 等内部函数**不**出现在 `R_RISCV_JUMP_SLOT` 重定位中。
该测试需要 `ld.lld` 和 Linux ELF 动态加载器，环境缺失时整组跳过。

**尚未完成的部分**（不要因为源码里出现 `.protected` 就当作全部关闭）：

- 修改前生成的译后 `.so` 和 offset-map 必须重新生成才能拿到该修复；
- 上述断言在宿主机交叉链接层面成立，不等于已在本仓完成 RISC-V 目标机的
  共享对象链接、动态加载和多线程验证；
- `Runtime` 侧的 PLT/IFUNC 与迁移路径有各自的合同，需分别验收，不能由本
  条目的源码修复替代。

在目标机链接和加载验证完成前，不要把本地汇编生成成功当作共享对象可链接，
也不要把该问题混入普通 handler 支持统计。
