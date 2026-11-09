# SPDX-License-Identifier: Apache-2.0
import re

import pytest

from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.frontend.parser import AsmParser
from rvv_sbt_rvv1024 import translate
from single_entry_model import execute


CASES = (
    ("vmacc.vx v30,a1,v5", "sew=16,lmul=1", 0xce),
    ("vand.vi v31,v27,15", "sew=8,lmul=0.5", 0xc5),
    ("vsrl.vx v5,v5,t0", "sew=8,lmul=0.5", 0xc5),
)


def lower(command, shape):
    instruction = AsmParser().parse_string(command)[0]
    state = StateTracker(vlenb=32)
    state.apply_init_vtype(shape)
    dispatcher = RVV1024Dispatcher()
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout())
    return dispatcher.lower(context, dispatcher.plan(context))


@pytest.mark.parametrize("command,shape,target_vtype", CASES)
@pytest.mark.parametrize("source_vlenb,hardware_vlenb,source_start", (
    (32, 128, 0), (32, 128, 1), (31, 128, 0), (32, 127, 0), (128, 32, 16),
))
def test_prefetch_restores_every_cold_csr_combination_before_vector_data(
    command, shape, target_vtype, source_vlenb, hardware_vlenb, source_start,
):
    result = lower(command, shape)
    base = 0x40000
    expected_accept = (source_vlenb, hardware_vlenb, source_start) == (32, 128, 0)
    for vl in range(17):
        for source_vcsr in range(8):
            for hardware_vcsr in range(8):
                memory = {base + 0x1000: source_start, base + 0x1018: source_vcsr,
                          base + 0x1020: vl, base + 0x1030: source_vlenb}
                csrs = {"vlenb": hardware_vlenb, "vcsr": hardware_vcsr,
                        "vstart": 19, "vtype": 1 << 63, "vl": 127, "fcsr": 0x6f}
                trapped, registers, after_memory, after_csrs = execute(
                    result.assembly_lines, {"t6": base, "t0": 7, "a1": 9}, memory, csrs,
                    stop_before_vector_data=True,
                )
                assert trapped is not expected_accept
                assert after_memory == memory
                assert registers["t6"] == base
                expected_csrs = dict(csrs)
                if expected_accept:
                    expected_csrs.update(vl=vl, vtype=target_vtype, vstart=0, vcsr=source_vcsr)
                assert after_csrs == expected_csrs


@pytest.mark.parametrize("command,shape,target_vtype", CASES)
def test_prefetch_uses_declared_clobbers_and_one_source_vl_load(command, shape, target_vtype):
    result = lower(command, shape)
    output = "\n".join(result.assembly_lines)
    guard_page = re.search(r"ld\s+(\w+),\s*48\((\w+)\).*CSR.vlenb", output)
    source_vl = re.search(r"ld\s+(\w+),\s*32\((\w+)\).*CSR.vl", output)
    assert guard_page and source_vl and guard_page.groups() == source_vl.groups()
    assert result.clobbered_gprs == frozenset(source_vl.groups())
    assert len(re.findall(r"(?m)^\s*li\s+\w+,\s*0x1000", output)) == 1
    assert len(re.findall(r"# 源 CSR.vl$", output, re.M)) == 1
    assert len(re.findall(r"(?m)^\s*vsetvli\s", output)) == 1
    assert output.index("CSR.vstart") < source_vl.start() < output.index("vsetvli") < output.index("CSR.vcsr")
    assert not re.search(r"(?m)^\s*csrw\s+vstart,", output)
    data_load = re.search(r"(?m)^\s*vle\d+\.v\s", output)
    assert data_load and output.index("csrw    vcsr") < data_load.start()


@pytest.mark.parametrize("command,shape", (
    ("vmacc.vx v8,t6,v16", "sew=16,lmul=1"),
    ("vmacc.vx v8,sp,v16", "sew=16,lmul=1"),
    ("vsrl.vx v8,v16,t6", "sew=8,lmul=0.5"),
    ("vsrl.vx v8,v16,sp", "sew=8,lmul=0.5"),
))
def test_prefetch_keeps_guest_scalar_aliases_and_balanced_spills(command, shape):
    output = translate(AsmParser().parse_string(command), init_vtype=shape, raw=True)
    saves = re.findall(r"(?m)^\s*sd\s+(\w+),\s*(\d+)\(sp\)$", output)
    restores = re.findall(r"(?m)^\s*ld\s+(\w+),\s*(\d+)\(sp\)$", output)
    assert all(saved in restores for saved in saves)
    operation = re.search(r"(?m)^\s*" + re.escape(command.split()[0]) + r"\s+(.+)$", output)
    assert operation and not re.search(r"\b(?:t6|sp)\b", operation[1])
