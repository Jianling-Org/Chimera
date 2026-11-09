# SPDX-License-Identifier: Apache-2.0
"""Canonical A100 IME forms and exact words from profile v0.6.

These helpers encode operands; they do not certify hardware legality. In
particular, overlap cases remain encodable so the probe can measure them.
"""

from dataclasses import dataclass

_SIGNEDNESS = {"u": 0, "us": 1, "su": 2, "": 3}
_DT = {"i4": 2, "i8": 3}
_HP_VARIANT = {"u": 3, "": 4, "su": 5, "us": 6}
_LAYOUT = {
    "smt.vpack.vv": 0x6600002B,
    "smt.vupack.vv": 0x6600402B,
    "smt.vnpack.vv": 0x6200002B,
    "smt.vnspack.vv": 0x6200402B,
    "smt.vnpack4.vv": 0x4200002B,
    "smt.vnspack4.vv": 0x4200402B,
}


def _integer(value, low, high, name):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")


@dataclass(frozen=True)
class Form:
    id: str
    mnemonic: str
    family: str
    dtype: str
    suffix: str
    slide: int
    destination_count: int
    immediates: tuple[int, ...]

    def raw_reserved(self, imm=0):
        """Identify encodable Int4 sparse mask segments not defined by v0.6."""
        _integer(imm, 0, 7, "imm")
        if imm not in self.immediates:
            raise ValueError(f"{self.id} does not encode immediate {imm}")
        return self.family == "sp" and self.dtype == "i4" and imm >= 2

    def encode(self, vd=16, vs1=4, vs2=8, aux=0, imm=0):
        for name, value in (("vd", vd), ("vs1", vs1), ("vs2", vs2)):
            _integer(value, 0, 31, name)
        if self.destination_count == 2 and vd % 2:
            raise ValueError(f"{self.id} requires an even vd")
        if (self.family in {"slide", "sp"} or self.family == "fp" and self.slide) and vs1 % 2:
            raise ValueError(f"{self.id} requires an even vs1")
        _integer(aux, 0, 1, "aux")
        if self.family not in {"sp", "hp"} and aux:
            raise ValueError(f"{self.id} does not encode an auxiliary register")
        self.raw_reserved(imm)

        registers = (vs2 << 20) | (vs1 << 15) | (vd << 7)
        if self.family == "layout":
            return _LAYOUT[self.mnemonic] | registers | (imm << 12)
        if self.family == "fp":
            _integer(self.slide, 0, 3, "slide")
            return 0x9E00002B | registers | ((4 + self.slide) << 12)
        if self.dtype not in _DT:
            raise ValueError(f"{self.id} requires i4 or i8")
        if self.suffix not in _SIGNEDNESS:
            raise ValueError(f"{self.id} has no integer signedness encoding")
        common = (1 << 31) | (_DT[self.dtype] << 29) | registers | 0x2B
        sign = _SIGNEDNESS[self.suffix] << 12
        if self.family == "base":
            return common | (1 << 25) | sign
        if self.family == "slide":
            if self.dtype != "i8":
                raise ValueError("integer sliding forms only define i8")
            _integer(self.slide, 1, 3, "slide")
            # Both slide bits occupy otherwise unavailable register/function
            # positions. An odd vs1 would change the selected instruction.
            return common | (1 << 26) | (1 << 25) | ((self.slide - 1) << 14) | sign
        if self.family == "sp":
            # Odd vd/vs1 are not separate register cases: their low positions
            # carry imm2. Keep even register operands and encode imm explicitly.
            return common | (2 << 26) | (aux << 25) | sign | ((imm >> 1) << 15) | ((imm & 1) << 7)
        if self.family == "hp":
            return common | (_HP_VARIANT[self.suffix] << 26) | (aux << 25) | (imm << 12)
        raise ValueError(f"unknown IME family: {self.family}")

    def asm(self, vd=16, vs1=4, vs2=8, aux=0, imm=0):
        self.encode(vd=vd, vs1=vs1, vs2=vs2, aux=aux, imm=imm)
        operands = [f"v{vd}", f"v{vs1}", f"v{vs2}"]
        if self.family in {"sp", "hp"}:
            operands += [f"v{aux}", str(imm)]
        elif self.family == "layout":
            operands.append(str(imm))
        if self.family in {"base", "slide", "sp", "hp"}:
            operands.append(self.dtype)
        return f"{self.mnemonic} " + ", ".join(operands)


def forms():
    result = []

    def add(mnemonic, family, dtype, suffix="", slide=0, destination_count=2, immediates=(0,)):
        identity = mnemonic.removeprefix("smt.").replace(".", "_")
        if dtype in _DT:
            identity += "_" + dtype
        result.append(
            Form(
                identity,
                mnemonic,
                family,
                dtype,
                suffix,
                slide,
                destination_count,
                tuple(immediates),
            )
        )

    for dtype in ("i4", "i8"):
        for suffix in ("", "u", "us", "su"):
            add("smt.vmadot" + suffix, "base", dtype, suffix)
    for slide in (1, 2, 3):
        for suffix in ("", "u", "us", "su"):
            add(f"smt.vmadot{slide}{suffix}", "slide", "i8", suffix, slide)
    for family in ("sp", "hp"):
        for dtype in ("i4", "i8"):
            for suffix in ("", "u", "us", "su"):
                add(
                    f"smt.vmadot{suffix}.{family}",
                    family,
                    dtype,
                    suffix,
                    destination_count=1 if family == "hp" else 2,
                    immediates=range(8 if family == "hp" else 4),
                )
    for slide in range(4):
        add(f"smt.vfwmadot{slide or ''}", "fp", "current_uncontrolled", slide=slide)
    for mnemonic in _LAYOUT:
        add(
            mnemonic,
            "layout",
            "vtype",
            destination_count=2 if mnemonic in {"smt.vpack.vv", "smt.vupack.vv"} else 1,
            immediates=range(4),
        )
    return result


def check_goldens():
    """Cross-check representative words against LLVM's xsmtvdotii-valid.s."""
    inventory = {form.id: form for form in forms()}
    assert len(inventory) == 46
    goldens = (
        ("vmadot_i4", dict(vd=0, vs1=31, vs2=2), 0xC22FB02B),
        ("vmadot_i8", dict(vd=0, vs1=31, vs2=2), 0xE22FB02B),
        ("vmadot1_i8", dict(vd=0, vs1=2, vs2=4), 0xE641302B),
        ("vmadot_sp_i4", dict(vd=16, vs1=2, vs2=8, aux=0, imm=1), 0xC88138AB),
        ("vmadot_sp_i8", dict(vd=16, vs1=2, vs2=8, aux=1, imm=2), 0xEA81B82B),
        ("vmadot_hp_i4", dict(vd=16, vs1=2, vs2=8, aux=0, imm=3), 0xD081382B),
        ("vmadot_hp_i8", dict(vd=16, vs1=2, vs2=8, aux=1, imm=4), 0xF281482B),
        ("vfwmadot", dict(vd=2, vs1=4, vs2=6), 0x9E62412B),
        ("vfwmadot1", dict(vd=2, vs1=4, vs2=6), 0x9E62512B),
        ("vnpack_vv", dict(vd=1, vs1=3, vs2=5, imm=1), 0x625190AB),
        ("vpack_vv", dict(vd=2, vs1=4, vs2=5, imm=1), 0x6652112B),
        ("vupack_vv", dict(vd=2, vs1=4, vs2=5, imm=1), 0x6652512B),
    )
    for identity, operands, expected in goldens:
        actual = inventory[identity].encode(**operands)
        assert actual == expected, (identity, operands, hex(actual), hex(expected))
