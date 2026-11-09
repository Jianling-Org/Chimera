# SPDX-License-Identifier: Apache-2.0
"""Write requested-state cases and their metadata for the native probe."""

import json

FAMILIES = {"base": 1, "slide": 2, "sp": 3, "hp": 4, "fp": 5, "layout": 6}
MAX_AVL = (1 << 64) - 1


class Writer:
    def __init__(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        self.tsv = (directory / "cases.tsv").open("w")
        self.meta = (directory / "cases.jsonl").open("w")
        self.count = 0

    def add(
        self,
        form,
        *,
        axis,
        sew=32,
        lmul=0,
        policy=0,
        avl=MAX_AVL,
        start=0,
        vcsr=0,
        fcsr=0,
        pattern=1,
        vd=16,
        a=4,
        b=8,
        aux=0,
        imm=0,
        dump=False,
        vtype=None,
    ):
        vt = (sew.bit_length() - 4) * 8 + lmul + policy if vtype is None else vtype
        word = form.encode(vd=vd, vs1=a, vs2=b, aux=aux, imm=imm)
        family = FAMILIES[form.family] + (16 if form.dtype == "i4" else 0) + (32 if form.slide else 0)
        count = form.destination_count
        if form.family in {"hp", "fp"} and pattern == 1:
            pattern = 0
        assembly = form.asm(vd=vd, vs1=a, vs2=b, aux=aux, imm=imm)
        self.tsv.write(
            f"{self.count} {word:08x} {vt:x} {avl} {start} {vcsr} {fcsr} "
            f"{pattern} {vd} {count} {a} {b} {aux} {family} {int(dump)}\n"
        )
        self.meta.write(
            json.dumps(
                {
                    "index": self.count,
                    "form": form.id,
                    "axis": axis,
                    "assembly": assembly,
                    "word": f"{word:08x}",
                    "sew": sew,
                    "lmul_code": lmul,
                    "policy": policy,
                    "requested_vtype": f"{vt:016x}",
                    "requested_avl": avl,
                    "requested_vstart": start,
                    "requested_vcsr": vcsr,
                    "requested_fcsr": fcsr,
                    "pattern": pattern,
                    "vd": vd,
                    "vs1": a,
                    "vs2": b,
                    "aux": aux,
                    "imm": imm,
                    "dump": dump,
                    "raw_reserved_segment": form.raw_reserved(imm),
                }
            )
            + "\n"
        )
        self.count += 1

    def close(self):
        self.tsv.close()
        self.meta.close()
