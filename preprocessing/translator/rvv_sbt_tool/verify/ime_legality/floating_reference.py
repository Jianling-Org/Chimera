# SPDX-License-Identifier: Apache-2.0
"""Integer-only reference for the measured A100 HP/FP arithmetic.

FP16 behavior is validated against native research records. BF16 parameter
support is an arithmetic hypothesis until the hardware format can be selected.
No Python floating-point operation participates in a predicted result.
"""

from dataclasses import dataclass

from encoding import forms

NX, UF, OF, NV = 1, 2, 4, 16
_FORMS = {item.id: item for item in forms()}


@dataclass(frozen=True)
class Format:
    exponent_bits: int
    fraction_bits: int

    @property
    def width(self):
        return 1 + self.exponent_bits + self.fraction_bits

    @property
    def bias(self):
        return (1 << (self.exponent_bits - 1)) - 1

    @property
    def exponent_mask(self):
        return (1 << self.exponent_bits) - 1

    @property
    def canonical_nan(self):
        return (self.exponent_mask << self.fraction_bits) | (1 << (self.fraction_bits - 1))

    def infinity(self, sign):
        return (sign << (self.width - 1)) | (self.exponent_mask << self.fraction_bits)


FP16, BF16, FP32 = Format(5, 10), Format(8, 7), Format(8, 23)
FORMATS = {"fp16": FP16, "bf16": BF16, "fp32": FP32}


@dataclass(frozen=True)
class Value:
    kind: str
    sign: int
    magnitude: int = 0
    exponent: int = 0

    @property
    def leading_exponent(self):
        if self.kind != "finite" or not self.magnitude:
            raise ValueError("zero or nonfinite has no leading exponent")
        return self.exponent + self.magnitude.bit_length() - 1


def decode(bits, fmt, *, flush_subnormal=True):
    sign = bits >> (fmt.width - 1) & 1
    fraction = bits & ((1 << fmt.fraction_bits) - 1)
    exponent = bits >> fmt.fraction_bits & fmt.exponent_mask
    if exponent == fmt.exponent_mask:
        if not fraction:
            return Value("infinity", sign)
        return Value("qnan" if fraction & (1 << (fmt.fraction_bits - 1)) else "snan", sign)
    if not exponent:
        if not fraction or flush_subnormal:
            return Value("zero", sign)
        return Value("finite", sign, fraction, 1 - fmt.bias - fmt.fraction_bits)
    return Value(
        "finite", sign, (1 << fmt.fraction_bits) | fraction, exponent - fmt.bias - fmt.fraction_bits
    )


def round_rne(integer, exponent, fmt, *, zero_sign=0):
    """Round signed integer * 2**exponent once, with tininess after rounding."""
    if not integer:
        return zero_sign << (fmt.width - 1), 0
    sign, magnitude = int(integer < 0), abs(integer)
    leading = magnitude.bit_length() - 1 + exponent
    quantum = max(leading - fmt.fraction_bits, 1 - fmt.bias - fmt.fraction_bits)
    shift = quantum - exponent
    inexact = False
    if shift > 0:
        quotient, remainder = divmod(magnitude, 1 << shift)
        half = 1 << (shift - 1)
        if remainder > half or remainder == half and quotient & 1:
            quotient += 1
        inexact = bool(remainder)
    else:
        quotient = magnitude << -shift
    if not quotient:
        return sign << (fmt.width - 1), (UF | NX) if inexact else 0
    result_exponent = quotient.bit_length() - 1 + quantum
    if result_exponent > fmt.bias:
        return fmt.infinity(sign), OF | NX
    sign_bits = sign << (fmt.width - 1)
    if result_exponent < 1 - fmt.bias:
        return sign_bits | quotient, (UF | NX) if inexact else 0
    significand = quotient >> max(0, quotient.bit_length() - fmt.fraction_bits - 1)
    encoded = sign_bits | ((result_exponent + fmt.bias) << fmt.fraction_bits)
    encoded |= significand & ((1 << fmt.fraction_bits) - 1)
    return encoded, NX if inexact else 0


def _sum_exact(terms, fmt):
    nonzero = [value for value in terms if value.kind == "finite" and value.magnitude]
    if not nonzero:
        return int(all(value.sign for value in terms)) << (fmt.width - 1), 0
    exponent = min(value.exponent for value in nonzero)
    total = sum(
        (-1 if value.sign else 1) * (value.magnitude << (value.exponent - exponent))
        for value in nonzero
    )
    return round_rne(total, exponent, fmt)


def _special(terms, invalid, fmt):
    flags = NV if invalid or any(value.kind == "snan" for value in terms) else 0
    infinity_signs = {value.sign for value in terms if value.kind == "infinity"}
    if len(infinity_signs) > 1:
        flags |= NV
    if flags or any(value.kind in {"snan", "qnan"} for value in terms):
        return fmt.canonical_nan, flags
    if infinity_signs:
        return fmt.infinity(next(iter(infinity_signs))), 0
    return None


def hp_result(dot, scale_bits, accumulator_bits, *, source_format="fp16"):
    """Exact integer dot * DAZ(scale) + DAZ(C), with one output RNE."""
    fmt = FORMATS[source_format]
    scale, accumulator = decode(scale_bits, fmt), decode(accumulator_bits, fmt)
    product_sign = int(dot < 0) ^ scale.sign
    invalid = scale.kind == "infinity" and dot == 0
    if scale.kind in {"snan", "qnan"}:
        product = scale
    elif scale.kind == "infinity":
        product = Value("infinity", product_sign)
    elif not dot or scale.kind == "zero":
        product = Value("zero", product_sign)
    else:
        product = Value("finite", product_sign, abs(dot) * scale.magnitude, scale.exponent)
    special = _special((product, accumulator), invalid, fmt)
    return special if special is not None else _sum_exact((product, accumulator), fmt)


def fp_result(a_bits, b_bits, accumulator_bits, *, source_format="fp16"):
    """Normalize to bit 46, align/truncate each magnitude, sum, then FP32 RNE."""
    if len(a_bits) != 8 or len(b_bits) != 8:
        raise ValueError("A100 floating dot has eight products")
    fmt = FORMATS[source_format]
    terms = []
    invalid = False
    for left_bits, right_bits in zip(a_bits, b_bits):
        left, right = decode(left_bits, fmt), decode(right_bits, fmt)
        sign = left.sign ^ right.sign
        if left.kind in {"snan", "qnan"} or right.kind in {"snan", "qnan"}:
            terms.append(Value("snan" if "snan" in {left.kind, right.kind} else "qnan", 0))
        elif "infinity" in {left.kind, right.kind}:
            invalid |= "zero" in {left.kind, right.kind}
            terms.append(Value("infinity", sign))
        elif "zero" in {left.kind, right.kind}:
            terms.append(Value("zero", sign))
        else:
            terms.append(
                Value(
                    "finite", sign, left.magnitude * right.magnitude, left.exponent + right.exponent
                )
            )
    terms.append(decode(accumulator_bits, FP32))
    special = _special(terms, invalid, FP32)
    if special is not None:
        return special
    finite = [value for value in terms if value.kind == "finite"]
    if not finite:
        return int(all(value.sign for value in terms)) << 31, 0
    maximum = max(value.leading_exponent for value in finite)
    quantum = maximum - 46
    total = 0
    for value in finite:
        shift = value.exponent - quantum
        aligned = value.magnitude << shift if shift >= 0 else value.magnitude >> -shift
        total += -aligned if value.sign else aligned
    # Discarded alignment bits do not set NX on the measured implementation.
    return round_rne(total, quantum, FP32)


def reference_vectors(meta, initial, *, source_format="fp16"):
    form = _FORMS[meta["form"]]
    if len(initial) != 4096 or form.family not in {"hp", "fp"}:
        raise ValueError("expected a floating-family form and 4096-byte state")
    vd, a, b = (meta.get(key, default) for key, default in (("vd", 16), ("vs1", 4), ("vs2", 8)))
    expected, flags = bytearray(initial), 0
    for row in range(8):
        for col in range(8):
            if form.family == "hp":
                bits = 4 if form.dtype == "i4" else 8
                depth = 32 if bits == 4 else 16

                def element(register, lane, signed):
                    value = initial[register * 128 + lane * bits // 8] >> (lane * bits % 8) & (
                        (1 << bits) - 1
                    )
                    return value - (1 << bits) if signed and value >= 1 << (bits - 1) else value

                dot = sum(
                    element(a, row * depth + k, form.suffix in {"", "su"})
                    * element(b, col * depth + k, form.suffix in {"", "us"})
                    for k in range(depth)
                )
                offset = vd * 128 + (row * 8 + col) * 2
                scale_offset = meta.get("aux", 0) * 128 + (meta.get("imm", 0) * 8 + col) * 2
                result, raised = hp_result(
                    dot,
                    int.from_bytes(initial[scale_offset : scale_offset + 2], "little"),
                    int.from_bytes(initial[offset : offset + 2], "little"),
                    source_format=source_format,
                )
                width = 2
            else:
                offset = vd * 128 + (row * 8 + col) * 4
                left = [
                    int.from_bytes(
                        initial[
                            a * 128
                            + ((row + form.slide) * 8 + k) * 2 : a * 128
                            + ((row + form.slide) * 8 + k + 1) * 2
                        ],
                        "little",
                    )
                    for k in range(8)
                ]
                right = [
                    int.from_bytes(
                        initial[b * 128 + (col * 8 + k) * 2 : b * 128 + (col * 8 + k + 1) * 2],
                        "little",
                    )
                    for k in range(8)
                ]
                result, raised = fp_result(
                    left,
                    right,
                    int.from_bytes(initial[offset : offset + 4], "little"),
                    source_format=source_format,
                )
                width = 4
            expected[offset : offset + width] = result.to_bytes(width, "little")
            flags |= raised
    return bytes(expected), flags
