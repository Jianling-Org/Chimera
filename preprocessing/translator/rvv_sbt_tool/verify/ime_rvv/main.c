#include <stdint.h>
#ifdef IME_LINUX
#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#endif

_Alignas(16) unsigned char input[4096], output[4096], expected[4096];
uint64_t before_gpr[32], after_gpr[32], before_fpr[32], after_fpr[32];
uint64_t before_csr[5], after_csr[5];
uint64_t stack_canary[2];
uint64_t config_vtype, config_vl, config_vstart, config_vcsr;
uint64_t config_fcsr = 117;
uint64_t trap_expected, trapped, trap_resume;
uint64_t mixed_csr_mismatch;
uint64_t expected_op_fflags[3];
static unsigned expected_fflags;

#include "cases.h"

static void puts_uart(const char *s) {
#ifdef IME_LINUX
    fputs(s, stdout);
#else
    while (*s) *(volatile unsigned char *)0x10000000 = *s++;
#endif
}

static void number(unsigned value) {
    char digits[16];
    unsigned count = 0;
    do { digits[count++] = '0' + value % 10; value /= 10; } while (value);
    while (count) {
        char text[2] = {digits[--count], 0};
        puts_uart(text);
    }
}

static void fail(unsigned case_id, unsigned index, const char *kind) {
    puts_uart("FAIL "); puts_uart(kind); puts_uart(" case="); number(case_id);
    puts_uart(" index="); number(index); puts_uart("\n");
#ifdef IME_LINUX
    exit(1);
#else
    *(volatile unsigned *)0x100000 = 0x13333;
    for (;;) {}
#endif
}

static uint32_t read32(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void write32(unsigned char *p, uint32_t value) {
    for (unsigned j = 0; j < 4; j++) p[j] = value >> (8 * j);
}

static int element(unsigned reg, unsigned index, unsigned bits, unsigned is_signed) {
    unsigned bit_offset = index * bits;
    unsigned value = expected[reg * 128 + bit_offset / 8];
    value = (value >> (bit_offset % 8)) & ((1u << bits) - 1);
    return is_signed && value >= (1u << (bits - 1)) ? (int)value - (1 << bits) : (int)value;
}

static void reference(const struct Operation *test, unsigned lmul) {
    if (!trap_expected) {
        unsigned side = lmul == 6 ? 4 : 8;
        unsigned depth = lmul == 6 ? 8 : test->bits == 4 ? 32 : 16;
        for (unsigned row = 0; row < side; row++) {
            for (unsigned col = 0; col < side; col++) {
                unsigned lane = row * side + col;
                unsigned offset = lmul == 6 ? (test->vd + lane / 8) * 128 + (lane % 8) * 4
                                            : test->vd * 128 + lane * 4;
                unsigned char *p = expected + offset;
                uint32_t sum = read32(p);
                for (unsigned k = 0; k < depth; k++) {
                    unsigned index = (row + test->slide) * depth + k;
                    unsigned a_reg = test->vs1 + (lmul == 6 ? index / 32 : 0);
                    if (lmul == 6) index %= 32;
                    int a = element(a_reg, index, test->bits, test->sa);
                    int b = element(test->vs2, col * depth + k, test->bits, test->sb);
                    sum += (uint32_t)(a * b);
                }
                write32(p, sum);
            }
        }
    }
}

static void reference_sparse(const struct Operation *test) {
    unsigned dense_depth = test->bits == 4 ? 64 : 32;
    unsigned groups = dense_depth / 4;
    unsigned segment_bytes = groups * 4;
    unsigned mask_base = test->aux * 128 + test->imm * segment_bytes;
    for (unsigned row = 0; row < 8; row++) {
        for (unsigned col = 0; col < 8; col++) {
            unsigned char *target = expected + test->vd * 128 + (row * 8 + col) * 4;
            uint32_t sum = read32(target);
            for (unsigned group = 0; group < groups; group++) {
                unsigned nibble = col * groups + group;
                unsigned mask = expected[mask_base + nibble / 2] >> (4 * (nibble % 2)) & 15;
                unsigned selected = 0;
                for (unsigned position = 0; position < 4; position++) selected += (mask >> position) & 1;
                if (selected != 2) continue;
                unsigned rank = 0;
                for (unsigned position = 0; position < 4; position++) {
                    if (!(mask & (1u << position))) continue;
                    int a = element(test->vs1, row * dense_depth + group * 4 + position,
                                    test->bits, test->sa);
                    int b = element(test->vs2, col * (dense_depth / 2) + group * 2 + rank,
                                    test->bits, test->sb);
                    sum += (uint32_t)(a * b);
                    rank++;
                }
            }
            write32(target, sum);
        }
    }
}

static uint64_t read_le(const unsigned char *p, unsigned width) {
    uint64_t value = 0;
    for (unsigned i = 0; i < width / 8; i++) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

struct HpWide { uint64_t word[5]; };
struct HpValue { unsigned sign, kind, significand; int exponent; };

static void hp_wide_set(struct HpWide *out, uint64_t value, unsigned shift) {
    out->word[0] = out->word[1] = out->word[2] = out->word[3] = out->word[4] = 0;
    unsigned word = shift / 64, bit = shift % 64;
    out->word[word] = value << bit;
    if (bit && word < 4) out->word[word + 1] = value >> (64 - bit);
}

static int hp_wide_compare(const struct HpWide *a, const struct HpWide *b) {
    for (unsigned i = 5; i; i--) {
        if (a->word[i - 1] != b->word[i - 1]) return a->word[i - 1] > b->word[i - 1] ? 1 : -1;
    }
    return 0;
}

static void hp_wide_sum(struct HpWide *out, const struct HpWide *a, const struct HpWide *b, unsigned subtract) {
    uint64_t carry = 0;
    for (unsigned i = 0; i < 5; i++) {
        uint64_t first = subtract ? a->word[i] - b->word[i] : a->word[i] + b->word[i];
        uint64_t next = subtract ? first - carry : first + carry;
        uint64_t next_carry = subtract ? (a->word[i] < b->word[i] || first < carry)
                                       : (first < a->word[i] || next < first);
        out->word[i] = next;
        carry = next_carry;
    }
}

static unsigned hp_high64(uint64_t value) {
    unsigned position = 0;
    if (value >> 32) { value >>= 32; position += 32; }
    if (value >> 16) { value >>= 16; position += 16; }
    if (value >> 8) { value >>= 8; position += 8; }
    if (value >> 4) { value >>= 4; position += 4; }
    if (value >> 2) { value >>= 2; position += 2; }
    if (value >> 1) position++;
    return position;
}

static int hp_wide_high(const struct HpWide *value) {
    for (unsigned i = 5; i; i--) {
        if (value->word[i - 1]) return (int)((i - 1) * 64 + hp_high64(value->word[i - 1]));
    }
    return -1;
}

static unsigned hp_wide_bit(const struct HpWide *value, unsigned bit) {
    return bit < 320 ? (unsigned)(value->word[bit / 64] >> (bit % 64) & 1) : 0;
}

static unsigned hp_wide_low(const struct HpWide *value, unsigned bits) {
    for (unsigned i = 0; i < bits / 64 && i < 5; i++) if (value->word[i]) return 1;
    if (bits / 64 < 5 && bits % 64)
        return (value->word[bits / 64] & ((UINT64_C(1) << (bits % 64)) - 1)) != 0;
    return 0;
}

static uint64_t hp_wide_shift(const struct HpWide *value, unsigned shift) {
    if (shift >= 320) return 0;
    unsigned word = shift / 64, bit = shift % 64;
    uint64_t result = value->word[word] >> bit;
    if (bit && word < 4) result |= value->word[word + 1] << (64 - bit);
    return result;
}

static struct HpValue hp_decode(unsigned value, unsigned format) {
    unsigned fraction_bits = format == 1 ? 10 : 7;
    unsigned bias = format == 1 ? 15 : 127;
    unsigned exponent_mask = format == 1 ? 31 : 255;
    unsigned exponent = value >> fraction_bits & exponent_mask;
    unsigned fraction = value & ((1u << fraction_bits) - 1);
    struct HpValue out;
    out.sign = value >> 15;
    out.significand = 0;
    out.exponent = 0;
    if (exponent == exponent_mask) out.kind = !fraction ? 2 : fraction & (1u << (fraction_bits - 1)) ? 3 : 4;
    else if (!exponent) out.kind = 0; /* The measured input path flushes subnormals. */
    else {
        out.kind = 1;
        out.significand = (1u << fraction_bits) | fraction;
        out.exponent = (int)exponent - (int)bias - (int)fraction_bits;
    }
    return out;
}

static unsigned float_round(const struct HpWide *value, int exponent, unsigned sign, unsigned format, unsigned *flags) {
    unsigned sign_shift = format == 3 ? 31 : 15;
    int high = hp_wide_high(value);
    if (high < 0) return sign << sign_shift;
    unsigned precision = format == 1 ? 10 : format == 2 ? 7 : 23;
    int bias = format == 1 ? 15 : 127;
    unsigned exponent_mask = format == 1 ? 31 : 255;
    int quantum = high + exponent - (int)precision;
    if (quantum < 1 - bias - (int)precision) quantum = 1 - bias - (int)precision;
    int cut = quantum - exponent;
    uint64_t rounded = cut > 0 ? hp_wide_shift(value, (unsigned)cut) : value->word[0] << (unsigned)-cut;
    unsigned inexact = cut > 0 && hp_wide_low(value, (unsigned)cut);
    if (cut > 0 && hp_wide_bit(value, (unsigned)cut - 1)
        && (hp_wide_low(value, (unsigned)cut - 1) || (rounded & 1))) rounded++;
    if (!rounded) {
        if (inexact) *flags |= 3;
        return sign << sign_shift;
    }
    int leading = (int)hp_high64(rounded) + quantum;
    if (leading > bias) {
        *flags |= 5;
        return sign << sign_shift | exponent_mask << precision;
    }
    if (inexact) *flags |= 1;
    if (leading < 1 - bias) {
        if (inexact) *flags |= 2;
        return sign << sign_shift | (unsigned)rounded;
    }
    unsigned shift = hp_high64(rounded) - precision;
    unsigned significand = (unsigned)(rounded >> shift);
    return sign << sign_shift | (unsigned)(leading + bias) << precision | (significand & ((1u << precision) - 1));
}

static unsigned hp_oracle(int32_t dot, unsigned scale_bits, unsigned accumulator_bits, unsigned format, unsigned *flags) {
    struct HpValue scale = hp_decode(scale_bits, format), c = hp_decode(accumulator_bits, format);
    unsigned fraction_bits = format == 1 ? 10 : 7;
    unsigned exponent_mask = format == 1 ? 31 : 255;
    unsigned product_sign = (dot < 0) ^ scale.sign;
    unsigned invalid = (scale.kind == 2 && dot == 0) || scale.kind == 4 || c.kind == 4;
    if (scale.kind == 2 && dot && c.kind == 2 && product_sign != c.sign) invalid = 1;
    if (invalid || scale.kind >= 3 || c.kind >= 3) {
        if (invalid) *flags |= 16;
        return exponent_mask << fraction_bits | 1u << (fraction_bits - 1);
    }
    if (scale.kind == 2) return product_sign << 15 | exponent_mask << fraction_bits;
    if (c.kind == 2) return c.sign << 15 | exponent_mask << fraction_bits;
    int64_t signed_dot = dot;
    uint64_t product = (uint64_t)(dot < 0 ? -signed_dot : signed_dot) * scale.significand;
    uint64_t accumulator = c.significand;
    if (!product && !accumulator) return (product_sign & c.sign) << 15;
    int exponent = !product ? c.exponent : !accumulator ? scale.exponent
                   : scale.exponent < c.exponent ? scale.exponent : c.exponent;
    struct HpWide p, a, total;
    hp_wide_set(&p, product, product ? (unsigned)(scale.exponent - exponent) : 0);
    hp_wide_set(&a, accumulator, accumulator ? (unsigned)(c.exponent - exponent) : 0);
    unsigned sign = product_sign;
    if (product_sign == c.sign) hp_wide_sum(&total, &p, &a, 0);
    else if (hp_wide_compare(&p, &a) >= 0) hp_wide_sum(&total, &p, &a, 1);
    else { hp_wide_sum(&total, &a, &p, 1); sign = c.sign; }
    if (hp_wide_high(&total) < 0) sign = 0;
    return float_round(&total, exponent, sign, format, flags);
}

static struct HpValue fp_decode32(uint32_t bits) {
    struct HpValue value;
    unsigned exponent = bits >> 23 & 255, fraction = bits & 0x7fffff;
    value.sign = bits >> 31;
    value.exponent = 0;
    value.significand = 0;
    if (exponent == 255) value.kind = !fraction ? 2 : fraction & 0x400000 ? 3 : 4;
    else if (!exponent) value.kind = 0;
    else {
        value.kind = 1;
        value.significand = fraction | 0x800000;
        value.exponent = (int)exponent - 150;
    }
    return value;
}

static uint32_t fp_oracle(const unsigned a[8], const unsigned b[8], uint32_t accumulator,
                          unsigned format, unsigned *flags) {
    uint64_t magnitude[9];
    int exponent[9];
    unsigned sign[9], kind[9];
    unsigned nan = 0, invalid = 0, infinities = 0, all_negative = 1, finite = 0;
    int maximum = -10000;
    for (unsigned i = 0; i < 9; i++) {
        if (i == 8) {
            struct HpValue c = fp_decode32(accumulator);
            magnitude[i] = c.significand;
            exponent[i] = c.exponent;
            sign[i] = c.sign;
            kind[i] = c.kind;
            invalid |= c.kind == 4;
        } else {
            struct HpValue left = hp_decode(a[i], format), right = hp_decode(b[i], format);
            sign[i] = left.sign ^ right.sign;
            magnitude[i] = 0;
            exponent[i] = 0;
            invalid |= left.kind == 4 || right.kind == 4;
            if (left.kind >= 3 || right.kind >= 3) kind[i] = 3;
            else if (left.kind == 2 || right.kind == 2) {
                invalid |= left.kind == 0 || right.kind == 0;
                kind[i] = 2;
            } else if (left.kind == 0 || right.kind == 0) kind[i] = 0;
            else {
                kind[i] = 1;
                magnitude[i] = (uint64_t)left.significand * right.significand;
                exponent[i] = left.exponent + right.exponent;
            }
        }
        nan |= kind[i] >= 3;
        if (kind[i] == 2) infinities |= 1u << sign[i];
        all_negative &= sign[i];
        if (kind[i] == 1) {
            int leading = exponent[i] + (int)hp_high64(magnitude[i]);
            if (leading > maximum) maximum = leading;
            finite = 1;
        }
    }
    if (invalid || infinities == 3) *flags |= 16;
    if (nan || invalid || infinities == 3) return 0x7fc00000;
    if (infinities) return infinities == 2 ? 0xff800000 : 0x7f800000;
    if (!finite) return all_negative << 31;
    int64_t sum = 0;
    for (unsigned i = 0; i < 9; i++) {
        if (kind[i] != 1) continue;
        unsigned high = hp_high64(magnitude[i]);
        int distance = maximum - (exponent[i] + (int)high);
        uint64_t aligned = distance > 46 ? 0 : (magnitude[i] << (46 - high)) >> distance;
        sum += sign[i] ? -(int64_t)aligned : (int64_t)aligned;
    }
    struct HpWide total;
    hp_wide_set(&total, (uint64_t)(sum < 0 ? -sum : sum), 0);
    return float_round(&total, maximum - 46, sum < 0, 3, flags);
}

static unsigned reference_fp(const struct Operation *test) {
    unsigned raised = 0;
    for (unsigned row = 0; row < 8; row++) {
        for (unsigned col = 0; col < 8; col++) {
            unsigned a[8], b[8];
            for (unsigned k = 0; k < 8; k++) {
                a[k] = (unsigned)read_le(expected + test->vs1 * 128 + ((row + test->slide) * 8 + k) * 2, 16);
                b[k] = (unsigned)read_le(expected + test->vs2 * 128 + (col * 8 + k) * 2, 16);
            }
            unsigned offset = test->vd * 128 + (row * 8 + col) * 4;
            write32(expected + offset, fp_oracle(a, b, read32(expected + offset), test->format, &raised));
        }
    }
    return raised;
}

static unsigned reference_hp(const struct Operation *test) {
    unsigned depth = test->bits == 4 ? 32 : 16;
    unsigned raised = 0;
    for (unsigned row = 0; row < 8; row++) {
        for (unsigned col = 0; col < 8; col++) {
            int32_t dot = 0;
            for (unsigned k = 0; k < depth; k++)
                dot += element(test->vs1, row * depth + k, test->bits, test->sa)
                     * element(test->vs2, col * depth + k, test->bits, test->sb);
            unsigned offset = test->vd * 128 + (row * 8 + col) * 2;
            unsigned scale = test->aux * 128 + (test->imm * 8 + col) * 2;
            unsigned bits = hp_oracle(dot, (unsigned)read_le(expected + scale, 16),
                                      (unsigned)read_le(expected + offset, 16), test->format, &raised);
            expected[offset] = bits;
            expected[offset + 1] = bits >> 8;
        }
    }
    return raised;
}

static void hp_reference_selftest(void) {
    static const struct {
        unsigned format;
        int32_t dot;
        unsigned scale, c, result, flags;
    } cases[] = {
        {1, 7185, 0x3c00, 0xef04, 0x3c00, 0},
        {1, 2047, 0x3c01, 0xe800, 0x3bfe, 0},
        {1, 4098, 0x3800, 0x0400, 0x6801, 1},
        {1, 1, 0x0401, 0x8400, 0x0001, 0},
        {1, -1, 0x0401, 0x0400, 0x8001, 0},
        {1, 1, 0x7c01, 0, 0x7e00, 16},
        {1, 0, 0x7c00, 0x7e55, 0x7e00, 16},
        {1, 0, 0xbc00, 0x8000, 0x8000, 0},
        {1, 1, 0x0001, 0, 0, 0},
        {2, 257, 0x3f80, 0x0080, 0x4381, 1},
        {2, 257, 0x3f80, 0x8080, 0x4380, 1},
        {2, -257, 0x3f80, 0x0080, 0xc380, 1},
        {2, -257, 0x3f80, 0x8080, 0xc381, 1},
        {2, 1, 0x0081, 0x8080, 0x0001, 0},
        {2, 0, 0x7f80, 0x7fc1, 0x7fc0, 16},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        unsigned flags = 0;
        unsigned value = hp_oracle(cases[i].dot, cases[i].scale, cases[i].c, cases[i].format, &flags);
        if (value != cases[i].result || flags != cases[i].flags) fail(i, value, "hp-oracle-rounding");
    }
}

static void fp_reference_selftest(void) {
    for (unsigned format = 1; format <= 2; format++) {
        unsigned one = format == 1 ? 0x3c00 : 0x3f80;
        unsigned carried = format == 1 ? 0x7a00 : 0x4740;
        unsigned small7 = format == 1 ? 0x2000 : 0x3c00;
        unsigned small8 = format == 1 ? 0x1c00 : 0x3b80;
        unsigned infinity = format == 1 ? 0x7c00 : 0x7f80;
        unsigned qnan = format == 1 ? 0x7e55 : 0x7fc5;
        unsigned a[8], b[8], flags = 0;
        for (unsigned i = 0; i < 8; i++) a[i] = b[i] = one;
        if (fp_oracle(a, b, 0x4b800000, format, &flags) != 0x4b800004 || flags)
            fail(format, flags, "fp-oracle-fused-dot");
        for (unsigned i = 0; i < 8; i++) { a[i] = 0; b[i] = one; }
        a[0] = carried; a[1] = small7; a[2] = carried | 0x8000;
        b[0] = carried; b[1] = small8; b[2] = carried;
        flags = 0;
        if (fp_oracle(a, b, 0, format, &flags) != 0x38000000 || flags)
            fail(format, flags, "fp-oracle-alignment-46");
        a[1] = small8;
        flags = 0;
        if (fp_oracle(a, b, 0, format, &flags) || flags)
            fail(format, flags, "fp-oracle-alignment-47");
        for (unsigned i = 0; i < 8; i++) { a[i] = 0x8000; b[i] = one; }
        flags = 0;
        if (fp_oracle(a, b, 0x80000000, format, &flags) != 0x80000000 || flags)
            fail(format, flags, "fp-oracle-negative-zero");
        a[0] = 0;
        if (fp_oracle(a, b, 0x80000000, format, &flags) || flags)
            fail(format, flags, "fp-oracle-mixed-zero");
        for (unsigned i = 0; i < 8; i++) a[i] = 0;
        a[0] = infinity; a[1] = infinity | 0x8000; a[2] = qnan;
        flags = 0;
        if (fp_oracle(a, b, 0, format, &flags) != 0x7fc00000 || flags != 16)
            fail(format, flags, "fp-oracle-infinity-invalid-under-qnan");
    }
}

static void hp_write16(unsigned reg, unsigned lane, unsigned value) {
    input[reg * 128 + lane * 2] = expected[reg * 128 + lane * 2] = value;
    input[reg * 128 + lane * 2 + 1] = expected[reg * 128 + lane * 2 + 1] = value >> 8;
}

static void hp_special_inputs(const struct Operation *op, unsigned pattern) {
    unsigned format = op->format;
    unsigned one = format == 1 ? 0x3c00 : 0x3f80;
    unsigned infinity = format == 1 ? 0x7c00 : 0x7f80;
    unsigned qnan = format == 1 ? 0x7e55 : 0x7fc5;
    unsigned snan = format == 1 ? 0x7c01 : 0x7f81;
    unsigned minimum = format == 1 ? 0x0400 : 0x0080;
    unsigned maximum = format == 1 ? 0x7bff : 0x7f7f;
    unsigned scale = one, c = 0, depth = op->bits == 4 ? 32 : 16;
    if (pattern == 1) scale = one | 0x8000;
    if (pattern == 2 || pattern == 14) scale = infinity;
    if (pattern == 3) scale = qnan;
    if (pattern == 4) scale = snan;
    if (pattern == 5) scale = 1;
    if (pattern == 6) { scale = minimum + 1; c = minimum | 0x8000; }
    if (pattern == 7) { scale = maximum; c = maximum; }
    if (pattern == 8) { scale = one + 1; c = minimum; }
    if (pattern == 9 || pattern == 14) c = qnan;
    if (pattern == 10) c = snan;
    if (pattern == 11 || pattern == 15) c = 0x8001;
    if (pattern == 12) c = one | 0x8000;
    if (pattern == 13) { scale = one | 0x8000; c = 0x8000; }
    if (pattern == 16) c = minimum;
    if (pattern == 17) c = minimum | 0x8000;
    if (pattern == 18) { scale = one + 1; c = format == 1 ? 0xe600 : 0xc4c0; }
    if (pattern == 19) { scale = maximum; c = maximum | 0x8000; }
    if (pattern == 20) { scale = 0; c = 0x8000; }
    for (unsigned i = 0; i < 128; i++)
        input[op->vs1 * 128 + i] = expected[op->vs1 * 128 + i]
            = input[op->vs2 * 128 + i] = expected[op->vs2 * 128 + i] = 0;
    for (unsigned row = 0; row < 8; row++) {
        for (unsigned k = 0; k < depth; k++) {
            unsigned a = k == 0, b = k == 0;
            if (pattern == 13 || pattern == 14 || pattern == 15 || pattern == 20) a = 0;
            if (pattern == 16 || pattern == 17) { a = k < 5 ? 7 : k == 5 ? 2 : 0; b = k < 5 ? 7 : k == 5 ? 6 : 0; }
            if (pattern == 18) {
                a = op->bits == 4 ? (k < 31 ? 7 : 4) : k == 0 ? 12 : k == 1 ? 1 : 0;
                b = op->bits == 4 ? (k < 31 ? 7 : 4) : k == 0 ? 127 : k == 1 ? 11 : 0;
            }
            if (pattern == 19) { a = b = 7; }
            unsigned bit = (row * depth + k) * op->bits;
            input[op->vs1 * 128 + bit / 8] = expected[op->vs1 * 128 + bit / 8] |= a << (bit % 8);
            input[op->vs2 * 128 + bit / 8] = expected[op->vs2 * 128 + bit / 8] |= b << (bit % 8);
        }
    }
    for (unsigned col = 0; col < 8; col++) hp_write16(op->aux, op->imm * 8 + col, scale);
    for (unsigned lane = 0; lane < 64; lane++) hp_write16(op->vd, lane, c);
}

static void fp_special_inputs(const struct Operation *op, unsigned pattern) {
    unsigned a[8], b[8];
    unsigned one = op->format == 1 ? 0x3c00 : 0x3f80;
    unsigned big = op->format == 1 ? 0x7a00 : 0x4740;
    unsigned small7 = op->format == 1 ? 0x2000 : 0x3c00;
    unsigned small8 = op->format == 1 ? 0x1c00 : 0x3b80;
    unsigned small12 = op->format == 1 ? 0x0c00 : 0x3980;
    unsigned infinity = op->format == 1 ? 0x7c00 : 0x7f80;
    unsigned qnan = op->format == 1 ? 0x7e55 : 0x7fc5;
    unsigned snan = op->format == 1 ? 0x7c01 : 0x7f81;
    uint32_t c = 0;
    for (unsigned i = 0; i < 8; i++) { a[i] = 0; b[i] = one; }
    if (pattern == 0 || pattern == 1 || pattern == 17) {
        for (unsigned i = 0; i < 8; i++) a[i] = one;
        if (pattern == 1) c = 0x4b800000;
        if (pattern == 17) c = 0x3dcccccd;
    }
    if (pattern == 2) {
        for (unsigned i = 0; i < 8; i++) a[i] = b[i] = small12;
        c = 0x3f800000;
    }
    if (pattern >= 3 && pattern <= 5) {
        a[0] = big; b[0] = big; a[2] = big | 0x8000; b[2] = big;
        a[1] = pattern == 4 ? small8 : small7 | (pattern == 5 ? 0x8000 : 0);
        b[1] = small8;
    }
    if (pattern == 6) a[0] = qnan;
    if (pattern == 7) a[0] = snan;
    if (pattern == 8 || pattern == 16) { a[0] = infinity; b[0] = 0; }
    if (pattern == 9) a[0] = 1;
    if (pattern == 10 || pattern == 30) c = 1;
    if (pattern == 11) c = 0x80000001;
    if (pattern == 12 || pattern == 13 || pattern == 26) {
        for (unsigned i = 0; i < 8; i++) a[i] = 0x8000;
        c = pattern == 26 ? 0 : 0x80000000;
        if (pattern == 13) a[0] = 0;
    }
    if (pattern == 14 || pattern == 31) {
        a[0] = infinity; a[1] = infinity | 0x8000; a[2] = qnan;
        if (pattern == 14) c = 0x7fc00055;
        if (pattern == 31) { a[0] = qnan; a[1] = infinity | 0x8000; a[2] = infinity; }
    }
    if (pattern == 15) { a[0] = infinity; c = 0xff800000; }
    if (pattern == 16 || pattern == 32) c = pattern == 32 ? 0xffc00055 : 0x7fc00055;
    if (pattern == 18 || pattern == 30) {
        a[0] = one; b[0] = one; a[1] = small12; b[1] = small12;
        if (pattern == 18) c = 0xbf800000;
    }
    if (pattern == 19) {
        a[0] = big | 0x8000; b[0] = big; a[1] = b[1] = small8; c = 0x4f100000;
    }
    if (pattern == 20) {
        for (unsigned i = 0; i < 8; i++) a[i] = b[i] = op->format == 1 ? 0x7bff : 0x7f7f;
    }
    if (pattern == 21) a[0] = b[0] = op->format == 1 ? 0x0400 : 0x0080;
    if (pattern == 22) c = 0x00800000;
    if (pattern == 23) { a[0] = one; c = 0x33800000; }
    if (pattern == 24) c = 0x7f800001;
    if (pattern == 25) { a[0] = infinity; b[0] = 0x8001; }
    if (pattern == 27 || pattern == 28 || pattern == 29) {
        a[0] = big; b[0] = big; a[7] = big | 0x8000; b[7] = big;
        if (pattern == 27) c = 0x80000000;
        if (pattern == 28) { a[3] = one; b[3] = one; }
        if (pattern == 29) c = 0x00800000;
    }
    for (unsigned row = 0; row < 8 + op->slide; row++)
        for (unsigned k = 0; k < 8; k++) hp_write16(op->vs1, row * 8 + k, a[k]);
    for (unsigned col = 0; col < 8; col++)
        for (unsigned k = 0; k < 8; k++) hp_write16(op->vs2, col * 8 + k, b[k]);
    for (unsigned lane = 0; lane < 64; lane++) {
        write32(input + op->vd * 128 + lane * 4, c);
        write32(expected + op->vd * 128 + lane * 4, c);
    }
}

static uint64_t narrow_value(uint64_t value, unsigned src, unsigned dst, unsigned saturating) {
    if (saturating) {
        uint64_t mask = src == 64 ? UINT64_MAX : (UINT64_C(1) << src) - 1;
        int64_t signed_value = value & (UINT64_C(1) << (src - 1)) ? -(int64_t)(~value & mask) - 1 : (int64_t)value;
        int64_t maximum = (INT64_C(1) << (dst - 1)) - 1;
        int64_t minimum = -(INT64_C(1) << (dst - 1));
        if (signed_value > maximum) signed_value = maximum;
        if (signed_value < minimum) signed_value = minimum;
        value = (uint64_t)signed_value;
    }
    return value & ((UINT64_C(1) << dst) - 1);
}

static void reference_layout(const struct Operation *test, unsigned sew) {
    unsigned char a[128], b[128], result[256];
    for (unsigned i = 0; i < 128; i++) {
        a[i] = expected[test->vs1 * 128 + i];
        b[i] = expected[test->vs2 * 128 + i];
    }
    unsigned size = test->kind <= 2 ? 256 : 128;
    unsigned chunk = test->kind <= 2 ? (test->imm ? 8u << test->imm : sew / 8) : 8u << test->imm;
    if (test->kind == 1) {
        for (unsigned i = 0; i < size; i++) {
            unsigned block = i / chunk;
            unsigned index = block / 2 * chunk + i % chunk;
            result[i] = block % 2 ? b[index] : a[index];
        }
    } else if (test->kind == 2) {
        for (unsigned i = 0; i < size; i++) {
            unsigned lane = i % 64;
            unsigned index = lane / chunk * (2 * chunk) + (i / 128) * chunk + lane % chunk;
            result[i] = (i % 128) >= 64 ? b[index] : a[index];
        }
    } else {
        unsigned src = test->kind >= 5 ? 8 : sew * 2;
        unsigned dst = test->kind >= 5 ? 4 : sew;
        unsigned lanes = chunk * 8 / src;
        for (unsigned block = 0; block < 128 / chunk; block++) {
            for (unsigned stream = 0; stream < 2; stream++) {
                const unsigned char *source = stream ? b : a;
                for (unsigned lane = 0; lane < lanes; lane++) {
                    uint64_t value = read_le(source + block * chunk + lane * src / 8, src);
                    value = narrow_value(value, src, dst, test->kind == 4 || test->kind == 6);
                    unsigned output_bit = ((block * 2 + stream) * lanes + lane) * dst;
                    if (dst == 4) {
                        if (output_bit % 8) result[output_bit / 8] |= value << 4;
                        else result[output_bit / 8] = value;
                    }
                    else for (unsigned byte = 0; byte < dst / 8; byte++)
                        result[output_bit / 8 + byte] = value >> (byte * 8);
                }
            }
        }
    }
    for (unsigned i = 0; i < size; i++) expected[test->vd * 128 + i] = result[i];
}

static int layout_supported(const struct Operation *op, unsigned sew) {
    if (op->kind >= 5) return sew <= 64;
    if (op->kind >= 3) return sew <= 32;
    return 1;
}

static int operation_supported(const struct Operation *op, unsigned sew, unsigned lmul) {
    if (lmul == 6) return op->kind == 0 && op->bits == 8;
    if (op->kind >= 7) return lmul == 0;
    return lmul == 0 && layout_supported(op, sew);
}

static void sparse_reference_selftest(void) {
    /* A repeats [1,2,3,4], compressed B repeats [1,2]. These literal dot
       contributions distinguish every defined reconstruction order. */
    static const unsigned per_group[16] = {0, 0, 0, 5, 0, 7, 8, 0, 0, 9, 10, 0, 11, 0, 0, 0};
    static struct Operation op = {.vd = 16, .vs1 = 2, .vs2 = 8,
        .sa = 1, .sb = 1, .kind = 7, .lmul = 0};
    for (unsigned bits = 4; bits <= 8; bits += 4) {
        unsigned depth = bits == 4 ? 64 : 32;
        unsigned groups = depth / 4;
        unsigned segment_bytes = groups * 4;
        for (unsigned aux = 0; aux < 2; aux++) {
            for (unsigned imm = 0; imm < (bits == 4 ? 2u : 4u); imm++) {
                op.bits = bits;
                op.imm = imm;
                op.aux = aux;
                for (unsigned mask = 0; mask < 16; mask++) {
                    for (unsigned i = 0; i < 4096; i++) expected[i] = 0;
                    for (unsigned i = 0; i < 8 * depth; i++) {
                        unsigned offset = 2 * 128 + i * bits / 8;
                        expected[offset] |= (i % 4 + 1) << (i * bits % 8);
                    }
                    for (unsigned i = 0; i < 4 * depth; i++) {
                        unsigned offset = 8 * 128 + i * bits / 8;
                        expected[offset] |= (i % 2 + 1) << (i * bits % 8);
                    }
                    for (unsigned i = 0; i < 128; i++) expected[aux * 128 + i] = 0x33;
                    for (unsigned i = 0; i < segment_bytes; i++)
                        expected[aux * 128 + imm * segment_bytes + i] = mask | (mask << 4);
                    for (unsigned lane = 0; lane < 64; lane++) write32(expected + 16 * 128 + lane * 4, lane + 1);
                    reference_sparse(&op);
                    for (unsigned lane = 0; lane < 64; lane++)
                        if (read32(expected + 16 * 128 + lane * 4) != lane + 1 + groups * per_group[mask])
                            fail(bits, mask, "sparse-oracle-reconstruction");
                }
            }
        }
    }
}

static void mf4_reference_selftest(void) {
    static const struct Operation operations[] = {
        {.vd = 16, .vs1 = 2, .vs2 = 4, .sa = 1, .sb = 1, .bits = 8, .slide = 0},
        {.vd = 16, .vs1 = 2, .vs2 = 4, .sa = 1, .sb = 1, .bits = 8, .slide = 1},
        {.vd = 16, .vs1 = 2, .vs2 = 4, .sa = 1, .sb = 1, .bits = 8, .slide = 2},
        {.vd = 16, .vs1 = 2, .vs2 = 4, .sa = 1, .sb = 1, .bits = 8, .slide = 3},
    };
    for (unsigned slide = 0; slide < 4; slide++) {
        for (unsigned i = 0; i < 4096; i++) expected[i] = 0x5d;
        for (unsigned row = 0; row < 8; row++)
            for (unsigned k = 0; k < 8; k++)
                expected[(2 + row / 4) * 128 + (row % 4) * 8 + k] = row + 1;
        for (unsigned col = 0; col < 4; col++)
            for (unsigned k = 0; k < 8; k++) expected[4 * 128 + col * 8 + k] = col + 1;
        for (unsigned lane = 0; lane < 16; lane++)
            write32(expected + (16 + lane / 8) * 128 + (lane % 8) * 4, lane + 1);
        reference(&operations[slide], 6);
        for (unsigned row = 0; row < 4; row++)
            for (unsigned col = 0; col < 4; col++) {
                unsigned lane = row * 4 + col;
                uint32_t value = read32(expected + (16 + lane / 8) * 128 + (lane % 8) * 4);
                if (value != lane + 1 + 8 * (row + slide + 1) * (col + 1))
                    fail(slide, lane, "mf4-oracle-layout");
            }
        for (unsigned reg = 16; reg < 18; reg++)
            for (unsigned byte = 32; byte < 128; byte++)
                if (expected[reg * 128 + byte] != 0x5d) fail(slide, byte, "mf4-oracle-tail");
    }
}

static void layout_reference_selftest(void) {
    /* Literal fixtures pin the native-established 64-bit input chunk boundary,
       independently of the loop's indexing and chunk-size calculation. */
    static const unsigned char ordinary[3][16] = {
        {0, 1, 2, 3, 64, 65, 66, 67, 4, 5, 6, 7, 68, 69, 70, 71},
        {0, 0, 1, 0, 64, 0, 65, 0, 2, 0, 3, 0, 66, 0, 67, 0},
        {0, 0, 0, 0, 64, 0, 0, 0, 1, 0, 0, 0, 65, 0, 0, 0},
    };
    static const unsigned char nibble[16] = {
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
    };
    static const struct Operation operations[] = {
        {.vd = 0, .vs1 = 1, .vs2 = 2, .kind = 3},
        {.vd = 0, .vs1 = 1, .vs2 = 2, .kind = 4},
        {.vd = 0, .vs1 = 1, .vs2 = 2, .kind = 5},
        {.vd = 0, .vs1 = 1, .vs2 = 2, .kind = 6},
    };
    for (unsigned kind = 3; kind <= 6; kind++) {
        for (unsigned width = 0; width < (kind >= 5 ? 4 : 3); width++) {
            unsigned sew = 8u << width;
            unsigned src = kind >= 5 ? 8 : sew * 2;
            const struct Operation *op = &operations[kind - 3];
            if (!layout_supported(op, sew)) fail(kind, sew, "layout-oracle-profile");
            for (unsigned i = 0; i < 128 / (src / 8); i++) {
                for (unsigned stream = 0; stream < 2; stream++) {
                    uint64_t value = kind >= 5 ? (i % 8) + (stream ? 0xf8 : 0) : i + stream * 64;
                    for (unsigned byte = 0; byte < src / 8; byte++)
                        expected[(stream + 1) * 128 + i * src / 8 + byte] = value >> (8 * byte);
                }
            }
            reference_layout(op, sew);
            const unsigned char *golden = kind >= 5 ? nibble : ordinary[width];
            for (unsigned i = 0; i < 16; i++)
                if (expected[i] != golden[i]) fail(kind, i, "layout-oracle-boundary");
        }
    }
}

static void saturation_inputs(const struct Operation *op, unsigned sew) {
    unsigned src = op->kind == 6 ? 8 : sew * 2;
    unsigned dst = op->kind == 6 ? 4 : sew;
    int64_t maximum = (INT64_C(1) << (dst - 1)) - 1;
    int64_t minimum = -(INT64_C(1) << (dst - 1));
    const int64_t values[] = {minimum - 1, minimum, minimum + 1, -1, 0, 1, maximum - 1, maximum, maximum + 1};
    for (unsigned stream = 0; stream < 2; stream++) {
        unsigned base = (stream ? op->vs2 : op->vs1) * 128;
        for (unsigned i = 0; i < 128 / (src / 8); i++) {
            uint64_t value = (uint64_t)values[(i + stream) % 9];
            for (unsigned byte = 0; byte < src / 8; byte++)
                input[base + i * src / 8 + byte] = expected[base + i * src / 8 + byte] = value >> (8 * byte);
        }
    }
}

int main(void) {
    unsigned count = 0;
    unsigned rejected = 0;
    layout_reference_selftest();
    mf4_reference_selftest();
    sparse_reference_selftest();
    hp_reference_selftest();
    fp_reference_selftest();
    uint64_t vlenb;
    __asm__ volatile("csrr %0, vlenb" : "=r"(vlenb));
    if (vlenb != 128) fail(0, vlenb, "vlenb");
#ifdef IME_LINUX
    printf("cpu=%d vlenb=%llu", sched_getcpu(), (unsigned long long)vlenb);
#ifdef IME_NATIVE
    puts_uart(" native_ime_comparison=enabled\n");
#else
    puts_uart(" translated_oracle_comparison=enabled\n");
#endif
#endif
    for (unsigned c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        unsigned modes = 100 + (cases[c].sweep_mf4 ? 256 : 0);
        for (unsigned mode = 0; mode < modes; mode++) {
            unsigned profile = mode >= 51 ? 6 : 0;
            unsigned local_mode = mode >= 51 ? mode - 51 : mode;
            if (cases[c].mixed && mode < 100 && local_mode >= 48) continue;
            unsigned seeds = cases[c].sparse_masks ? 21u : cases[c].hp_special ? 26u : cases[c].fp_special ? 38u : 5u;
            for (unsigned seed = 0; seed < seeds; seed++) {
                unsigned bits = 8u << (local_mode % 4);
                unsigned vl_case = (local_mode / 4) % 3;
                config_vtype = (local_mode % 4) * 8 + ((local_mode / 12) % 4) * 64 + profile;
                config_vl = vl_case == 0 ? 0 : vl_case == 1 ? 1 : 1024 / bits;
                if (profile == 6) config_vl = vl_case == 0 ? 0 : vl_case == 1 ? 1 : 256 / bits;
                config_vstart = local_mode == 48 ? 1 : 0;
                config_vcsr = (seed * 2 + mode % 2) % 8;
                static const unsigned float_initial_flags[] = {0, 1, 16, 31, 0};
                config_fcsr = cases[c].has_float ? (mode % 5) * 32 + float_initial_flags[seed % 5] : 117;
                if (mode < 51 && local_mode == 49) config_vtype = 1; /* m2 */
                if (mode < 51 && local_mode == 50) config_vtype = UINT64_MAX; /* vill */
                trap_expected = mode < 100 && local_mode >= 48;
                if (mode >= 100) {
                    unsigned item = mode - 100, width = 0;
                    while (item >= 4 * ((32u >> width) + 1)) {
                        item -= 4 * ((32u >> width) + 1);
                        width++;
                    }
                    bits = 8u << width;
                    unsigned maximum = 32u >> width;
                    config_vtype = width * 8 + item / (maximum + 1) * 64 + 6;
                    config_vl = item % (maximum + 1);
                    config_vstart = 0;
                    trap_expected = 0;
                }
                if (seed >= 5 && !(profile == 0 && local_mode >= 8 && local_mode < 12)) continue;
#ifdef IME_NATIVE
                if (trap_expected || (mode < 100 && vl_case != 2)) continue;
#endif
#ifdef IME_LINUX
                if (trap_expected) continue;
#endif
                trapped = 0;
                uint32_t random = 0x12345678u + seed * 1789 + c;
                for (unsigned i = 0; i < sizeof(input); i++) {
                    random = random * 1664525u + 1013904223u;
                    input[i] = expected[i] = seed == 0 ? (i % 2 ? 0x80 : 0xff) : random >> 24;
                    /* Distinct halves expose nibble swaps; all byte values and
                       row markers expose stride or sliding-boundary errors. */
                    if (seed == 3) input[i] = expected[i] = (i * 37 + i / 128) & 255;
                    if (seed == 4) input[i] = expected[i] = i % 2 ? 0x78 : 0xf0;
                }
                /* Force both unsigned wraparound and signed-boundary crossings
                   even for small Int4 dot products. */
                if (seed == 4) {
                    static const uint32_t accumulators[] = {UINT32_MAX - 3, 0x7ffffffe, 0x80000001, 1};
                    for (unsigned op = 0; op < cases[c].length; op++) {
                        if (cases[c].operations[op].kind != 0 && cases[c].operations[op].kind != 7) continue;
                        unsigned base = cases[c].operations[op].vd * 128;
                        for (unsigned lane = 0; lane < 64; lane++) {
                            write32(input + base + lane * 4, accumulators[lane % 4]);
                            write32(expected + base + lane * 4, accumulators[lane % 4]);
                        }
                    }
                    for (unsigned op = 0; op < cases[c].length; op++) {
                        const struct Operation *test = &cases[c].operations[op];
                        if ((test->kind == 4 || test->kind == 6) && layout_supported(test, bits))
                            saturation_inputs(test, bits);
                        if (test->kind == 7) {
                            for (unsigned i = 0; i < 128; i++)
                                input[test->aux * 128 + i] = expected[test->aux * 128 + i] = 0x33;
                        }
                    }
                }
                if (seed >= 5 && cases[c].sparse_masks) {
                    const struct Operation *test = &cases[c].operations[0];
                    unsigned value = seed - 5;
                    for (unsigned i = 0; i < 128; i++)
                        input[test->aux * 128 + i] = expected[test->aux * 128 + i] = value | (value << 4);
                }
                if (seed >= 5 && cases[c].hp_special)
                    hp_special_inputs(&cases[c].operations[0], seed - 5);
                if (seed >= 5 && cases[c].fp_special)
                    fp_special_inputs(&cases[c].operations[0], seed - 5);
                /* The native prefix increments v31 before IME reads its inputs. */
                for (unsigned i = 31 * 128; i < 4096; i++) expected[i]++;
                expected_fflags = 0;
                for (unsigned i = 0; i < 3; i++) expected_op_fflags[i] = 0;
                for (unsigned op = 0; op < cases[c].length && !trap_expected; op++) {
                    const struct Operation *test = &cases[c].operations[op];
                    unsigned lmul = test->lmul < 0 ? config_vtype & 7 : (unsigned)test->lmul;
                    if (!operation_supported(test, bits, lmul)) trap_expected = 1;
                    else if (test->kind == 8 || test->kind == 9) {
                        expected_op_fflags[op] = test->kind == 8 ? reference_hp(test) : reference_fp(test);
                        expected_fflags |= (unsigned)expected_op_fflags[op];
                    }
                    else if (test->kind == 7) reference_sparse(test);
                    else if (test->kind) reference_layout(test, bits);
                    else reference(test, lmul);
                }
                unsigned implementations = 1;
#ifdef IME_LINUX
                /* Rejection paths run under QEMU's trap handler. The Linux
                   oracle suite validates every supported positive state. */
                if (trap_expected) continue;
#endif
#ifdef IME_NATIVE
                implementations = 2;
#endif
                for (unsigned implementation = 0; implementation < implementations; implementation++) {
                    for (unsigned i = 0; i < sizeof(output); i++) output[i] = (unsigned char)~expected[i];
                    mixed_csr_mismatch = 0;
                    if (implementation == 0) cases[c].run();
#ifdef IME_NATIVE
                    else cases[c].native();
#endif
                    if (trapped != trap_expected) fail(count, trapped, "trap");
                    if (mixed_csr_mismatch) fail(count, 0, "mixed-boundary-csr");
                    if (stack_canary[0] != UINT64_C(0x76543210)
                        || stack_canary[1] != ~UINT64_C(0x76543210)) fail(count, 0, "stack-canary");
                    for (unsigned i = 0; i < 4096; i++)
                        if (output[i] != expected[i]) fail(count, i, "vector");
                    for (unsigned i = 0; i < 32; i++) {
                        if (before_gpr[i] != after_gpr[i]) fail(count, i, "gpr");
                        if (before_fpr[i] != after_fpr[i]) fail(count, i, "fpr");
                    }
                    for (unsigned i = 0; i < 5; i++) {
                        uint64_t wanted = before_csr[i] | (i == 4 && !trap_expected ? expected_fflags : 0);
                        if (wanted != after_csr[i]) fail(count, i, "csr");
                    }
                    rejected += trapped != 0;
                    count++;
                }
            }
        }
    }
    puts_uart("PASS cases="); number(count);
    puts_uart(" vectors=32x128B gprs=32 fprs=32 csr=vl,vtype,vstart,vcsr,fcsr");
    puts_uart(" completed="); number(count - rejected);
    puts_uart(" rejected="); number(rejected); puts_uart("\n");
    return 0;
}
