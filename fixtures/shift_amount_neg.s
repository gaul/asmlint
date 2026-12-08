// Integration fixture for check_shift_amount_neg: a constant less a
// register, read only as the amount of register shifts, which take it
// modulo the width -- so 32 or 64 less n is -n there, and 31 or 63
// less n is ~n.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: 1 << (32 - n), as Firefox's XUL computes it.
    //   -> neg w8, w13
    mov     w8, #32
    sub     w8, w8, w13
    mov     w9, #2
    lsl     w8, w9, w8
    str     w8, [x0]

    // Positive: GCC PR 123792's stdc_bit_ceil, 63 - clz feeding a
    // 64-bit shift across a gap.
    //   -> mvn w2, w1
    sub     x1, x0, #1
    mov     w2, #63
    clz     x1, x1
    cmp     x0, #1
    sub     w2, w2, w1
    mov     x1, #2
    lsl     x1, x1, x2
    csinc   x0, x1, xzr, hi
    mov     w2, #0
    str     x0, [x3]

    // Positive: into another register, read by two shifts.
    //   -> neg w10, w11
    mov     w8, #64
    sub     w10, w8, w11
    lsr     x3, x4, x10
    asr     w5, w6, w10
    mov     w10, #0
    mov     w8, #1
    stp     x3, x5, [x0, #8]

    // Negative: 32 - n under a 64-bit shift is not -n.
    mov     w8, #32
    sub     w8, w8, w13
    lsl     x8, x9, x8
    str     x8, [x0, #24]

    // Negative: the difference is also added.
    mov     w8, #64
    sub     w10, w8, w11
    lsr     x3, x4, x10
    add     w5, w6, w10
    stp     x3, x5, [x0, #32]

    ret
