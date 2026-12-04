// Integration fixture for check_zero_shift_cmp.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: the high 17 bits, SpiderMonkey's tag test after an
    // unboxing EOR.
    cmp     xzr, x0, lsr #47
    b.ne    1f

    // Positive: LSL keeps the low bits.
    cmp     wzr, w1, lsl #8
    b.eq    1f

    // Positive: ASR is zero exactly when LSR is.
    cmp     xzr, x2, asr #16
    b.eq    1f

    // Positive: CMN sets Z the same way.
    cmn     xzr, x3, lsr #32
    b.ne    1f

    // Negative: a real first operand.
    cmp     x6, x5, lsr #47
    b.ne    1f

    // Negative: B.LO reads C, which TST clears.
    cmp     xzr, x7, lsr #47
    b.lo    1f

    // Negative: the fall-through reads N and V.
    cmp     xzr, x8, lsr #47
    b.ne    1f
    cset    w9, lt

    // Negative: the branch target reads C.
    cmp     xzr, x10, lsr #47
    b.ne    2f
    cmp     x11, #1
1:
    ret
2:
    cset    w12, hs
    ret
