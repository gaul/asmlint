// Integration fixture for check_wshift_sxtw_fold: a 32-bit shift or
// bitfield extract whose result is then sign-extended to 64 bits, as
// GCC 14 emits `(long)(x >> n)` and `(long)(x << n)` for a 32-bit x
// (GCC PRs 118648 and 127288).

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: PR 127288's store of an int shifted right.
    //   -> sbfx x1, x1, #2, #30
    ldr     w1, [x1]
    asr     w1, w1, #2
    sxtw    x1, w1
    str     x1, [x0]

    // Positive: a left shift, into another register.
    //   -> sbfiz x8, x9, #3, #29
    lsl     w8, w9, #3
    sxtw    x8, w8
    str     x8, [x0, #8]

    // Positive: SBFX with lsb > 0 and SBFIZ keep their field.
    //   -> sbfx x2, x3, #4, #12
    //   -> sbfiz x4, x5, #6, #10
    sbfx    w2, w3, #4, #12
    sxtw    x2, w2
    sbfiz   w4, w5, #6, #10
    sxtw    x4, w4
    stp     x2, x4, [x0, #16]

    // Positive: two instructions between that leave both registers
    // alone.
    //   -> sbfx x6, x7, #5, #27
    asr     w6, w7, #5
    add     w10, w11, #1
    eor     x12, x13, x14
    sxtw    x6, w6
    stp     x6, x10, [x0, #32]

    // Positive: the SXTW writes elsewhere and the shifted value is
    // overwritten after it.
    //   -> sbfx x15, x9, #7, #25
    asr     w9, w9, #7
    sxtw    x15, w9
    mov     w9, #0
    stp     x15, x9, [x0, #48]

    // Negative: the shifted value is read in between.
    asr     w1, w2, #3
    add     w3, w1, #1
    sxtw    x1, w1
    stp     x1, x3, [x0, #64]

    // Negative: the source is overwritten in between.
    lsl     w1, w2, #3
    ldr     w2, [x0, #200]
    sxtw    x1, w1
    stp     x1, x2, [x0, #80]

    // Negative: the shifted value is read after an SXTW writing
    // elsewhere.
    asr     w1, w4, #3
    sxtw    x3, w1
    stp     x1, x3, [x0, #96]

    // Negative: LSR leaves bit 31 clear, so the SXTW zero-extends; an
    // X-form ASR's SXTW reads its low half.
    lsr     w1, w5, #3
    sxtw    x1, w1
    asr     x3, x6, #3
    sxtw    x3, w3
    stp     x1, x3, [x0, #112]

    ret
