// Integration fixture for check_sign_clamp: a compare with 0 or -1
// and a select of the compared register and ZR that clamp it, which
// one logical op of the register and its sign mask does (GCC PR
// 125640).

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: max(x, 0), GCC 14's usual clamp.
    //   -> bic w0, w20, w20, asr #31
    cmp     w20, #0
    csel    w0, w20, wzr, ge
    str     w0, [x1]

    // Positive: min(x, 0) with the arms the other way round.
    //   -> and x2, x3, x3, asr #63
    cmp     x3, #0
    csel    x2, xzr, x3, gt
    str     x2, [x1, #8]

    // Positive: max(x, -1), as PR 125640 writes it.
    //   -> orr w4, w5, w5, asr #31
    cmn     w5, #1
    csinv   w4, w5, wzr, ge
    str     w4, [x1, #16]

    // Negative: x > 0 ? x : -1 is not a clamp.
    cmp     w6, #0
    csinv   w7, w6, wzr, gt
    str     w7, [x1, #20]

    // Negative: the flags are read again.
    cmp     w8, #0
    csel    w9, w8, wzr, gt
    b.eq    1f
    str     w9, [x1, #24]
1:
    ret
