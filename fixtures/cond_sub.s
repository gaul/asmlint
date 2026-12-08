// Integration fixture for check_cond_sub_fold: x - (c ? m : 0) after a
// compare of x and m, which SUBS and one CSEL do (GCC PR 127538).

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: GCC 16's conditional subtract.
    //   -> subs x1, x0, x1 ; csel x0, x1, x0, hs
    cmp     x0, x1
    csel    x1, x1, xzr, hs
    sub     x0, x0, x1
    mov     x1, #0
    str     x0, [x2]

    // Positive: LLVM's, ZR first, into the select.
    //   -> subs x8, x9, x8 ; csel x8, x9, x8, lo
    cmp     x9, x8
    csel    x8, xzr, x8, lo
    sub     x8, x9, x8
    str     x8, [x2, #8]

    // Negative: the select is read again.
    cmp     x3, x4
    csel    x5, x4, xzr, lt
    sub     x6, x3, x5
    add     x7, x5, #1
    stp     x6, x7, [x2, #16]

    ret
