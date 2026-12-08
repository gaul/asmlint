// Integration fixture for check_sat_dec: x - (x != 0), a saturating
// decrement, which SUBS #1 and a CINC on the borrow compute (GCC PR
// 124848).

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: librustc_driver's.
    //   -> subs x9, x1, #1 ; cinc x9, x9, lo
    cmp     x1, #0
    cset    w9, ne
    sub     x9, x1, x9
    str     x9, [x0]

    // Positive: GCC's, in place, the CSET's register then dead.
    //   -> subs w19, w19, #1 ; cinc w19, w19, lo
    cmp     w19, #0
    cset    w0, ne
    sub     w19, w19, w0
    mov     w0, #0
    str     w19, [x2]

    // Negative: TST clears C, so HI never holds after it.
    tst     x2, x2
    cset    w3, hi
    sub     x4, x2, x3
    mov     x3, #0
    str     x4, [x5]

    // Negative: the flags are read after.
    cmp     w6, #0
    cset    w7, ne
    sub     w6, w6, w7
    b.eq    1f
    str     w6, [x5, #8]
1:
    ret
