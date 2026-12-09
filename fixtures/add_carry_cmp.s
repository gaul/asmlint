// Integration fixture for check_add_carry_cmp: a sum compared with
// one of its operands is the carry of the addition, which ADDS leaves
// in C.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: a + b < a under a branch (GCC PR 116815).
    //   -> adds x8, x9, x10 ; b.hs 9f
    add     x8, x9, x10
    cmp     x8, x9
    b.lo    9f
    subs    x9, x9, #1

    // Positive: the overflow flag as a value, the sum in place and
    // compared with the other addend.
    //   -> adds x13, x13, x0 ; cset w27, lo
    add     x13, x13, x0
    cmp     x13, x0
    cset    w27, hs
    subs    x9, x9, #1

    // Positive: an immediate, the compare turned round, two readers
    // across a gap.
    //   -> adds w3, w4, #16 ; cset w5, hs ; csel x6, x7, x8, lo
    add     w3, w4, #16
    cmp     w4, w3
    cset    w5, hi
    mov     x7, x11
    csel    x6, x7, x8, ls
    subs    x9, x9, #1

    // Positive: under a CCMP, which rewrites the flags itself.
    //   -> adds x8, x9, x10 ; ccmp x1, x2, #0, lo
    add     x8, x9, x10
    cmp     x8, x10
    ccmp    x1, x2, #0, hs
    cset    w12, eq
    subs    x9, x9, #1

    // Negative: a reader of Z.
    add     x8, x9, x10
    cmp     x8, x9
    b.eq    9f
    subs    x9, x9, #1

    // Negative: HI belongs to the compare turned round.
    add     x8, x9, x10
    cmp     x8, x9
    cset    w5, hi
    subs    x9, x9, #1

    // Negative: the carry read as a value.
    add     x8, x9, x10
    cmp     x8, x9
    adc     x0, x1, x2
    subs    x9, x9, #1

    // Negative: a compare with a third register, and one at the
    // other width.
    add     x8, x9, x10
    cmp     x8, x11
    cset    w5, lo
    subs    x9, x9, #1
    add     x8, x9, x10
    cmp     w8, w9
    cset    w5, lo
    subs    x9, x9, #1

    // Negative: a shifted addend.
    add     x8, x9, x10, lsl #1
    cmp     x8, x9
    cset    w5, lo
    subs    x9, x9, #1

9:
    ret
