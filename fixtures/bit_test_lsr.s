// Integration fixture for check_bit_test_lsr. Each case's branch goes
// to a label that overwrites the shifted register and the flags, and
// the fall-through does the same, so the deferred proofs complete.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: LLVM 22's switch bit test, the mask loaded between the
    // LSL and the TST into the register that held the 1.
    //   -> lsr w8, w9, w8 ; tbnz w8, #0, L1
    mov     w9, #1
    lsl     w8, w9, w8
    mov     w9, #0x6009
    tst     w8, w9
    b.ne    1f
    mov     w8, #0
    cmp     w0, #0
1:
    mov     w8, #1
    cmp     w1, #0

    // Positive: GCC's order, the mask loaded before the LSL, X form.
    //   -> lsr x5, x7, x4 ; tbz w5, #0, L2
    mov     x13, #1
    mov     x7, #0x530
    lsl     x5, x13, x4
    tst     x5, x7
    b.eq    2f
    mov     x5, #0
    mov     x13, #0
    cmp     w0, #0
2:
    mov     x5, #1
    mov     x13, #1
    cmp     w1, #0

    // Positive: an immediate mask, which the MOV of the 1 loads.
    //   -> mov x8, #0x3f0000003f ; lsr x8, x8, x0 ; tbnz w8, #0, L3
    mov     w8, #1
    lsl     x8, x8, x0
    tst     x8, #0x3f0000003f
    b.ne    3f
    mov     x8, #0
    cmp     w0, #0
3:
    mov     x8, #2
    cmp     w1, #0

    // Negative: the shifted 1 is tested again after the branch, as
    // GCC does for a second mask.
    mov     w9, #1
    lsl     w8, w9, w8
    mov     w9, #0x6009
    tst     w8, w9
    b.ne    4f
    mov     w9, #0x30
    tst     w8, w9
    mov     w8, #0
4:
    mov     w8, #1
    cmp     w1, #0

    // Negative: the fall-through reads the TST's flags.
    mov     w9, #1
    lsl     w8, w9, w8
    mov     w9, #0x6009
    tst     w8, w9
    b.ne    5f
    cset    w10, eq
    mov     w8, #0
5:
    mov     w8, #1
    cmp     w1, #0

    // Negative: the mask is the 1 itself, which the rewrite deletes.
    mov     w10, #1
    lsl     w9, w10, w9
    tst     w9, w10
    b.ne    6f
    mov     w9, #0
    mov     w10, #0
    cmp     w0, #0
6:
    mov     w9, #1
    mov     w10, #1
    cmp     w1, #0

    // Negative: something between the TST and the branch.
    mov     w9, #1
    lsl     w8, w9, w8
    mov     w9, #0x6009
    tst     w8, w9
    add     w11, w11, #1
    b.ne    7f
    mov     w8, #0
    cmp     w0, #0
7:
    mov     w8, #1
    cmp     w1, #0
    ret
