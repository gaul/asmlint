// Integration fixture for check_mov_csel_const_pair.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives (the deleted constant's register dies at the trailing
    // mov, so the deferred finding emits):
    // 1) One apart, the larger in the else slot.
    mov     x16, #5
    mov     x17, #6
    csel    x0, x16, x17, eq        // -> csinc x0, x16, x16, eq
    mov     x17, #0x777

    // 2) The larger in the then slot: the condition inverts.
    mov     x16, #5
    mov     x17, #6
    csel    x0, x17, x16, eq        // -> csinc x0, x16, x16, ne
    mov     x17, #0x777

    // 3) Complements.
    mov     x16, #5
    mov     x17, #-6
    csel    x0, x16, x17, lt        // -> csinv x0, x16, x16, lt
    mov     x17, #0x777

    // 4) Negations.
    mov     w16, #5
    mov     w17, #-5
    csel    w0, w16, w17, hi        // -> csneg w0, w16, w16, hi
    mov     w17, #0x777

    // 5) A two-instruction chain.
    mov     x16, #0x2345
    movk    x16, #0x1, lsl #16
    mov     x17, #0x2346
    movk    x17, #0x1, lsl #16
    csel    x0, x16, x17, eq        // -> csinc x0, x16, x16, eq
    mov     x17, #0x777

    // 6) The second constant is the smaller: it stays and the first
    //    MOV goes.
    mov     x16, #6
    mov     x17, #5
    csel    x0, x16, x17, eq        // -> csinc x0, x17, x17, ne
    mov     x16, #0x777

    // 7) The select overwrites the deleted constant's register.
    mov     x16, #5
    mov     x17, #6
    csel    x17, x16, x17, eq       // -> csinc x17, x16, x16, eq

    // Negatives:
    // N1) Unrelated constants.
    mov     x16, #5
    mov     x17, #10
    csel    x0, x16, x17, eq
    mov     x17, #0x777

    // N2) The deleted constant is read again.
    mov     x16, #5
    mov     x17, #6
    csel    x0, x16, x17, eq
    add     x1, x17, x2
    mov     x17, #0x777

    // N3) The other operand is not a constant.
    mov     x17, #6
    csel    x0, x3, x17, eq
    mov     x17, #0x777

    ret
