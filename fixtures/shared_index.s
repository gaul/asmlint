// Integration fixture for check_shared_index: an index shift or
// extend read by two or more register-offset accesses and nothing
// else, which each access can do itself.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: GCC PR 114510, one shift under two loads.
    //   -> ldr w3, [x0, x2, lsl #2] ; ldr w4, [x1, x2, lsl #2]
    lsl     x2, x2, #2
    ldr     w3, [x0, x2]
    ldr     w4, [x1, x2]
    mov     x2, x15
    add     w3, w3, w4

    // Positive: a read-modify-write of one element across a gap, the
    // shift into another register.
    //   -> [x20, x1, lsl #3] twice
    lsl     x8, x1, #3
    ldr     x9, [x20, x8]
    orr     x9, x9, x3
    str     x9, [x20, x8]
    mov     x8, x15

    // Positive: a word index, zero-extended and scaled, under two
    // stores.
    //   -> [x6, w0, uxtw #3] and [x7, w0, uxtw #3]
    ubfiz   x10, x0, #3, #32
    str     x20, [x6, x10]
    add     x17, x17, #1
    str     xzr, [x7, x10]
    mov     x10, x15

    // Positive: a sign-extended index under three accesses of three
    // sizes, the last a load into the index.
    //   -> [x0, w16, sxtw #3], [x1, w16, sxtw], [x4, w16, sxtw]
    sxtw    x9, w16
    ldr     x10, [x0, x9, lsl #3]
    ldrb    w12, [x1, x9]
    ldr     x9, [x4, x9]

    // Positive: five accesses, one more than the finding prints.
    lsl     x11, x12, #2
    ldr     w13, [x0, x11]
    ldr     w14, [x1, x11]
    ldr     s0, [x2, x11]
    str     w13, [x3, x11]
    str     w14, [x4, x11]
    mov     x11, x15

    // Negative: the index is also added.
    lsl     x2, x2, #2
    ldr     w3, [x0, x2]
    ldr     w4, [x1, x2]
    add     x5, x0, x2
    mov     x2, x15

    // Negative: the second access is of another size.
    lsl     x2, x2, #2
    ldr     w3, [x0, x2]
    ldr     x4, [x1, x2]
    mov     x2, x15

    // Negative: the shift's source is overwritten between the two.
    lsl     x8, x1, #3
    ldr     x9, [x20, x8]
    mov     x1, #1
    str     x9, [x21, x8]
    mov     x8, x15

    // Negative: an index scaled by 2 or by 16, slow in an address on
    // many cores (LLVM's addr-lsl-slow-14).
    lsl     x2, x2, #1
    ldrh    w3, [x0, x2]
    ldrh    w4, [x1, x2]
    mov     x2, x15
    lsl     x2, x2, #4
    ldr     q0, [x0, x2]
    str     q0, [x1, x2]
    mov     x2, x15

    // Negative: the index is a base, or is itself stored.
    lsl     x2, x2, #3
    ldr     x3, [x0, x2]
    ldr     x4, [x2, x2]
    mov     x2, x15
    lsl     x2, x2, #3
    ldr     x3, [x0, x2]
    str     x2, [x1, x2]
    mov     x2, x15

    // One access directly after the shift is check_index_ldr_fold's.
    lsl     x2, x2, #2
    ldr     w3, [x0, x2]
    mov     x2, x15

    ret
