// Integration fixture for check_mov_abs_access_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: an absolute address dereferenced through a zero
    // index, as JavaScriptCore's macro assembler emits it. The low
    // halfword rides in the load's offset; the register dies at the
    // overwrite below.
    movz    x17, #0x28
    movk    x17, #0x1c40, lsl #16
    movk    x17, #0x1, lsl #32
    ldr     x0, [x17, xzr]          // -> ldr x0, [x17, #0x28]
    mov     x17, #1

    // Positive: the load overwrites the address register, so the
    // finding emits at once.
    movz    x16, #0x8
    movk    x16, #0x1c40, lsl #16
    movk    x16, #0x1, lsl #32
    ldr     x16, [x16, xzr]         // -> ldr x16, [x16, #0x8]

    // Positive: an immediate offset joins the address.
    movz    x17, #0x20
    movk    x17, #0x1c40, lsl #16
    movk    x17, #0x1, lsl #32
    ldr     w1, [x17, #8]           // -> ldr w1, [x17, #0x28]
    mov     x17, #2

    // Positive: a byte store takes any low twelve bits.
    movz    x17, #0x372
    movk    x17, #0x1c40, lsl #16
    strb    w2, [x17, xzr]          // -> strb w2, [x17, #0x372]
    mov     x17, #3

    // Positive: a low part the access size does not divide goes in
    // the unscaled form.
    movz    x17, #0xf3
    movk    x17, #0x1c40, lsl #16
    ldr     x3, [x17, xzr]          // -> ldur x3, [x17, #0xf3]
    mov     x17, #4

    // Negative: no LDRH offset empties this low halfword.
    movz    x17, #0x3702
    movk    x17, #0x1c40, lsl #16
    movk    x17, #0x1, lsl #32
    ldrh    w4, [x17, xzr]
    mov     x17, #5

    // Negative: the register is read after the access.
    movz    x17, #0x28
    movk    x17, #0x1c40, lsl #16
    movk    x17, #0x1, lsl #32
    ldr     x5, [x17, xzr]
    add     x6, x17, #1

    // Negative: the low bits are already in the access.
    movz    x17, #0x1c40, lsl #16
    movk    x17, #0x1, lsl #32
    ldr     x7, [x17, #0x28]
    mov     x17, #6

    ret
