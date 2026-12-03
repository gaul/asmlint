// Integration fixture for check_mov_reg_offset_split.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives:
    // 1) rustc: a global-context field at 0x7a3e8, two links and a
    //    register-offset load.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x8, x9]        // -> add x9, x8, #0x7a, lsl #12 ; ldr x8, [x9, #0x3e8]
    mov     x9, #0
    ret

    // 2) The load writes the constant register itself.
    movz    x9, #0xa3e8
    movk    x9, #7, lsl #16
    ldr     x9, [x8, x9]        // -> add x9, x8, #0x7a, lsl #12 ; ldr x9, [x9, #0x3e8]
    ret

    // 3) A store, an SP base.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    str     x1, [sp, x9]        // -> add x9, sp, #0x7a, lsl #12 ; str x1, [x9, #0x3e8]
    mov     x9, #0
    ret

    // 4) A scaled index, and a low part the access size does not
    //    divide (the unscaled form).
    movz    w9, #0x100
    movk    w9, #1, lsl #16
    ldr     x8, [x0, x9, lsl #3]  // -> add x9, x0, #0x80, lsl #12 ; ldr x8, [x9, #0x800]
    mov     x9, #0
    movz    w9, #3
    movk    w9, #1, lsl #16
    ldr     x8, [x0, x9]        // -> add x9, x0, #0x10, lsl #12 ; ldur x8, [x9, #0x3]
    mov     x9, #0
    ret

    // 4a) A low part the size does not divide, just below the next
    //     multiple of 4096: the ADD goes past and the access reaches
    //     back.
    movz    w9, #0xffd
    movk    w9, #1, lsl #16
    ldr     x8, [x0, x9]        // -> add x9, x0, #0x11, lsl #12 ; ldur x8, [x9, #-0x3]
    mov     x9, #0
    ret

    // Negatives:
    // 5) One immediate reaches it (the sibling fold's).
    mov     x9, #0x1000
    ldr     x8, [x0, x9]
    mov     x9, #0
    // 6) Beyond one shifted ADD.
    movz    w9, #1
    movk    w9, #0x100, lsl #16
    ldr     x8, [x0, x9]
    mov     x9, #0
    // 7) Misaligned and beyond the unscaled range.
    movz    w9, #0x801
    movk    w9, #1, lsl #16
    ldr     x8, [x0, x9]
    mov     x9, #0
    // 8) The constant register read afterwards.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, x9]
    str     x9, [x0]
    // 9) A one-instruction index past the one immediate's reach: an
    //    ADD and the access are two instructions as well.
    mov     w9, #0x8008
    ldr     x8, [x0, x9]
    mov     x9, #0
    // 10) Two accesses share the chain, as a compiler leaves it when
    //     the constant stays in its register: the second reads it.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, x9]
    ldr     x10, [x1, x9]
    mov     x9, #0
    ret

    // FP/SIMD accesses:
    // 10a) A doubleword and a 128-bit store.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     d0, [x8, x9]        // -> add x9, x8, #0x7a, lsl #12 ; ldr d0, [x9, #0x3e8]
    movz    w9, #0xa3f0
    movk    w9, #7, lsl #16
    str     q1, [x8, x9]        // -> add x9, x8, #0x7a, lsl #12 ; str q1, [x9, #0x3f0]
    // 10b) Negative: 16 does not divide the low part.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     q0, [x8, x9]
    mov     x9, #0

    // 10c) An extending index: UXTW of the chain's word, and a W
    //      chain negative under SXTW (the SUB arm).
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, w9, uxtw]  // -> add x9, x0, #0x7a, lsl #12 ; ldr x8, [x9, #0x3e8]
    mov     w9, #0xfffffff8
    movk    w9, #0xfffe, lsl #16
    ldr     x8, [x0, w9, sxtw]  // -> sub x9, x0, #0x11, lsl #12 ; ldr x8, [x9, #0xff8]
    mov     x9, #0

    // The SUB arm (VIXL's MacroAssembler, runtimes/vixl work item 9):
    // 11) A negative offset a multiple of 4096.
    mov     x16, #0xffffffffffff1000
    movk    x16, #0xff00, lsl #16
    ldr     x0, [x1, x16]       // -> sub x16, x1, #0xfff, lsl #12 ; ldr x0, [x16]
    mov     x16, #0
    // 12) Past the address and back up with a scaled offset.
    mov     x16, #0xfffffffffffffff8
    movk    x16, #0xfffe, lsl #16
    str     x0, [x1, x16]       // -> sub x16, x1, #0x11, lsl #12 ; str x0, [x16, #0xff8]
    mov     x16, #0
    // 13) Short of it and down with an unscaled one.
    mov     x16, #0xfffffffffffffffd
    movk    x16, #0xfffe, lsl #16
    ldr     x0, [x1, x16]       // -> sub x16, x1, #0x10, lsl #12 ; ldur x0, [x16, #-0x3]
    mov     x16, #0
    // 13a) Past 16 MB: the largest shifted ADD, and the scaled offset
    //      holds the rest.
    mov     x16, #0xffe
    movk    x16, #0x100, lsl #16
    ldrh    w0, [x2, x16]       // -> add x16, x2, #0xfff, lsl #12 ; ldrh w0, [x16, #0x1ffe]
    mov     x16, #0
    // 13b) An odd offset under a 128-bit register: an unshifted ADD
    //      takes the odd part.
    mov     x16, #0x3f1
    movk    x16, #0x1, lsl #16
    ldr     q0, [x2, x16]       // -> add x16, x2, #0xff1 ; ldr q0, [x16, #0xf400]
    mov     x16, #0
    // 14) Negative: no remainder fits either way.
    mov     x16, #0xfffffffffffff7ff
    movk    x16, #0xfffe, lsl #16
    ldr     x0, [x1, x16]
    mov     x16, #0
    ret
