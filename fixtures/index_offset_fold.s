// Integration fixture for check_index_offset_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives:
    // 1) V8's TurboFan: a double out of a FixedDoubleArray. The index
    //    register is overwritten afterwards.
    ubfiz   x22, x15, #3, #32
    add     x22, x22, #7
    ldr     d1, [x23, x22]         // -> add x22, x23, #0x7
    mov     x22, #0                //    ldr d1, [x22, w15, uxtw #3]

    // 2) A full-register index, a shifted SUB, and a load into the
    //    index register itself: emitted at once.
    lsl     x12, x13, #2
    sub     x12, x12, #1, lsl #12
    ldr     w12, [x11, x12]        // -> sub x12, x11, #0x1, lsl #12
                                   //    ldr w12, [x12, x13, lsl #2]

    // 3) A signed word index, an SP base and a store.
    sbfiz   x9, x13, #1, #32
    add     x9, x9, #15
    strh    w0, [sp, x9]           // -> add x9, sp, #0xf
    mov     x9, #0                 //    strh w0, [x9, w13, sxtw #1]

    // 4) A 128-bit register scales by 16.
    ubfiz   x9, x1, #4, #32
    add     x9, x9, #16
    ldr     q0, [x2, x9]           // -> add x9, x2, #0x10
    mov     x9, #0                 //    ldr q0, [x9, w1, uxtw #4]

    // 5) A sign-extending load; the base is the index's source.
    ubfiz   x9, x1, #2, #32
    add     x9, x9, #8
    ldrsw   x3, [x1, x9]           // -> add x9, x1, #0x8
    mov     x9, #0                 //    ldrsw x3, [x9, w1, uxtw #2]
    ret

    // Negatives:
    // N1) The shift is not the one the access scales by.
    ubfiz   x9, x1, #2, #32
    add     x9, x9, #7
    ldr     x0, [x2, x9]
    mov     x9, #0
    // N2) The index is shifted in place: the rewrite's ADD would
    //     overwrite it.
    ubfiz   x9, x9, #2, #32
    add     x9, x9, #7
    ldr     w0, [x2, x9]
    mov     x9, #0
    // N3) The base is the index register.
    lsl     x9, x1, #2
    add     x9, x9, #7
    ldr     w0, [x9, x9]
    mov     x9, #0
    // N4) The store writes the sum.
    lsl     x9, x1, #3
    add     x9, x9, #7
    str     x9, [x2, x9]
    mov     x9, #0
    // N5) The sum is read afterwards.
    ubfiz   x9, x1, #2, #32
    add     x9, x9, #7
    ldr     w0, [x2, x9]
    add     x3, x3, x9
    mov     x9, #0
    // N6) Not adjacent.
    ubfiz   x9, x1, #2, #32
    add     x9, x9, #7
    eor     x4, x4, x5
    ldr     w0, [x2, x9]
    mov     x9, #0
    // N7) The ADD sets the flags, or adds to another register.
    ubfiz   x9, x1, #2, #32
    adds    x9, x9, #7
    ldr     w0, [x2, x9]
    mov     x9, #0
    ubfiz   x9, x1, #2, #32
    add     x9, x6, #7
    ldr     w0, [x2, x9]
    mov     x9, #0
    // N8) The access scales the sum itself.
    lsl     x9, x1, #2
    add     x9, x9, #7
    ldr     w0, [x2, x9, lsl #2]
    mov     x9, #0
    // N9) A 32-bit shift wraps where the access's scaling does not.
    lsl     w9, w1, #2
    add     x9, x9, #7
    ldr     w0, [x2, x9]
    mov     x9, #0
    // N10) A prefetch names no register to load.
    lsl     x9, x1, #3
    add     x9, x9, #8
    prfm    pldl1keep, [x2, x9]
    mov     x9, #0
    ret
