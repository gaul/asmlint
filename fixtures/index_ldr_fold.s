// Integration fixture for the producers check_index_ldr_fold takes
// beyond SXTW (fixtures/sxtw_ldr_fold.s) and for the extended-register
// ADD under check_add_ldr_register_offset.

    .text
    .globl  _main
    .p2align 2
_main:
    // Zero-extended index: the access extends the word itself.
    // 1) The load kills the index register.
    mov     w9, w1
    ldr     x9, [x2, x9]            // -> ldr x9, [x2, w1, uxtw]

    // 2) Extended in place, as V8 does it.
    mov     w11, w11
    ldrb    w11, [x8, x11]          // -> ldrb w11, [x8, w11, uxtw]

    // 3) UBFX spelling and a scaled access; x9 dies at the next MOV.
    ubfx    x9, x1, #0, #32
    ldr     x3, [x21, x9, lsl #3]   // -> ldr x3, [x21, w1, uxtw #3]

    // 4) FP store through SP.
    mov     w9, w1
    str     d0, [sp, x9, lsl #3]    // -> str d0, [sp, w1, uxtw #3]
    mov     x9, #1

    // N1) The store writes the extended value.
    mov     w9, w1
    str     w9, [x2, x9]
    mov     x9, #2

    // N2) The index is read again.
    mov     w9, w1
    ldr     x3, [x2, x9]
    add     x4, x4, x9
    mov     x9, #3

    // Shifted index: the access scales it.
    // 5) LSL by the access size.
    lsl     x9, x1, #3
    ldr     x9, [x2, x9]            // -> ldr x9, [x2, x1, lsl #3]

    // 6) A word index, zero-extended and scaled.
    ubfiz   x9, x1, #1, #32
    ldrsh   x9, [x2, x9]            // -> ldrsh x9, [x2, w1, uxtw #1]

    // 7) A word index, sign-extended and scaled, under a store.
    sbfiz   x9, x1, #2, #32
    str     w3, [x2, x9]            // -> str w3, [x2, w1, sxtw #2]
    mov     x9, #4

    // 8) A 128-bit load scales by 16.
    lsl     x9, x1, #4
    ldr     q0, [x2, x9]            // -> ldr q0, [x2, x1, lsl #4]
    mov     x9, #5

    // N3) A shift the access does not scale by.
    lsl     x9, x1, #2
    ldr     x9, [x2, x9]

    // N4) A 32-bit shift wraps where the access's scaling does not.
    lsl     w9, w1, #3
    ldr     x9, [x2, x9]

    // N5) The access already scales the shifted index.
    lsl     x9, x1, #3
    ldr     x9, [x2, x9, lsl #3]

    // SXTW into an FP load.
    sxtw    x9, w1
    ldr     d1, [x2, x9, lsl #3]    // -> ldr d1, [x2, w1, sxtw #3]
    mov     x9, #6

    // Extended-register ADD as the address.
    // 9) A word index, zero-extended and scaled.
    add     x9, x9, w10, uxtw #3
    ldr     x9, [x9]                // -> ldr x9, [x9, w10, uxtw #3]

    // 10) Sign-extended, unscaled.
    add     x9, x2, w1, sxtw
    ldr     w9, [x9]                // -> ldr w9, [x2, w1, sxtw]

    // 11) An SP base, which the ADD spells with UXTX.
    add     x9, sp, x1, lsl #3
    ldr     x9, [x9]                // -> ldr x9, [sp, x1, lsl #3]

    // 12) A store, deferred until x9 dies.
    add     x9, x2, w1, sxtw #2
    str     w3, [x9]                // -> str w3, [x2, w1, sxtw #2]
    mov     x9, #7

    // N6) A shift the access does not scale by.
    add     x9, x2, w1, uxtw #2
    ldr     x9, [x9]

    // N7) A byte extend has no addressing form.
    add     x9, x2, w1, uxtb
    ldr     x9, [x9]

    ret
