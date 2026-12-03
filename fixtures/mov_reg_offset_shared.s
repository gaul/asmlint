// Integration fixture for check_mov_reg_offset_shared: a MOV chain
// kept in its register for several register-offset accesses off the
// same base.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives:
    // 1) A far field read, changed and written back.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, x9]
    add     x8, x8, #1
    str     x8, [x0, x9]        // -> add x9, x0, #0x7a, lsl #12 ; both through x9
    mov     x9, #0
    // 2) Three accesses, the last a load into the register itself.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, x9]
    ldrb    w10, [x0, x9]
    ldr     x9, [x0, x9]
    // 3) A negative offset.
    mov     x9, #0xfffffffffffffff8
    movk    x9, #0xfffe, lsl #16
    ldr     d0, [x0, x9]
    str     d0, [x0, x9]        // -> sub x9, x0, #0x11, lsl #12
    mov     x9, #0
    ret

    // Negatives:
    // 4) The second access through another base.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, x9]
    ldr     x10, [x1, x9]
    mov     x9, #0
    // 5) The base written between the accesses.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, x9]
    add     x0, x0, #8
    str     x8, [x0, x9]
    mov     x9, #0
    // 6) The register read after the last access.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, x9]
    str     x8, [x0, x9]
    str     x9, [x1]
    // 7) A branch into the span: the second access is reached with
    //    another index.
    movz    w9, #0xa3e8
    movk    w9, #7, lsl #16
    ldr     x8, [x0, x9]
1:  str     x8, [x0, x9]
    mov     x9, #0
    cbz     x8, 1b
    ret
