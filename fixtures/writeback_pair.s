// Integration fixture for check_ldp_stp_writeback_coalesce: pops and
// pushes one register at a time, as SpiderMonkey's MacroAssembler
// emits them through its pseudo stack pointer x20.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: the frame epilogue's pop of FP and LR.
    //   -> ldp x29, x30, [x20], #16
    ldr     x29, [x20], #8
    ldr     x30, [x20], #8
    mov     sp, x20

    // Positive: a push of two registers, the second at the lower
    // address.
    //   -> stp x29, x30, [x20, #-16]!
    str     x30, [x20, #-8]!
    str     x29, [x20, #-8]!
    mov     sp, x20

    // Positive, with the Apple note: the pop reads back the slot the
    // push before it wrote.
    //   -> ldp x19, x2, [x20], #16 (Apple cores: ...)
    str     x16, [x20, #-8]!
    ldr     x19, [x20], #8
    ldr     x2, [x20], #8
    sub     sp, x20, #8

    // Positive: W registers, an LDRSW pair and D registers.
    //   -> ldp w1, w2, [x3], #8
    //   -> ldpsw x4, x5, [x3], #8
    //   -> stp d1, d0, [sp, #-16]!
    ldr     w1, [x3], #4
    ldr     w2, [x3], #4
    ldrsw   x4, [x3], #4
    ldrsw   x5, [x3], #4
    str     d0, [sp, #-8]!
    str     d1, [sp, #-8]!

    // Positive: four pops make two pairs, not three.
    //   -> ldp x0, x1, [x20], #16 ; -> ldp x2, x3, [x20], #16
    ldr     x0, [x20], #8
    ldr     x1, [x20], #8
    ldr     x2, [x20], #8
    ldr     x3, [x20], #8
    mov     sp, x20

    // Negative: the same register loaded twice (LDP x1, x1 is
    // CONSTRAINED UNPREDICTABLE).
    ldr     x1, [x20], #8
    ldr     x1, [x20], #8
    mov     sp, x20

    // Negative: post-indexed down and pre-indexed up have no pair.
    ldr     x1, [x20], #-8
    ldr     x2, [x20], #-8
    mov     sp, x20
    str     x1, [x20, #8]!
    str     x2, [x20, #8]!
    mov     sp, x20

    // Negative: a step of two registers leaves a gap between the
    // slots, and a W load beside an X load is two sizes.
    ldr     x1, [x20], #16
    ldr     x2, [x20], #16
    mov     sp, x20
    ldr     w1, [x20], #4
    ldr     x2, [x20], #8
    mov     sp, x20

    // Negative: a push and a pop, and two bases.
    str     x1, [x20, #-8]!
    ldr     x2, [x20], #8
    mov     sp, x20
    ldr     x1, [x20], #8
    ldr     x2, [x21], #8
    mov     sp, x20

    // Negative: SpiderMonkey's Darwin popRegs (Bug 2073458), which
    // avoids the pair on purpose: an offset load, then the
    // post-indexed one.
    ldr     x1, [x20, #8]
    ldr     x0, [x20], #16
    mov     sp, x20
    ret
