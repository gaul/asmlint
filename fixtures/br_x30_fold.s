// Integration fixture for check_br_x30.

    .text
    .globl  _main
    .p2align 2
_main:
    // 1) The spelled-out return: the identical transfer, but only
    //    RET engages the return-address predictor.
    add     x0, x1, x2
    br      x30

    // Negatives:
    // N1) An ordinary indirect branch.
    br      x17

    // N2) A call through x30 is not a return.
    blr     x30

    // N3) The real thing.
    ret

    // N4) A callee entered with a hand-set link register and no BL:
    //     the return-address predictor has nothing to pop.
    adr     x30, 1f
    cbnz    x20, 2f
1:  ret
2:  cbz     w1, 3f
    ldr     w16, [x1, #4]
3:  br      x30

    // N5) An adjusted link register is not the caller's return
    //     address.
    sub     x30, x30, #4
    add     x1, x1, x16, lsr #32
    br      x30
