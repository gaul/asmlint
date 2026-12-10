// Integration fixture for the all-ones arm of check_mov_zero_to_xzr.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: ADC of all ones is SBC of zero.
    mov     x16, #-1
    adc     x0, x1, x16             // -> sbc x0, x1, xzr
    mov     x16, #1

    // Positive: ADC is commutative.
    mov     x16, #-1
    adc     x2, x16, x1             // -> sbc x2, x1, xzr
    mov     x16, #2

    // Positive: SBC of all ones is ADC of zero, flags included.
    mov     w16, #-1
    sbcs    w3, w1, w16             // -> adcs w3, w1, wzr
    mov     x16, #3

    // Positive: the destination borrowed for the constant, as VIXL's
    // Adc(x4, x1, -1) emits it.
    mov     x4, #-1
    adc     x4, x1, x4              // -> sbc x4, x1, xzr
    str     x4, [x1]

    // Negative: SBC complements only its second operand.
    mov     x16, #-1
    sbc     x5, x16, x1
    mov     x16, #4

    // Negative: a W chain leaves 0xffffffff in x16.
    mov     w16, #-1
    adc     x6, x1, x16
    mov     x16, #5

    // Negative: not all ones.
    mov     x16, #-2
    adc     x7, x1, x16
    mov     x16, #6

    ret
