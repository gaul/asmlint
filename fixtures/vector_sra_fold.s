// Integration fixture for check_vector_sra_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives (the movi ends the shifted value's register, which
    // commits the finding):
    // 1) Unsigned.
    ushr    v1.4s, v2.4s, #3
    add     v0.4s, v0.4s, v1.4s     // -> usra v0.4s, v2.4s, #3
    movi    v1.2d, #0

    // 2) Signed, the shifted value first.
    sshr    v1.16b, v2.16b, #7
    add     v0.16b, v1.16b, v0.16b  // -> ssra v0.16b, v2.16b, #7
    movi    v1.2d, #0

    // 3) Rounding.
    urshr   v1.2d, v2.2d, #63
    add     v0.2d, v0.2d, v1.2d     // -> ursra v0.2d, v2.2d, #63
    movi    v1.2d, #0

    // 4) A narrower ADD.
    ushr    v1.4s, v2.4s, #3
    add     v0.2s, v0.2s, v1.2s     // -> usra v0.2s, v2.2s, #3
    movi    v1.2d, #0

    // Negatives:
    // N1) A wider ADD than the shift.
    ushr    v1.2s, v2.2s, #3
    add     v0.4s, v0.4s, v1.4s
    movi    v1.2d, #0

    // N2) The sum goes to a third register.
    ushr    v1.4s, v2.4s, #3
    add     v3.4s, v0.4s, v1.4s
    movi    v1.2d, #0

    // N3) Another lane size.
    ushr    v1.4s, v2.4s, #3
    add     v0.8h, v0.8h, v1.8h
    movi    v1.2d, #0

    // N4) The shifted value is read again.
    ushr    v1.4s, v2.4s, #3
    add     v0.4s, v0.4s, v1.4s
    mov     v4.16b, v1.16b
    movi    v1.2d, #0

    ret
