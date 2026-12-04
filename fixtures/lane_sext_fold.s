// Integration fixture for check_lane_sext_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives:
    // 1) A byte lane, sign-extended in place.
    umov    w1, v0.b[3]
    sxtb    w1, w1                  // -> smov w1, v0.b[3]

    // 2) A halfword lane to X.
    umov    w2, v2.h[1]
    sxth    x2, w2                  // -> smov x2, v2.h[1]

    // 3) A word lane.
    mov     w3, v0.s[1]
    sxtw    x3, w3                  // -> smov x3, v0.s[1]

    // 4) The low word of doubleword lane 1 is word lane 2.
    mov     x4, v0.d[1]
    sxtw    x4, w4                  // -> smov x4, v0.s[2]

    // 5) Another destination: x9 must be dead, and the mov ends it.
    umov    w9, v0.b[3]
    sxtb    w5, w9                  // -> smov w5, v0.b[3]
    mov     x9, #0xd1ed

    // 6) FMOV moves lane 0 of its size.
    fmov    w16, s3
    sxtw    x16, w16                // -> smov x16, v3.s[0]

    // 7) The low halfword of the D register.
    fmov    x17, d3
    sxth    w17, w17                // -> smov w17, v3.h[0]

    // Negatives:
    // N1) An extension wider than the lane copies the zero extension.
    umov    w6, v0.b[3]
    sxth    w6, w6

    // N2) Another register extended.
    umov    w7, v0.b[3]
    sxtb    w10, w11

    // N3) The lane's register is read again.
    umov    w12, v0.b[3]
    sxtb    w13, w12
    add     x14, x14, x12
    mov     x12, #0xd1ed

    // N4) Not an extension of a whole lane.
    umov    w15, v0.h[3]
    sbfx    w15, w15, #0, #15

    ret
