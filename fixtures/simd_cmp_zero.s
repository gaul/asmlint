// Integration fixture for check_simd_cmp_zero: a zeroing MOVI feeding a
// vector compare folds into the compare-with-#0 form.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives: the compare overwrites the zero register (Vd == Vz).
    // 1) CMEQ is symmetric.
    movi    v16.4s, #0
    cmeq    v16.4s, v16.4s, v0.4s        // -> cmeq v16.4s, v0.4s, #0

    // 2) CMGE, zero in Vm -> cmge ...,#0.
    movi    v16.4s, #0
    cmge    v16.4s, v0.4s, v16.4s        // -> cmge v16.4s, v0.4s, #0

    // 3) CMGE, zero in Vn -> the sense flips to cmle.
    movi    v16.4s, #0
    cmge    v16.4s, v16.4s, v0.4s        // -> cmle v16.4s, v0.4s, #0

    // 4) CMGT, zero in Vn -> flips to cmlt.
    movi    v16.4s, #0
    cmgt    v16.4s, v16.4s, v0.4s        // -> cmlt v16.4s, v0.4s, #0

    // 5) FP FCMGT, zero in Vm -> fcmgt ...,#0.0.
    movi    v16.4s, #0
    fcmgt   v16.4s, v0.4s, v16.4s        // -> fcmgt v16.4s, v0.4s, #0.0

    // 6) FP FCMGE, zero in Vn -> flips to fcmle.
    movi    v16.2d, #0
    fcmge   v16.2d, v16.2d, v0.2d        // -> fcmle v16.2d, v0.2d, #0.0

    // 7) The producer arrangement need not match: an 8B zero feeds a 16B
    //    compare (a 64-bit MOVI still clears all 128 bits).
    movi    v3.8b, #0
    cmeq    v3.16b, v3.16b, v7.16b       // -> cmeq v3.16b, v7.16b, #0

    // 8) The compare writes another register and the zero dies at the
    //    load that follows: the deferred tier.
    movi    v16.2d, #0
    fcmgt   v31.4s, v16.4s, v1.4s        // -> fcmlt v31.4s, v1.4s, #0.0
    ldr     q16, [x0]

    // 9) The zero also dies at a vector write of the whole register:
    //    a MOVI, a DUP, a vector MOV, a widening shift.
    movi    v16.2d, #0
    cmgt    v30.4s, v1.4s, v16.4s        // -> cmgt v30.4s, v1.4s, #0
    movi    v16.4s, #0x7f, msl #16
    movi    v17.2d, #0
    cmge    v29.4s, v17.4s, v1.4s        // -> cmle v29.4s, v1.4s, #0
    dup     v17.4s, w2
    movi    v18.2d, #0
    cmeq    v28.4s, v1.4s, v18.4s        // -> cmeq v28.4s, v1.4s, #0
    mov     v18.16b, v2.16b
    movi    v19.2d, #0
    fcmeq   v27.4s, v1.4s, v19.4s        // -> fcmeq v27.4s, v1.4s, #0.0
    sshll   v19.8h, v2.8b, #0

    // Negatives (no finding):
    // N0) A write that keeps part of the zero reads it: an ORR
    //     immediate, a lane insert, a widening shift of itself.
    movi    v20.2d, #0
    cmgt    v26.4s, v1.4s, v20.4s
    orr     v20.4s, #1
    movi    v21.2d, #0
    cmgt    v25.4s, v1.4s, v21.4s
    mov     v21.s[1], w2
    movi    v22.2d, #0
    cmgt    v24.4s, v1.4s, v22.4s
    sshll   v22.8h, v22.8b, #0

    // N1) MVNI materializes all-ones, not zero.
    mvni    v16.4s, #0
    cmeq    v16.4s, v16.4s, v0.4s

    // N2) The compare does not overwrite the zero register (Vd != Vz),
    //     and the zero is read again.
    movi    v16.4s, #0
    cmeq    v5.4s, v16.4s, v0.4s
    orr     v6.16b, v6.16b, v16.16b

    // N3) Unsigned CMHI has no compare-with-#0 equivalent.
    movi    v16.4s, #0
    cmhi    v16.4s, v0.4s, v16.4s

    ret
