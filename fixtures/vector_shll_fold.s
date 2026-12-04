// Integration fixture for check_vector_shll_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives:
    // 1) UXTL is USHLL by 0.
    uxtl    v1.8h, v2.8b
    shl     v1.8h, v1.8h, #3        // -> ushll v1.8h, v2.8b, #3

    // 2) Signed, and the top half.
    sxtl2   v3.4s, v2.8h
    shl     v3.4s, v3.4s, #15       // -> sshll2 v3.4s, v2.8h, #15

    // 3) The shifts add up to the narrow lane's size: SHLL.
    ushll   v4.8h, v2.8b, #7
    shl     v4.8h, v4.8h, #1        // -> shll v4.8h, v2.8b, #8

    // 4) Another destination defers on the widened value's register;
    //    the movi overwrites it and commits the finding.
    uxtl    v5.2d, v2.2s
    shl     v0.2d, v5.2d, #5        // -> ushll v0.2d, v2.2s, #5
    movi    v5.2d, #0

    // Negatives:
    // N1) The shifts add up to more than the narrow lane's size.
    uxtl    v6.8h, v2.8b
    shl     v6.8h, v6.8h, #9

    // N2) A 64-bit SHL zeroes the top half.
    uxtl    v7.8h, v2.8b
    shl     v7.4h, v7.4h, #3

    // N3) Other lanes.
    uxtl    v16.8h, v2.8b
    shl     v16.4s, v16.4s, #3

    // N4) The widened value is read again.
    uxtl    v17.8h, v2.8b
    shl     v18.8h, v17.8h, #3
    mov     v19.16b, v17.16b
    movi    v17.2d, #0

    ret
