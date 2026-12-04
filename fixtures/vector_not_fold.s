// Integration fixture for check_vector_not_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives:
    // 1) The AND overwrites the complement.
    mvn     v1.16b, v2.16b
    and     v1.16b, v3.16b, v1.16b  // -> bic v1.16b, v3.16b, v2.16b

    // 2) ORR, the complement first, 64-bit.
    mvn     v4.8b, v2.8b
    orr     v4.8b, v4.8b, v3.8b     // -> orn v4.8b, v3.8b, v2.8b

    // 3) A 64-bit consumer of a 128-bit complement.
    mvn     v5.16b, v2.16b
    and     v5.8b, v3.8b, v5.8b     // -> bic v5.8b, v3.8b, v2.8b

    // 4) Another destination defers on the complement's register;
    //    the movi overwrites it and commits the finding.
    mvn     v6.16b, v2.16b
    and     v0.16b, v3.16b, v6.16b  // -> bic v0.16b, v3.16b, v2.16b
    movi    v6.2d, #0

    // 5) An MVN in place: the rewrite deletes it, and reads the
    //    register it would have complemented.
    mvn     v16.16b, v16.16b
    and     v16.16b, v3.16b, v16.16b // -> bic v16.16b, v3.16b, v16.16b

    // Negatives:
    // N1) A 128-bit consumer of a 64-bit complement, whose top half
    //     is zero.
    mvn     v7.8b, v2.8b
    and     v7.16b, v3.16b, v7.16b

    // N2) NEON has no EON.
    mvn     v17.16b, v2.16b
    eor     v17.16b, v3.16b, v17.16b

    // N3) The complement is read again.
    mvn     v18.16b, v2.16b
    and     v19.16b, v3.16b, v18.16b
    add     v20.16b, v18.16b, v18.16b
    movi    v18.2d, #0

    ret
