// Integration fixture for check_fsub_fabs_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives (FABD is FPSub and then FPAbs of its result, the
    // pair's own two operations):
    // 1) Double precision, in place.
    fsub    d0, d1, d2
    fabs    d0, d0                  // -> fabd d0, d1, d2

    // 2) Single precision.
    fsub    s0, s1, s2
    fabs    s0, s0                  // -> fabd s0, s1, s2

    // 3) The difference written over a source.
    fsub    d0, d0, d2
    fabs    d0, d0                  // -> fabd d0, d0, d2

    // 4) FABS into another register defers on the difference's; the
    //    fmov overwrites v0 and commits the finding.
    fsub    d0, d1, d2
    fabs    d5, d0                  // -> fabd d5, d1, d2
    fmov    d0, d3

    // Negatives:
    // N1) Another precision.
    fsub    d0, d1, d2
    fabs    s0, s0

    // N2) The FABS reads something else.
    fsub    d0, d1, d2
    fabs    d0, d1

    // N3) The difference is read again before it is overwritten.
    fsub    d0, d1, d2
    fabs    d5, d0
    fadd    d6, d0, d0
    fmov    d0, d3

    // N4) No later write of the difference's register (the ret stops
    //     the scan).
    fsub    d0, d1, d2
    fabs    d5, d0

    ret
