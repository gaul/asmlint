// Integration fixture for check_extend_add_sub_fold's zero-extend
// producers (MOV Wd, Wm and UBFX Xd, Xn, #0, #32) and its CMP/CMN
// consumers. fixtures/extend_add_sub_fold.s holds the rest.

    .text
    .globl  _main
    .p2align 2
_main:
    // Zero-extend into ADD/SUB.
    // 1) In place, as V8 extends an index; x11 dies at the MOV.
    mov     w11, w11
    add     x12, x8, x11            // -> add x12, x8, w11, uxtw
    mov     x11, #1

    // 2) The ADD overwrites the extension.
    mov     w9, w1
    add     x9, x2, x9              // -> add x9, x2, w1, uxtw

    // 3) UBFX spelling, with a shift.
    ubfx    x9, x1, #0, #32
    sub     x9, x2, x9, lsl #2      // -> sub x9, x2, w1, uxtw #2

    // Extends into CMP/CMN.
    // 4) Zero-extend.
    mov     w9, w1
    cmp     x2, x9                  // -> cmp x2, w1, uxtw
    mov     x9, #2

    // 5) Sign-extend.
    sxtw    x9, w1
    cmp     x2, x9                  // -> cmp x2, w1, sxtw
    mov     x9, #3

    // 6) CMN commutes.
    sxtw    x9, w1
    cmn     x9, x2                  // -> cmn x2, w1, sxtw
    mov     x9, #4

    // 7) A byte, in a 32-bit compare.
    uxtb    w9, w1
    cmp     w2, w9                  // -> cmp w2, w1, uxtb
    mov     x9, #5

    // Negatives:
    // N1) CMP does not commute.
    mov     w9, w1
    cmp     x9, x2
    mov     x9, #6

    // N2) A zero-extend that stays: no finding.
    mov     w9, w1
    cmp     x2, x9
    add     x4, x4, x9
    mov     x9, #7

    // N3) A 32-bit ADD never saw the extension.
    mov     w9, w1
    add     w9, w2, w9

    // L) A sign-extend that stays still gets the consumer-only finding.
    sxtw    x9, w1
    cmp     x2, x9
    add     x4, x4, x9

    ret
