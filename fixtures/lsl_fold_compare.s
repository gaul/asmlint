// Integration fixture for check_lsl_fold's CMP/CMN/TST consumers.
// fixtures/lsl_fold.s holds the consumers that write a register.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives: a compare writes no register, so each waits for the
    // shift's register to die at the MOV that follows.
    // 1) Shifted in place and tested, as V8 does it.
    lsl     x10, x10, #2
    tst     x15, x10                // -> tst x15, x10, lsl #2
    mov     x10, #1

    // 2) CMN commutes.
    lsr     x9, x1, #3
    cmn     x9, x2                  // -> cmn x2, x1, lsr #3
    mov     x9, #2

    // 3) A 32-bit ASR under CMP.
    asr     w9, w1, #5
    cmp     w2, w9                  // -> cmp w2, w1, asr #5
    mov     x9, #3

    // 4) A rotate rides on TST.
    ror     x9, x1, #7
    tst     x2, x9                  // -> tst x2, x1, ror #7
    mov     x9, #4

    // Negatives:
    // N1) CMP does not commute.
    lsl     x9, x1, #3
    cmp     x9, x2
    mov     x9, #5

    // N2) CMP has no rotate.
    ror     x9, x1, #7
    cmp     x2, x9
    mov     x9, #6

    // N3) The shifted value is read again.
    lsl     x9, x1, #3
    cmp     x2, x9
    add     x3, x3, x9
    mov     x9, #7

    ret
