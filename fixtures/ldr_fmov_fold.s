// Integration fixture for check_ldr_fmov_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives: the general register dies at the MOV that follows.
    // 1) A frame slot, as SpiderMonkey's wasm baseline reloads one.
    ldr     x9, [sp, #80]
    fmov    d0, x9                  // -> ldr d0, [sp, #80]
    mov     x9, #1

    // 2) A word by register offset.
    ldr     w9, [x1, x2]
    fmov    s1, w9                  // -> ldr s1, [x1, x2]
    mov     x9, #2

    // 3) An unscaled load stays unscaled.
    ldur    x9, [x1, #-8]
    fmov    d3, x9                  // -> ldur d3, [x1, #-8]
    mov     x9, #3

    // Negatives:
    // N1) The loaded value is read again.
    ldr     x9, [sp, #80]
    fmov    d0, x9
    add     x2, x2, x9
    mov     x9, #4

    // N2) A word load under a doubleword FMOV.
    ldr     w9, [sp, #80]
    fmov    d0, x9
    mov     x9, #5

    // N3) A sign-extending load.
    ldrsw   x9, [sp, #80]
    fmov    d0, x9
    mov     x9, #6

    ret
