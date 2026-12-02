// Integration fixture for check_fmov_str_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives: the general register dies at the MOV that follows.
    // 1) A frame slot, as SpiderMonkey's wasm baseline spills one.
    fmov    x9, d0
    str     x9, [sp, #72]           // -> str d0, [sp, #72]
    mov     x9, #1

    // 2) The low word of the doubleword.
    fmov    x9, d0
    str     w9, [x1]                // -> str s0, [x1]
    mov     x9, #2

    // 3) Lane 0 moved out.
    mov     w9, v0.s[0]
    str     w9, [sp, #108]          // -> str s0, [sp, #108]
    mov     x9, #3

    // 4) A halfword, by register offset.
    fmov    w9, s2
    strh    w9, [x1, x2]            // -> str h2, [x1, x2]
    mov     x9, #4

    // Negatives:
    // N1) The X store writes zeros the FP register does not hold.
    fmov    w9, s0
    str     x9, [sp, #72]
    mov     x9, #5

    // N2) Lane 1 is not the register's low word.
    mov     w9, v0.s[1]
    str     w9, [x1]
    mov     x9, #6

    // N3) The general register is read again.
    fmov    x9, d0
    str     x9, [sp, #72]
    add     x2, x2, x9
    mov     x9, #7

    ret
