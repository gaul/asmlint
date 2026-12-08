// Integration fixture for check_copy_use_fold.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives: a copy tested and then dead on both edges.
    // 1) As SpiderMonkey's Ion leaves it.
    mov     w9, w3
    cbnz    w9, 1f                  // -> cbnz w3
    mov     x9, #1
1:  mov     x9, #2

    // 2) An X-form test of a W copy is a W-form test of the source.
    mov     w9, w3
    cbz     x9, 2f                  // -> cbz w3
    mov     x9, #3
2:  mov     x9, #4

    // 3) A bit test.
    mov     x9, x3
    tbnz    x9, #40, 3f             // -> tbnz x3, #40
    mov     x9, #5
3:  mov     x9, #6

    // Negatives:
    // N1) The copy is read at the target.
    mov     w9, w3
    cbnz    w9, 4f
    mov     x9, #7
    b       5f
4:  add     x2, x2, x9
5:  mov     x9, #8

    // N2) The copy is read on the fall-through.
    mov     w9, w3
    cbnz    w9, 6f
    add     x2, x2, x9
6:  mov     x9, #9

    // N3) Bit 40 of a W copy is a constant zero.
    mov     w9, w3
    tbz     x9, #40, 7f
    mov     x9, #10
7:  mov     x9, #11

    // Stores of a copy.
    // 4) A stack store, as SpiderMonkey's wasm baseline leaves it.
    mov     w9, w0
    str     w9, [sp, #108]          // -> str w0, [sp, #108]
    mov     x9, #12

    // 5) A byte of an X copy, by register offset.
    mov     x9, x0
    strb    w9, [x1, x2]            // -> strb w0, [x1, x2]
    mov     x9, #13

    // N4) An X store of a W copy writes the cleared top half.
    mov     w9, w0
    str     x9, [sp, #104]
    mov     x9, #14

    // N5) The copy is the base.
    mov     x9, x0
    str     x9, [x9]
    mov     x9, #15

    // N6) The copy is read again.
    mov     w9, w0
    str     w9, [sp, #108]
    add     x2, x2, x9

    // 6) An STP of the copy (GCC PR 115984), and one of a W copy in
    //    both slots with writeback.
    mov     x4, x2
    stp     x4, x5, [x0]            // -> stp x2, x5, [x0]
    mov     x4, #16
    mov     w9, w0
    stp     w9, w9, [x1, #-8]!      // -> stp w0, w0, [x1, #-8]!
    mov     x9, #17

    // N7) An X pair of a W copy; writeback through the source.
    mov     w9, w0
    stp     x9, x3, [sp, #16]
    mov     x9, #18
    mov     x9, x1
    stp     x9, x3, [x1, #16]!
    mov     x9, #19

    ret
