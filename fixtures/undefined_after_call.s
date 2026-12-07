// Integration fixture for the correctness audit's reads of what a
// call left undefined (-a correctness -m aapcs64 via the sidecar).
// The procedure call standard does not carry the condition flags
// across a call, nor x9-x17, nor the upper halves of v8-v15.

    .text
    .globl  _flags
    .p2align 2
_flags:
    stp     x29, x30, [sp, #-16]!
    // The flags after a direct call to something that is a function.
    bl      7f
    b.eq    1f                  // flagged
    // After an indirect one.
    blr     x8
    cset    w0, lt              // flagged
    // Clean: a compare in between.
    blr     x8
    cmp     w0, #0
    b.ne    1f
    // Clean: the callee is a straight-line fragment, as the outliner
    // makes, and the flags it leaves are the caller's.
    bl      8f
    b.eq    1f
    // Clean: the same call, but the reader is a join.
    bl      7f
1:
    cset    w0, eq
    ldp     x29, x30, [sp], #16
    ret

    .globl  _regs
_regs:
    stp     x29, x30, [sp, #-16]!
    // A scratch register after an indirect call.
    blr     x8
    add     x0, x0, x9          // flagged
    // The upper half of v8.
    blr     x8
    str     q8, [sp, #-16]!     // flagged
    // Clean: written first, and the low half of v9.
    blr     x8
    mov     x9, #1
    add     x0, x0, x9
    fmov    d0, d9
    // Clean: a direct call, whose callee the compiler may have seen.
    bl      7f
    add     x0, x0, x10
    // Clean: a TLS descriptor call keeps every register but x0.
    ldr     x1, [x0, #8]
    add     x0, x0, #8
    blr     x1
    add     x0, x0, x11
    ldp     x29, x30, [sp], #32
    ret

    // The callees are local labels so that no call carries a
    // relocation, which an object file's scan would step over.
7:
    cbz     x0, 6f
    mov     x0, #1
6:
    ret

8:
    cmp     x0, x1
    ret
