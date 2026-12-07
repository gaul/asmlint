// Integration fixture for the correctness audit's frame checks (-a
// correctness -m aapcs64 via the sidecar): what a function owes its
// caller at a return. Each function has a branch in it, because
// straight-line code may be an outlined fragment and is not judged.

    .text
    .globl  _clean
    .p2align 2
_clean:
    // Clean: signed, a frame with a frame pointer and a dynamic
    // allocation, a callee-saved register saved and restored, and a
    // call that does not return on the way out.
    paciasp
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    sub     sp, sp, x1
    cbz     x0, 1f
    blr     x8
1:  mov     sp, x29
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    autiasp
    ret

    .globl  _stack
_stack:
    // One return leaves the frame on the stack.
    stp     x29, x30, [sp, #-16]!
    cbz     x0, 1f
    cbz     x1, 2f
    ldp     x29, x30, [sp], #16
    ret
1:  mov     w0, #1
    ret                         // flagged
    // Clean: after a call nothing of an epilogue has run, so the
    // call is taken not to return and the return for someone else's.
2:  bl      9f
    ret

    .globl  _popped
_popped:
    // The epilogue pops more than the prologue pushed.
    stp     x29, x30, [sp, #-16]!
    cbz     x0, 1f
    mov     w0, #1
1:  ldp     x29, x30, [sp], #32
    ret                         // flagged

    .globl  _saved
_saved:
    // x19 is saved, written, and restored on one path only.
    stp     x29, x30, [sp, #-32]!
    str     x19, [sp, #16]
    mov     x19, x0
    cbz     x0, 1f
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
1:  ldp     x29, x30, [sp], #32
    ret                         // flagged

    .globl  _vector
_vector:
    // d8 is saved, written, and restored on one path only. The
    // compare against zero in between has 8 where a destination
    // would be and writes nothing.
    stp     x29, x30, [sp, #-32]!
    stp     d8, d9, [sp, #16]
    fcmp    d9, #0.0
    fmov    d8, d0
    cbz     x0, 1f
    ldp     d8, d9, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
1:  ldp     x29, x30, [sp], #32
    ret                         // flagged

    .globl  _signed
_signed:
    // One return skips the authentication.
    paciasp
    stp     x29, x30, [sp, #-16]!
    cbz     x0, 1f
    ldp     x29, x30, [sp], #16
    autiasp
    ret
1:  ldp     x29, x30, [sp], #16
    ret                         // flagged

    .globl  _modifier
_modifier:
    // Authenticated before the frame is popped: sp is the modifier,
    // and it is not what it was at the signing.
    paciasp
    stp     x29, x30, [sp, #-16]!
    cbz     x0, 1f
    mov     w0, #1
1:  ldp     x29, x30, [sp]
    autiasp                     // flagged
    add     sp, sp, #16
    ret

    .globl  _outlined
_outlined:
    // Clean: the epilogue is a fragment the outliner made, and the
    // caller's frame is what the fragment leaves.
    stp     x29, x30, [sp, #-32]!
    str     x19, [sp, #16]
    mov     x19, x0
    cbz     x0, 1f
    mov     w0, #1
1:  mov     x16, x30
    bl      8f
    mov     x30, x16
    ret

    .globl  _aligned
_aligned:
    // sp moved by 8.
    sub     sp, sp, #8          // flagged
    str     x0, [sp, #-8]!      // flagged
    add     sp, sp, #16
    ret

    // Local labels, so that no call carries a relocation.
8:
    ldr     x19, [sp, #16]
    add     sp, sp, #32
    ret
9:
    brk     #1
