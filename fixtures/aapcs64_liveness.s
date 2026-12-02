// -m aapcs64: the code follows the procedure call standard, so a
// temporary in x9..x17 is dead at a call or return, and x8 at a
// return. Without the flag none of these is reported: a call or a
// return ends the proof.
    .text
    .globl  _main
    .p2align 2
_main:
    // 1) A temporary dies at a BL.
    mov     w9, #5
    add     w0, w1, w9                  // -> add w0, w1, #5
    bl      9f

    // 2) At a BLR through another register.
    mov     w10, #7
    add     w2, w3, w10                 // -> add w2, w3, #7
    blr     x4

    // 3) The linker's scratch, x16 and x17, likewise.
    mov     w17, #9
    add     w5, w6, w17                 // -> add w5, w6, #9
    bl      9f

    // 4) At a branch target that reaches a call.
    mov     w11, #11
    add     w0, w1, w11                 // -> add w0, w1, #11
    cbz     w2, 1f
    mov     w11, #1
1:  bl      9f

    // N1) x8 carries the indirect-result pointer into a call.
    mov     w8, #13
    add     w0, w1, w8
    bl      9f

    // N2) An argument register may be read by the callee.
    mov     w7, #15
    add     w0, w1, w7
    bl      9f

    // N3) A callee-saved register outlives the call.
    mov     w19, #17
    add     w0, w1, w19
    bl      9f

    // N4) x18 is the platform's.
    mov     w18, #19
    add     w0, w1, w18
    bl      9f

    // N5) A BLR reads the register it calls through.
    mov     x12, #21
    add     x0, x1, x12
    blr     x12

    // 6) A jump is followed, as ever; this one reaches a return.
    mov     w13, #23
    add     w0, w1, w13                 // -> add w0, w1, #23
    b       9f

2:  // a leaf function
    // 5) x8 and the temporaries are dead at a return.
    mov     w8, #25
    add     w0, w1, w8                  // -> add w0, w1, #25
    mov     w14, #27
    add     w0, w0, w14                 // -> add w0, w0, #27
    ret

3:  // another
    // N7) A result register is read by the caller.
    mov     w1, #29
    add     w0, w2, w1
    ret

4:  // and another
    // N8) A return through the temporary reads it.
    mov     x15, #31
    add     x0, x1, x15
    ret     x15

9:  // the callee
    ret
