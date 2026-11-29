// Integration fixture for the -i census's rule for Go's run-time LSE
// test (-i via the .flags sidecar). Go writes the choice inline before
// every atomic: a flag byte's LDRB, a branch on it to an LL/SC loop,
// a few words of set-up, then the LSE instruction. _go_compiled is the
// compiler's shape (TBZ #0, one set-up word), _go_runtime the runtime
// assembly's (CBZ, the LSE right after). Both LSE instructions are
// listed behind run-time dispatch. _guarded tests a byte the same way
// but its branch skips to a RET, no LL/SC loop: an atomic under a
// condition, not a dispatch, so its LDADD puts the binary at Armv8.1.

    .text
    .arch_extension lse
    .globl  _go_compiled
    .p2align 2
_go_compiled:
    // adrp x27, runtime.arm64HasATOMICS: the page the linker supplies,
    // written as an encoding because the relocation's operand syntax
    // differs by object format.
    .long   0x9000001b
    ldrb    w2, [x27, #0x10]
    tbz     w2, #0, 1f
    mov     x2, #-1
    ldaddal w2, w3, [x1]
    ret
1:  mov     x2, #-1
0:  ldaxr   w3, [x1]
    add     w3, w3, w2
    stlxr   w27, w3, [x1]
    cbnz    w27, 0b
    ret

    .globl  _go_runtime
    .p2align 2
_go_runtime:
    .long   0x9000001b
    ldrb    w4, [x27, #0x20]
    cbz     w4, 2f
    swpal   w1, w2, [x0]
    ret
2:  ldaxr   w2, [x0]
    stlxr   w3, w1, [x0]
    cbnz    w3, 2b
    ret

    .globl  _guarded
    .p2align 2
_guarded:
    ldrb    w8, [x0]
    tbz     w8, #0, 3f
    ldadd   w1, w2, [x0]
3:  ret
