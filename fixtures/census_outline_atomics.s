// Integration fixture for the -i census's outline-atomics rule (-i via
// the .flags sidecar). _helper is libgcc's __aarch64_cas4_acq_rel as
// lse.S writes it: the run-time test for LSE, the CASAL fast path, and
// the LL/SC loop a core without LSE runs instead. Its CASAL sits right
// after the adrp/ldrb/cbz dispatch test, so it is listed behind
// run-time dispatch and raises nothing. _plain uses LSE outright, as a
// -march=armv8.1-a build does, and puts the binary at Armv8.1.

    .text
    .arch_extension lse
    .globl  _helper
    .p2align 2
_helper:
    // adrp x16, __aarch64_have_lse_atomics: the page the linker
    // supplies, written as an encoding because the relocation's
    // operand syntax differs by object format (`@PAGE` is
    // Mach-O-only).
    .long   0x90000010
    ldrb    w16, [x16, #0x9a0]
    cbz     w16, 8f
    casal   w0, w1, [x2]
    ret
8:  mov     w16, w0
0:  ldaxr   w0, [x2]
    cmp     w0, w16
    b.ne    1f
    stlxr   w17, w1, [x2]
    cbnz    w17, 0b
1:  ret

    .globl  _plain
    .p2align 2
_plain:
    ldaddal w1, w2, [x0]
    ret
