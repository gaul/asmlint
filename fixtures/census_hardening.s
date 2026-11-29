// Integration fixture for the -i census's per-function hardening
// fingerprint (-i via the .flags sidecar). The four .globl labels are
// the function boundaries on both host object formats. The failure
// calls are relocations against ___stack_chk_fail, Mach-O's spelling of
// __stack_chk_fail; an ELF object keeps the extra underscore, which
// the driver's match tolerates, so one source serves both.
//
// _gcc signs, sets up a frame record and guards its return with GCC's
// canary test, whose B.NE reaches the call through a spill. _clang
// pushes the return address onto the shadow call stack and tests with
// clang's CMP, branching over the call. _go sets x29 the way Go's
// prologue does, SUB x29, sp, #8, and makes an ordinary call. _leaf
// does none of it. Expect 1 of 4 signed, 2 of 4 with frame records (2
// of the 3 that call), 2 failure calls (one behind each compiler's
// test) and 1 shadow-stack push.

    .text
    .globl  _gcc
    .p2align 2
_gcc:
    paciasp
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    subs    x1, x1, x2
    mov     x2, #0
    b.ne    1f
    ldp     x29, x30, [sp], #16
    autiasp
    ret
1:  str     x19, [sp, #8]
    bl      ___stack_chk_fail

    .globl  _clang
    .p2align 2
_clang:
    str     x30, [x18], #8
    cmp     x8, x9
    b.eq    2f
    bl      ___stack_chk_fail
2:  ldr     x30, [x18, #-8]!
    ret

    .globl  _go
    .p2align 2
_go:
    stp     x29, x30, [sp, #-16]!
    sub     x29, sp, #8
    bl      _leaf
    ldp     x29, x30, [sp], #16
    ret

    .globl  _leaf
    .p2align 2
_leaf:
    ret
