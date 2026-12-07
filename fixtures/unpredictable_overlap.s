// Integration fixture for the correctness audit (-a correctness via
// the sidecar): memory accesses the architecture leaves UNPREDICTABLE
// because two register fields name one register. clang's assembler
// refuses most of them, so every one is spelled as its word.

    .arch   armv8.3-a
    .text
    .globl  _main
    .p2align 2
_main:
    // Writeback into the register the load also writes.
    .inst   0xf8408400      // ldr x0, [x0], #8
    .inst   0xf8408c21      // ldr x1, [x1, #8]!
    .inst   0x38401442      // ldrb w2, [x2], #1
    .inst   0xb89fcc63      // ldrsw x3, [x3, #-4]!
    .inst   0xf8201c00      // ldraa x0, [x0, #8]!
    .inst   0xa8c10821      // ldp x1, x2, [x1], #16
    // Writeback of the register the store also reads.
    .inst   0xf81f0c00      // str x0, [x0, #-16]!
    .inst   0xa9bf0821      // stp x1, x2, [x1, #-16]!
    // One register loaded twice.
    .inst   0xa9400020      // ldp x0, x0, [x1]
    .inst   0xa8c107e1      // ldp x1, x1, [sp], #16
    .inst   0xad400020      // ldp q0, q0, [x1]
    .inst   0x69400020      // ldpsw x0, x0, [x1]
    .inst   0xa84007e1      // ldnp x1, x1, [sp]
    .inst   0xc87f7c1f      // ldxp xzr, xzr, [x0]
    // The store-exclusive status on the data or the base.
    .inst   0xc8007c20      // stxr w0, x0, [x1]
    .inst   0xc8017c20      // stxr w1, x0, [x1]
    .inst   0x8801fc22      // stlxr w1, w2, [x1]
    .inst   0xc8200820      // stxp w0, x0, x2, [x1]

    // Clean: distinct registers, SP as the base (register 31 there is
    // not the zero register a transfer names), a store pair of one
    // register, a vector transfer, a pair without writeback.
    ldr     x0, [x1], #8
    ldr     xzr, [sp], #16
    stp     x0, x0, [sp, #-16]!
    ldr     d0, [x0], #8
    ldp     x0, x1, [x0]
    stxr    w0, x1, [sp]
    stxp    w0, x1, x1, [x2]
    ret

    // Not reached: nothing falls through a return, so these words
    // may as well be a literal pool.
    .inst   0xf8408400
    .inst   0xf8408400

    .globl  _second
_second:
    // A function symbol starts a path again.
    .inst   0xf8408400      // ldr x0, [x0], #8
    b       1f
    .inst   0xf8408400      // not reached
1:
    // So does a branch target.
    .inst   0xf8408400      // ldr x0, [x0], #8
    ret
