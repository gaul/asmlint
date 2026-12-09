// Integration fixture for check_narrow_store_mask: a mask or extend
// whose result only stores of that width or less read. A store writes
// the low bits of its register, which the producer passed through.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: GCC PR 104387's shape, in place.
    //   -> delete the AND
    and     w3, w3, #0xffff
    strh    w3, [x0]
    ldr     w3, [x20]

    // Positive: out of place, the store takes the source.
    //   -> strb w0, [x2, #5]
    uxtb    w1, w0
    strb    w1, [x2, #5]
    ldr     w1, [x20]

    // Positive: a sign extension under two stores, across a gap.
    //   -> strh w0, [x2, x4, lsl #1] ; strb w0, [x5]
    sxth    w1, w0
    add     x9, x9, #1
    strh    w1, [x2, x4, lsl #1]
    strb    w1, [x5]
    ldr     w1, [x20]

    // Positive: a word sign-extended to 64 bits and stored as a word,
    // by unsigned and by unscaled offset.
    sxtw    x6, w7
    str     w6, [x0]
    stur    w6, [x0, #-7]
    ldr     x6, [x20]

    // Positive: a mask wider than the store.
    and     w3, w3, #0xfff
    strb    w3, [x0, #1]
    ldr     w3, [x20]

    // Negative: a halfword store of a byte mask writes the byte the
    // mask zeroed.
    and     w3, w3, #0xff
    strh    w3, [x0]
    ldr     w3, [x20]

    // Negative: an X store of a sign-extended word.
    sxtw    x6, w7
    str     x6, [x0]
    ldr     x6, [x20]

    // Negative: the result is also added.
    and     w3, w3, #0xffff
    strh    w3, [x0]
    add     w5, w3, #1
    ldr     w3, [x20]

    // Negative: the source is overwritten before the store.
    uxtb    w1, w0
    ldr     w0, [x20]
    strb    w1, [x2, #5]
    ldr     w1, [x20]

    // Negative: the result is the store's base, or its index.
    uxtb    w1, w0
    strb    w1, [x1]
    ldr     w1, [x20]
    uxtb    w1, w0
    strb    w1, [x2, x1]
    ldr     w1, [x20]

    // A byte masked to a byte is the redundant zero-extension's.
    ldrb    w3, [x0]
    and     w3, w3, #0xff
    strb    w3, [x1]
    ldr     w3, [x20]

    ret
