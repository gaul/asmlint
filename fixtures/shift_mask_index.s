// Integration fixture for check_shift_mask_index: a field shifted down,
// masked to a multiple of an access's size and used as its unscaled
// index, which UBFX and the access's own scaling do in one fewer.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: GCC PR 124625's, an ASR across a gap, loading into the
    // index.
    //   -> ubfx x0, x0, #57, #6 ; ldr x0, [x1, x0, lsl #3]
    asr     x0, x0, #54
    add     x1, x1, x2
    and     x0, x0, #504
    ldr     x0, [x1, x0]
    str     x0, [x3]

    // Positive: a word table indexed by an LSR'd field, the index then
    // overwritten.
    //   -> ubfx x9, x24, #5, #11 ; ldr w10, [x8, x9, lsl #2]
    lsr     x9, x24, #3
    and     x9, x9, #0x1ffc
    ldr     w10, [x8, x9]
    mov     x9, #0
    str     w10, [x3, #8]

    // Positive: a halfword store.
    //   -> ubfx x11, x10, #8, #8 ; strh w12, [x8, x11, lsl #1]
    lsr     x11, x10, #7
    and     x11, x11, #0x1fe
    strh    w12, [x8, x11]
    mov     x11, #0
    str     x11, [x3, #16]

    // Negative: the mask steps by 4 but the access moves 8 bytes.
    lsr     x9, x24, #3
    and     x9, x9, #0x1ffc
    ldr     x10, [x8, x9]
    mov     x9, #0
    str     x10, [x3, #24]

    // Negative: the index is read again.
    lsr     x9, x24, #3
    and     x9, x9, #0x1ffc
    ldr     w10, [x8, x9]
    add     x2, x9, #1
    stp     x2, x10, [x3, #32]

    ret
