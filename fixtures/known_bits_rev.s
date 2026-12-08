// Integration fixture for known bits through RBIT/REV16/REV32/REV: a
// halfword loaded and byte-swapped keeps its top half clear, so GCC
// 14's mask after the swap (GCC PR 122592) changes nothing.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: AV_RB16 in libavcodec.
    //   -> delete the AND
    ldrh    w10, [x5], #2
    rev16   w10, w10
    and     w10, w10, #0xffff
    str     w10, [x0]

    // Positive: harfbuzz's big-endian reads, two interleaved.
    //   -> delete both ANDs
    ldurh   w1, [x7, #1]
    ldurh   w2, [x7, #3]
    rev16   w1, w1
    rev16   w2, w2
    and     w1, w1, #0xffff
    and     w2, w2, #0xffff
    stp     w1, w2, [x0, #4]

    // Positive: a byte reversed into the top of a word.
    //   -> delete the AND
    ldrb    w3, [x5]
    rev     w3, w3
    and     w3, w3, #0xff000000
    str     w3, [x0, #12]

    // Negative: a full word's swap has bits everywhere.
    ldr     w4, [x5]
    rev16   w4, w4
    and     w4, w4, #0xffff
    str     w4, [x0, #16]

    ret
