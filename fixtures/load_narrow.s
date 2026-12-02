// Integration fixture for check_load_narrow.

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives: a stack slot loaded wide, one aligned field kept.
    // 1) The low byte, as SpiderMonkey's wasm baseline spells it.
    ldr     w0, [sp, #136]
    and     w0, w0, #0xff           // -> ldrb w0, [sp, #136]

    // 2) The top half of a word is two bytes in.
    ldr     w19, [sp, #24]
    lsr     w19, w19, #16           // -> ldrh w19, [sp, #26]

    // 3) A field into another register; x8 dies at the next load.
    ldr     x8, [sp]
    ubfx    x3, x8, #32, #16        // -> ldrh w3, [sp, #4]

    // 4) A signed top byte.
    ldr     w8, [sp]
    asr     w8, w8, #24             // -> ldrsb w8, [sp, #3]

    // 5) The top word of a doubleword, unsigned and signed.
    ldr     x8, [sp, #8]
    lsr     x8, x8, #32             // -> ldr w8, [sp, #12]
    ldr     x8, [sp, #8]
    asr     x8, x8, #32             // -> ldrsw x8, [sp, #12]

    // 6) An odd halfword offset takes the unscaled form.
    ldr     w8, [sp, #8]
    ubfx    w8, w8, #8, #16         // -> ldurh w8, [sp, #9]

    // 7) A halfword load narrowed again; the field ends where the load
    // did.
    ldrh    w8, [sp, #2]
    lsr     w8, w8, #8              // -> ldrb w8, [sp, #3]

    // Negatives:
    // N1) Not the stack: through any other base the wide access may be
    // meant to fault.
    ldr     w8, [x0]
    and     w8, w8, #0xff

    // N2) Not byte-aligned.
    ldr     w8, [sp]
    ubfx    w8, w8, #4, #8

    // N3) 24 bits is no load's width.
    ldr     w8, [sp]
    lsr     w8, w8, #8

    // N4) ASR of the X register copies bit 63, a zero the W load
    // supplied.
    ldr     w8, [sp]
    asr     x8, x8, #24

    // N5) The wide value is read again.
    ldr     x8, [sp]
    ubfx    x3, x8, #32, #16
    add     x4, x4, x8

    ret
