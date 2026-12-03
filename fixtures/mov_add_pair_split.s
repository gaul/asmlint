// Integration fixture for check_mov_add_pair_split: a pair's offset
// beyond its signed seven bits, added to the base in the constant's
// own register (VIXL's MacroAssembler, runtimes/vixl work item 9).

    .text
    .globl  _main
    .p2align 2
_main:
    // Positives:
    // 1) Two links, an ADD and a pair: four instructions to two.
    mov     x16, #0x8
    movk    x16, #0x1, lsl #16
    add     x16, x2, x16
    ldp     x0, x1, [x16]       // -> add x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #0x8]
    mov     x16, #0
    // 2) One link: three to two.
    mov     x16, #0x8008
    add     x16, x2, x16
    stp     x0, x1, [x16]       // -> add x16, x2, #0x8, lsl #12 ; stp x0, x1, [x16, #0x8]
    mov     x16, #0
    // 3) The pair loads the register; an SP base.
    mov     x16, #0x10
    movk    x16, #0x1, lsl #16
    add     x16, sp, x16
    ldp     x16, x17, [x16, #16]  // -> add x16, sp, #0x10, lsl #12 ; ldp x16, x17, [x16, #0x20]
    // 4) A negative constant.
    mov     x16, #0xfffffffffffffff8
    movk    x16, #0xfffe, lsl #16
    add     x16, x2, x16
    ldp     x0, x1, [x16]       // -> sub x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #-0x8]
    mov     x16, #0
    // 5) A vector pair.
    mov     x16, #0x20
    movk    x16, #0x1, lsl #16
    add     x16, x2, x16
    ldp     q0, q1, [x16]       // -> add x16, x2, #0x10, lsl #12 ; ldp q0, q1, [x16, #0x20]
    mov     x16, #0
    // 5c) VIXL's spelling of an offset with low zero bits: shifted
    //     out of the constant and back in at the ADD (UXTX for SP).
    mov     x16, #0x2001
    add     x16, x2, x16, lsl #3
    ldp     x0, x1, [x16]       // -> add x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #0x8]
    mov     x16, #0xffffffffffffdfff
    add     x16, x2, x16, lsl #3
    stp     x0, x1, [x16]       // -> sub x16, x2, #0x10, lsl #12 ; stp x0, x1, [x16, #-0x8]
    mov     x16, #0x1002
    add     x16, sp, x16, lsl #4
    ldp     q0, q1, [x16]       // -> add x16, sp, #0x10, lsl #12 ; ldp q0, q1, [x16, #0x20]
    // 5e) An offset the pair's size does not divide, just past 4096:
    //     an unshifted ADD takes the odd part.
    mov     x16, #0x1001
    add     x16, x2, x16
    ldp     w0, w1, [x16]       // -> add x16, x2, #0xffd ; ldp w0, w1, [x16, #0x4]
    // 5f) Past 16 MB: two ADDs and the pair's offset, four
    //     instructions to three.
    mov     x16, #0x8
    movk    x16, #0x100, lsl #16
    add     x16, sp, x16
    ldp     x0, x1, [x16]       // -> add x16, sp, #0xfff, lsl #12 ; add x16, x16, #0xff8 ; ldp x0, x1, [x16, #0x10]
    // 5d) The constant a bitmask immediate, which an ORR builds.
    mov     x16, #0xffffffffffe001ff
    add     x16, x2, x16, lsl #3
    ldp     w0, w1, [x16]       // -> sub x16, x2, #0xfff, lsl #12 ; ldp w0, w1, [x16, #-0x8]
    mov     x16, #0
    ret

    // A single access through the sum:
    // 5a) A load, and a one-link store with its own offset.
    mov     x16, #0x8
    movk    x16, #0x1, lsl #16
    add     x16, x1, x16
    ldr     x0, [x16]           // -> add x16, x1, #0x10, lsl #12 ; ldr x0, [x16, #0x8]
    mov     x16, #0x8008
    add     x16, x1, x16
    str     w0, [x16, #4]       // -> add x16, x1, #0x8, lsl #12 ; str w0, [x16, #0xc]
    // 5b) A remainder just below 4096 rounds up to an unscaled load;
    //     a vector load into nothing the register file shares.
    mov     x16, #0xfffd
    movk    x16, #0x1, lsl #16
    add     x16, x1, x16
    ldr     x0, [x16]           // -> add x16, x1, #0x20, lsl #12 ; ldur x0, [x16, #-0x3]
    mov     x16, #0x20
    movk    x16, #0x1, lsl #16
    add     x16, x1, x16
    ldr     q16, [x16]          // -> add x16, x1, #0x10, lsl #12 ; ldr q16, [x16, #0x20]
    mov     x16, #0
    ret

    // Negatives:
    // 6) The register read afterwards: the two-ADD split of the chain
    //    and ADD is reported instead.
    mov     x16, #0x8
    movk    x16, #0x1, lsl #16
    add     x16, x2, x16
    ldp     x0, x1, [x16]
    str     x16, [x2]
    // 7) Beyond the pair's reach: the two-ADD split again.
    mov     x16, #0x400
    movk    x16, #0x1, lsl #16
    add     x16, x2, x16
    ldp     x0, x1, [x16]
    mov     x16, #0
    // 8) The address itself stored.
    mov     x16, #0x8008
    add     x16, x2, x16
    stp     x0, x16, [x16]
    mov     x16, #0
    // 9) One ADD immediate encodes the constant (the sibling's fold).
    mov     x16, #0x10000
    add     x16, x2, x16
    ldp     x0, x1, [x16]
    mov     x16, #0
    // 10) A single access whose remainder no offset holds: the
    //     two-ADD split.
    mov     x16, #0x801
    movk    x16, #0x1, lsl #16
    add     x16, x1, x16
    ldr     x0, [x16]
    mov     x16, #0
    // 11) A shift that takes the constant past 16 MB.
    mov     x16, #0x2001
    add     x16, x2, x16, lsl #12
    ldp     x0, x1, [x16]
    mov     x16, #0
    ret
