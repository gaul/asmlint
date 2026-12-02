// Deferred findings wait in two slots, each on its own register, so a
// fold that opens while another's proof is still running no longer
// ends that proof.
    .text
    .globl  _main
    .p2align 2
_main:
    // Positive: two folds interleaved, both temporaries overwritten.
    mov     w8, #5
    add     w0, w1, w8
    mov     w9, #7
    sub     w2, w3, w9
    mov     w8, #1
    mov     w9, #1

    // Positive: one instruction settles both proofs.
    mov     w11, #21
    add     w4, w5, w11
    mov     w12, #23
    sub     w6, w7, w12
    ldp     w11, w12, [sp]

    // The first temporary is read again; only the second fold stands.
    mov     w14, #37
    add     w19, w20, w14
    mov     w15, #39
    sub     w21, w22, w15
    eor     w27, w27, w14
    mov     w15, #1
    mov     w14, #1

    // The second temporary is read again; only the first fold stands.
    mov     w17, #53
    add     w23, w24, w17
    mov     w8, #55
    sub     w25, w26, w8
    eor     w27, w27, w8
    mov     w17, #1
    mov     w8, #1

    // Three at once: the one that has waited longest gives way.
    mov     w10, #69
    add     w0, w1, w10
    mov     w11, #71
    sub     w2, w3, w11
    mov     w12, #73
    add     w27, w28, w12
    mov     w10, #1
    mov     w11, #1
    mov     w12, #1

    ret
