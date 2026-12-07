// Integration fixture for the correctness audit's exclusive-pair
// rules (-a correctness via the sidecar). Between a load-exclusive
// and its store-exclusive the architecture promises progress only if
// nothing else touches memory or leaves the loop, and the store must
// be to what the load read.

    .text
    .globl  _clean
    .p2align 2
_clean:
    // Clean: the loop a compiler emits.
1:  ldaxr   w1, [x0]
    add     w1, w1, #1
    stlxr   w2, w1, [x0]
    cbnz    w2, 1b
    // Clean: a compare-and-swap leaves early, and its address is
    // computed twice, into two registers.
    add     x3, sp, #128
2:  ldaxr   w4, [x3]
    cmp     w4, w5
    b.ne    3f
    add     x6, sp, #128
    stlxr   w2, w7, [x6]
    cbnz    w2, 2b
3:  ret

    .globl  _access
_access:
    // A spill between the two, as a register allocator run over an
    // expanded loop makes.
1:  ldxr    x1, [x0]
    str     x1, [sp, #8]
    add     x1, x1, #1
    stxr    w2, x1, [x0]        // flagged
    cbnz    w2, 1b
    // A call.
2:  ldxr    x1, [x0]
    blr     x8
    stxr    w2, x1, [x0]        // flagged
    cbnz    w2, 2b
    ret

    .globl  _mismatch
_mismatch:
    // A byte loaded, a word stored.
1:  ldxrb   w1, [x0]
    stxr    w2, w1, [x0]        // flagged
    cbnz    w2, 1b
    // The next slot stored.
    add     x3, sp, #128
2:  ldxr    w1, [x3]
    add     x4, sp, #132
    stxr    w2, w1, [x4]        // flagged
    cbnz    w2, 2b
    // The base advanced.
3:  ldxr    x1, [x0]
    add     x0, x0, #8
    stxr    w2, x1, [x0]        // flagged
    cbnz    w2, 3b
    ret

    .globl  _alone
_alone:
    // Nothing armed the monitor.
    stxr    w2, x1, [x0]        // flagged
    // Nor since the last store used it up.
    ldxr    x1, [x0]
    stxr    w2, x1, [x0]
    stxr    w3, x1, [x0]        // flagged
    ret
