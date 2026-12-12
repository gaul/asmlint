// Integration fixture for check_branch_over_branch.

    .text
    .globl  _main
    .p2align 2
_main:
    // Branches reach _main and _other through a local label and an
    // encoding: a branch to a global symbol keeps a relocation in an
    // ELF object, whose word armlint masks, and none in a Mach-O one.
0:
    // Positive: B.cond over a B, as an emitter that reserves a far
    // jump for every conditional leaves it.
    cmp     x0, x1
    b.ne    1f
    b       Lnear                   // -> b.eq Lnear
1:
    // Positive: CBNZ over a B.
    cbnz    w20, 2f
    b       Lnear                   // -> cbz w20, Lnear
2:
    // Positive: TBZ over a B, a backward target.
    tbz     x3, #40, 3f
    b       0b                      // -> tbnz x3, #40, _main
3:
    // Negative: BL is a call.
    b.ne    4f
    bl      Lnear
4:
    // Negative: the conditional skips two instructions.
    b.ne    5f
    b       Lnear
    nop
5:
    // Negative: the target is past a TBNZ's 32 KiB.
    tbz     x3, #40, 6f
    b       Lfar
6:
    // Negative: another branch lands on the B, where the inverted
    // branch would fall through.
    cbz     x4, 7f
    b.ne    8f
7:
    b       Lnear
8:
    // Negative: a conditional tail call. Mach-O has no relocation for
    // a conditional branch, so this is the only spelling there is.
    cbz     x5, 9f
    .long   0x14000003              // b _other
9:
    ret
Lnear:
    ret
    .globl  _other
_other:
    ret
    .space  0x9000
Lfar:
    ret
