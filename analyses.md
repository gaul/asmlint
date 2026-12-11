# armlint analyses

Full reference for every analysis armlint implements -- mechanics,
soundness, and what each rewrite saves. See the
[README](README.md) for an at-a-glance table and
[design.md](design.md) for the project's design and soundness model.

Throughout, `datasize` is the operand width in bits: 32 for the W-form,
64 for the X-form.

## suboptimal MOVZ/MOVK sequence

* `movz w0, #0x6666 ; movk w0, #0x6666, lsl #16` instead of
  `mov w0, #0x66666666` (single bitmask-immediate ORR)
* More generally, any MOVZ/MOVN + MOVK chain longer than the sequence
  LLVM's AArch64 backend builds its final value with:
  `AArch64_IMM::expandMOVImm`, ported strategy for strategy and in
  LLVM's order. Its forms:
  * the minimal move-wide chain: one instruction per non-zero halfword
    for a MOVZ-based chain, one per non-0xFFFF halfword for a
    MOVN-based chain (each with a floor of one), whichever is smaller.
    So the four-instruction `movz x0, #0x5678 ; movk x0, #0x1234,
    lsl #16 ; movk x0, #0xffff, lsl #32 ; movk x0, #0xffff, lsl #48`
    (0xFFFFFFFF12345678) flags with the two-instruction rewrite
    `movn x0, #0xa987 ; movk x0, #0x1234, lsl #16`, and a MOVK that
    rewrites a halfword the base instruction already set (`movk #0`
    over MOVZ, `movk #0xffff` over MOVN) flags as plainly redundant;
  * a single bitmask-immediate ORR;
  * a bitmask ORR, then a MOVK: `orr x0, xzr, #0xfff8000000000001 ;
    movk x0, #0x8000, lsl #32` is SpiderMonkey's `Int32Value(1)`,
    0xFFF8800000000001, which the move-wide chain takes three for;
  * two bitmask immediates combined by ORR, AND or EOR:
    `orr x0, xzr, #0xffff80000000000f ; and x0, x0,
    #0xfff8fff8fff8fff8` is 0xFFF8800000000008;
  * MOVN, then EOR or EON of the register with itself shifted:
    `movn x0, #0x1d ; eon x0, x0, x0, lsl #46` is 0xFFF880000000001D;
  * three instructions for four-halfword values: a bitmask ORR of a
    repeated chunk or of a run of ones, then two MOVKs; MOVN + MOVK,
    then the EOR or EON; and MOVZ + MOVK, then `orr x0, x0, x0,
    lsl #32` where the two halves repeat.

  An X chain whose value fits in 32 bits is planned in its W
  register, as LLVM's instruction selection does for such a value:
  `movz x0, #0xffff ; movk x0, #0xff7f, lsl #16` is `movn w0, #0x80,
  lsl #16`, which zero-extends into x0. Where the plan only ties the
  bitmask or the move-wide form, that form is the rewrite shown.
* Checked against LLVM itself. Over 1,987,150 values -- every chain
  value in the corpus below and synthetic sets aimed at each
  strategy -- the plan matches `llc`'s output instruction for
  instruction, immediates included, except for zero, which `llc`
  copies from XZR instead. One choice is armlint's: where two 16-bit
  chunks each repeat, LLVM's replicated-chunk form takes whichever
  its hash map yields first, and armlint the lower chunk; the length
  is the same.
* The chain is accumulated per register -- a MOVZ, a MOVN or an ORR
  of a bitmask immediate into the zero register opens it,
  same-register same-width MOVKs extend it -- and the final value is
  judged when the chain closes (any other instruction, or end of
  region). Judging the net value catches chains whose individual
  steps look necessary but whose result is cheap.
* Soundness: the rewrite materializes the same constant in the same
  register; no flags or memory are involved. A W plan zero-extends
  into the X register, which leaves the same 64 bits. Like every
  multi-instruction fold, it assumes control flow does not enter the
  middle of the chain.
* What it saves: one to three instructions per constant (4 bytes and
  a decode slot each).
* Corpus: over clang-24, librustc_driver, Firefox's `XUL`, go,
  libcrypto, dyld, bash and ssh, and SpiderMonkey's and
  JavaScriptCore's JetStream 3 JIT output, the move-wide model
  reported 3,632 chains, all JavaScriptCore's but one; LLVM's plan
  reports 78,595, saving 75,314 instructions more. SpiderMonkey is
  61,991 of them: its constant builder, VIXL's `MoveImmediateHelper`,
  tries a one-instruction form and then the move-wide chain and
  nothing else, and its boxed values are what the other forms build.
  `Int32Value(1)` alone is 29,751 Baseline sites, `orr` + `movk`.
  JavaScriptCore adds 12,829, 8,661 of them one heap address that
  happened to suit `orr` + `movk` in that run. By form, `orr` +
  `movk` is 60,742, `orr` + two `movk` 7,322, `orr` + `and` 4,285,
  `movn` + `eon` 2,081, a W `orr` or `movn` 342, and `orr` + `orr`
  50 and `orr` + `eor` 34. The compiled binaries have almost none --
  clang-24 42, librustc_driver 14, libcrypto 1, `XUL` 0 -- since the
  LLVM that built them already emits these forms. clang's and
  rustc's are all the `movn` + `movk` + `eor` form LLVM gained in
  December 2025, libcrypto's a W `movn`. go, whose assembler plans
  constants its own way, has 87.

## shift foldable into shifted-register form

* `lsl w0, w1, #3 ; add w0, w2, w0` instead of
  `add w0, w2, w1, lsl #3`. Same for SUB, AND, ORR, EOR (and
  flag-setting variants), and for the other shift producers: LSR and
  ASR fold the same way with the consumer carrying their shift type
  (`lsr x0, x1, #4 ; add x0, x2, x0` -> `add x0, x2, x1, lsr #4`),
  and a ROR -- the same-register `EXTR Rd, Rs, Rs, #n` alias -- folds
  into the logical consumers only, because the arithmetic
  shifted-register encoding reserves shift type 11. An EXTR with
  distinct sources is a funnel shift and does not fold. The rewrite
  deletes the shift, so its destination must be dead afterward: a
  consumer that overwrites it proves that on the spot, and a consumer
  writing a fresh register (`lsl w8, w1, #3 ; add w9, w2, w8`) defers
  through the forward register-liveness scan and reports only once
  `w8` is provably overwritten before any read or control transfer.
  With `Rd = 31` the flag-setting consumers are `CMP`, `CMN` and
  `TST`, and fold under those names: `lsl x10, x10, #2 ; tst x15,
  x10` -> `tst x15, x10, lsl #2`. They write no register, so they
  always take the deferred tier; `CMN` and `TST` commute, `CMP` folds
  only with the shift as its second operand, and a ROR rides only on
  `TST`. The other `Rd = 31` consumers are dead writes and are
  excluded.
* Why the fuse helps -- shared by the "producer into its consumer"
  folds (this one; the bitfield-`UBFX`/`UBFIZ` shift/mask pairs;
  `MUL`/`SMULL` + `ADD` -> `MADD`/`SMADDL`; `NEG` + `ADD`/`SUB`;
  `MVN` + logical; and the extend fold below): one fewer instruction
  (4 bytes, a decode/issue slot, I-cache), and the folded-away producer
  op no longer executes as a separate dependent instruction on the
  critical path -- it rides in the consumer's ALU operand instead. The
  scratch register that held the intermediate is freed too.
* The shifted-register form carries the shift on `Rm` only. When the
  shift result is the consumer's `Rm`, any consumer folds. When it is the
  consumer's `Rn`, only a commutative consumer folds, by swapping the
  two sources so the shifted value moves to `Rm`: `lsl w0, w1, #3 ;
  add w0, w0, w2` -> `add w0, w2, w1, lsl #3`. The commutative set is
  `ADD`/`ADDS`, `AND`/`ANDS`, `ORR`, `EOR`, and `EON` (bitwise XNOR,
  so `a ^ ~b == b ^ ~a`); `SUB`/`SUBS`, `BIC`/`BICS` and `ORN` are not
  symmetric in their two sources and so do not fold from the `Rn` slot.
* **Corpus, 2026-12-02**, what the compare consumers add: the code
  V8 ran for JetStream 3 **260**, SpiderMonkey's wasm code 147,
  Firefox's libxul 57, librustc_driver 19, clang 7, and nothing in
  SpiderMonkey's Ion and Baseline code. That is a small part of the
  adjacent pairs -- V8's code has 3,417 -- because the shifted value
  is usually read again: V8 shifts an index in place, tests it, and
  goes on to use it.
* The "independent" source (the one that is not the shift result, which
  becomes the new `Rn`) must not itself be the shift destination. The
  degenerate `lsl wt, ws, #k ; add wt, wt, wt` -- both consumer sources
  equal to the shift destination -- is therefore not flagged: it doubles
  the shifted value (`ws << (k+1)`), which the single shifted-register
  form cannot express, and a naive rewrite would read a stale pre-shift
  value for the second operand. An XZR independent operand is likewise
  not flagged: such consumers are shifted register copies (`ORR` from
  ZR is the `MOV` alias) or constants, not ops the shift rides into.

## funnel shift foldable into EXTR or ROR

* `lsr x2, x1, #56 ; orr x2, x2, x3, lsl #8` instead of
  `extr x2, x3, x1, #56`. An immediate `LSL`/`LSR` feeding an `ORR`,
  `EOR` or `ADD` whose `Rm` carries the complementary shift (opposite
  direction, amounts summing to the register width) reassembles a funnel
  shift: the `LSR`'d source supplies the low half, the `LSL`'d source the
  high half, and a single `EXTR Rd, Rhi, Rlo, #lsb` (with `lsb` the
  right-shift amount) produces the same bits. When both halves are the
  same register the funnel is a rotate and folds to `ROR Rd, Rs, #lsb`
  (the same-register `EXTR` alias) instead.
* This is the inverse of the
  [shift-fold check](#shift-foldable-into-shifted-register-form) above,
  which absorbs a shift whose consumer has *no* shift of its own. Here the
  consumer already carries a second, complementary shift, so the pair is a
  two-register funnel that the shifted-register form cannot express but
  `EXTR` can.
* Only `ORR`, `EOR` and `ADD` qualify. With complementary amounts the two
  shifted fields are bit-disjoint -- the high field occupies bits
  `[hi, datasize-1]` and the low field `[0, hi-1]`, no overlap -- so OR,
  XOR and ADD all agree bit-for-bit with `EXTR` (ADD carries nothing
  across the gap). `SUB` (borrows), `AND`/`BIC` (disjoint fields AND to
  zero) and the flag-setting `ADDS` (an `EXTR` drops `NZCV`) are not
  funnels and are rejected.
* The consumer's shift must be logical (`LSL`/`LSR`), never `ASR`: an
  arithmetic right shift fills the vacated high bits with the sign, which
  would collide with the other field instead of leaving the zeroes a
  funnel needs. The pending producer is likewise only `LSL`/`LSR`.
* Soundness: like the shift-fold check, the rewrite deletes the
  producer shift, so its destination must be dead afterward. A consumer
  that overwrites it (`Rd == Rt`) proves that on the spot; a consumer
  that writes a fresh register defers through the forward
  register-liveness scan and reports only once the shift result is
  provably overwritten before any read or control transfer (`Rd = 31`,
  a dead write, is excluded). The inline-shifted source must be a
  different register than the shift destination, else the funnel would
  read the shifted value rather than the original register. Shifting or
  writing `XZR` is rejected as degenerate.
* What it saves: one instruction (4 bytes, a decode/issue slot), and the
  producer shift no longer runs as a separate dependent op on the critical
  path -- the whole funnel is one `EXTR`. Compilers that recognize the
  idiom emit this already (Go's SSA backend, for one, lowers
  `(x >> (64-c)) | (y << c)` straight to `EXTR`), so on well-optimized
  output the check is silent; it catches the residual cases from
  hand-written assembly and weaker code generators.

## extend foldable into shifted/extended-register form

* The extend counterpart of the shift fold: where that absorbs a shift,
  this absorbs an extension. A standalone `UXTB`/`UXTH` (W-form),
  `SXTB`/`SXTH` (W or X), or `SXTW` (X) feeding an `ADD`/`SUB` folds
  into the consumer's extended-register form, where the extend (and an
  optional shift) ride on the consumer's Rm:
  * `sxtw x0, w1 ; add x0, x3, x0` -> `add x0, x3, w1, sxtw`
  * `uxtb w0, w1 ; sub w0, w3, w0` -> `sub w0, w3, w1, uxtb`
  The extended operand is always rendered as a `W` register, since
  these extends source 32 bits or fewer.
* The 32-bit zero-extend folds too, as `uxtw`, in both its spellings:
  a `W`-register `MOV` (whose write clears the top half) and `UBFX
  Xd, Xn, #0, #32`. It may be in place:
  * `mov w11, w11 ; add x12, x8, x11` -> `add x12, x8, w11, uxtw`
  * `ubfx x9, x1, #0, #32 ; sub x9, x2, x9, lsl #2`
    -> `sub x9, x2, w1, uxtw #2`
* `CMP` and `CMN` are consumers as well. They are `SUBS`/`ADDS` into
  ZR, and unlike the flagless forms keep `Rd = 31` as ZR in the
  extended-register encoding, where they have spellings of their own:
  * `sxtw x9, w1 ; cmp x2, x9` -> `cmp x2, w1, sxtw`
  * `mov w9, w1 ; cmp x2, x9` -> `cmp x2, w1, uxtw`
  * `uxtb w9, w1 ; cmp w2, w9` -> `cmp w2, w1, uxtb`
  A compare overwrites nothing, so these always wait for the liveness
  scan. `CMN` commutes; `CMP` folds only with the extension as its
  second operand.
* What you actually save: one instruction (4 bytes, a decode slot,
  I-cache), and -- unlike the pre-/post-index LDR/STR folds, which are
  backend-neutral -- usually a cycle of latency. The extended-register
  ADD/SUB performs the extension in the ALU's operand path, so two
  *dependent* ops (extend, then add) collapse to one, shortening the
  dependency chain. (A few cores route extended/shifted ADD to a
  slightly slower pipe, but the single op is still no slower than the
  original pair.) It also frees the scratch register that held the
  extended value.
* `ADD`/`ADDS` commute, so the extend result may be in the consumer's
  Rn or Rm slot (it is swapped to Rm); `SUB`/`SUBS` only fold when it
  is already Rm.
* Soundness (mirrors the shift fold): the rewrite deletes the extend,
  so its destination must be dead afterward -- a consumer that
  overwrites it reports immediately, and one writing a fresh register
  defers through the forward register-liveness scan. The other source
  operand must not be the extend's destination -- nor register 31,
  which the shifted-register consumer read as ZR but the
  extended-register rewrite would read as SP. `Rd = 31` consumers are
  excluded for the same reason, and more sharply: the shifted-register
  consumer's `Rd = 31` is a discarded ZR write, but the
  extended-register rewrite's `Rd = 31` is SP -- the fold would turn
  dead code into a stack-pointer update. The producer form (W vs
  X) must match the consumer's, with one relaxation: a W-form
  zero-extend (`UXTB`/`UXTH`) also folds into an X-form consumer
  (`uxtb w0, w1 ; add x0, x2, x0` -> `add x0, x2, w1, uxtb`), because
  the W write zeroed bits 63..32 and that is exactly what the X-form
  extended-register option computes. The W-form sign-extends do not
  get the relaxation: they too zero the high half, where the X-form
  `SXT` option would replicate the sign. Extend of, or
  into, ZR is excluded.
* When the extension cannot be shown dead, a sign- or sub-word
  extension still gets the consumer-only finding ("ADD/SUB of a live
  extend ..."), which takes the extension off the consumer's path. A
  32-bit zero-extend does not: left in place it is a register copy,
  free to read through on most cores, so there is nothing to report
  unless it can go.
* **Corpus, 2026-12-02**, what the zero-extend producers and the
  compare consumers add. The code V8 ran for JetStream 3: **2,423**
  folds (96 -> 2,519), nearly all the in-place `mov w11, w11` in
  front of an address `add`. SpiderMonkey's Ion code: 1,366, every
  one a consumer-only finding, `sxtw x7, w7 ; cmp x3, x7` with the
  extension used again. Its wasm code 445 folds and 126
  consumer-only, its Baseline code 143 folds; librustc_driver 248
  and 37, Firefox's libxul 97 and 33, clang 89 and 18. Other checks
  lose 55 findings across the seven corpora to the single deferral
  slot, 30 of them in Ion.

## extension discarded by logical-op shift

* A logical op whose `LSL` shifts every extended bit of its `Rm` out sees
  only bits the extension copied from its source, so it can read the
  source and the extension goes:
  * `sxtw x0, w0 ; sxtw x1, w2 ; and x1, x1, #0xffffffff ;
    orr x0, x1, x0, lsl #32` -> the first `sxtw` goes
  * `sxtb w6, w7 ; and w6, w8, w6, lsl #24` -> `and w6, w8, w7, lsl #24`
  The first is Kotlin's `packInts` (`IntOffset`, `IntSize`, ...) as ART
  compiles it, nearly all of the sites in practice.
* The extension is any `SBFM`/`UBFM` with `immr = 0` keeping fewer bits
  than its register (`SXTB`/`SXTH`/`SXTW`, `UXTB`/`UXTH`/`UXTW`,
  `SBFX`/`UBFX #0`). The consumer is any of
  `AND`/`BIC`/`ORR`/`ORN`/`EOR`/`EON`/`ANDS`/`BICS` with `LSL #s`, where
  `s` plus the extension's width is at least the consumer's width, reading
  the extension's result as `Rm` only. The adjacent `ADD`/`SUB` form is
  the extended-register check's ("extension discarded by ADD/SUB shift is
  redundant").
* Between them, the field folds' gap rule: nothing reads or writes the
  extension's result, nothing writes its source, and control stays, up to
  15 instructions. Two extensions are tracked at once, since `packInts`
  puts the second operand's extension in the gap. The result must be
  dead after the consumer: structurally when the consumer overwrites it,
  otherwise through the forward register-liveness scan. Without that
  proof, or when another check's deferral holds the scan's slot, only the
  consumer is rewritten and the extension stays.
* On ART's Android 17 output for 71 F-Droid apps, the core boot image
  and two other apps (367M instructions) the check reports
  21,054 sites: 17,256 delete the extension and 3,798 rewrite only the
  consumer.

## compare-zero branch foldable into CBZ/CBNZ

* `cmp w0, #0 ; b.eq target` instead of `cbz w0, target`. Same for
  `b.ne` -> `cbnz`. Also matches the equivalent zero-test idioms
  `cmp Rn, xzr` (SUBS XZR, Rn, XZR), `cmn Rn, #0` / `cmn Rn, xzr`
  (the ADDS-based spellings -- adding zero leaves the same N and Z),
  and `tst Rn, Rn` (ANDS XZR, Rn, Rn): all five set `Z=1` iff
  `Rn==0` and so fold identically.
* The unsigned conditions fold too, for the SUBS-based forms only:
  subtracting zero never borrows, so `C == 1` and `b.hi` (`C && !Z`)
  reduces to `b.ne` -> `cbnz`, `b.ls` (`!C || Z`) to `b.eq` -> `cbz`.
  `tst Rn, Rn` and the `cmn` spellings are excluded from this pair --
  ANDS clears C, and adding zero never carries, so after either HI is
  never taken and LS always taken, dead-branch territory rather than
  a register-test rewrite. (`b.hs`/`b.lo` after any zero test are
  likewise constant-valued and are not rewritten here.)
* Why it helps (shared by the `CMP`/`TST` -> `TBZ`/`TBNZ` folds below):
  one fewer instruction, and the branch no longer depends on a
  flag-writing `CMP`/`TST` -- `CBZ`/`CBNZ` reads the register directly,
  removing the NZCV def-use and the scheduling constraint it imposes.
* Soundness: `CBZ`/`CBNZ` does not write NZCV, but `CMP Rn, #0`
  writes all four flags. Folding is unsound if subsequent code
  reads N, C, or V (e.g. `ADCS`, `CSEL`, `B.LT`, `CCMP`). armlint
  runs a forward NZCV-liveness scan on the fall-through path: the
  finding is emitted only after seeing an instruction that
  overwrites NZCV without reading them (ADDS/SUBS/ANDS/BICS/FCMP, or
  a well-formed FEAT_MOPS prologue CPYFP*/CPYP*/SETP*/SETGP*, which
  unconditionally rewrites all four flags -- overlapped-register or
  reg == 31 forms are CONSTRAINED UNPREDICTABLE or UNDEFINED and do
  not count) or a terminator that makes prior flags unobservable
  (RET, BL, BLR). The scan suppresses on any flag-reader (including
  the FEAT_MOPS main/epilogue stages, which consume the algorithm
  state their prologue left in NZCV), an unsafe
  terminator (B unconditional, BR, or a conditional CBZ/CBNZ/TBZ/TBNZ
  whose taken target may still observe the flags), or after a
  32-instruction window with no decision.
* **The window, 2026-12-02.** Every forward proof -- flags or a
  register dead, a write overwritten unread -- and every producer
  awaiting its consumer shares one bound, `LIVENESS_WINDOW`. It was
  16 instructions and is 32. The proofs are the same straight-line
  scans, only longer. Gained: the code V8 ran for JetStream 3 5,065
  (this fold 3,105, the sign-test TBZ fold 1,135), SpiderMonkey's
  wasm code 2,598, Firefox's libxul 595, librustc_driver 463,
  SpiderMonkey's Ion code 124, clang 55. The only counts that fall
  are three consumer-only findings in the wasm code (95 in all)
  whose full fold now proves. The curve flattens: a further 617, 485,
  77, 32 and 26 at 48 instructions, and 123, 79, 73, 17 and 5 more at
  64. The store-forwarding note of the LDP/STP folds keeps its own
  16 (`FORWARDING_WINDOW`): that distance describes the store buffer.
* **Calls and returns under `-m aapcs64`, 2026-12-02.** The register
  proof (`armlint_advance_pending_mz` and `reg_dead_at_target`) stops
  unproven at a call or return, and in compiled code that is where
  most deferrals end: about half of librustc_driver's, clang's and
  libxul's. The flag asserts the procedure call standard, under which
  x9..x17 are dead at a `BL`/`BLR` and x8..x17 at a `RET`
  (`pcs_ends_reg`); the register a `BLR` or `RET` goes through, and
  `BLRAA`'s modifier, are read. x0..x7, x18 and x19..x30 are as
  before, and so are `B` and `BR`: a jump is followed or refused, not
  taken for a tail call. The flag proofs have always ended NZCV at a
  call or return on the same standard; registers get it only on
  request because a private convention is common where a flag-passing
  one is not (Go's x0..x15, JIT stubs, `__chkstk`'s x15, ftrace's x9).
  Gained with the flag: librustc_driver **7,565** (ADD/SUB immediate
  chains 1,367, MOV + two immediate ADDs 1,170, MOV + register-offset
  access 1,064), Firefox's libxul 4,738 (the INT_MIN/INT_MAX B.VS fold
  1,719, immediate chains 1,517), clang 2,406. The counts that fall
  are consumer-only findings whose full fold now proves (rustc 416,
  clang 37, libxul 46). Without the flag no count moves on any corpus.
  Verified by `test_aapcs64_liveness`, the `aapcs64_liveness`
  fixture, and `tools/rwfuzz`'s frame shapes 4 and 5, which run with
  the bit set: a temporary meets a call or a return, and where the
  standard keeps the register alive the other side reads it. Mutants
  that end an argument register or x8 at a call fail them.
* The taken edge gets the same scan, run from the branch target before
  the finding is even deferred (`nzcv_dead_at_target`, shared with the
  CMPBR fold), because compiled code does not always retire the flags
  with the block. HotSpot's lock fast paths return their result to the
  branch target in NZCV (`casa ; cmp x10, xzr ; b.eq L` ... `L: str
  x11, [x14] ; b.ne slow`): in a 45-workload JDK 27 corpus (DaCapo,
  Renaissance, javac), 14,606 of the 54,692 C2 pairs had a flag reader
  at the target, where `cbz` would leave that reader with the flags
  from before the compare.
  The target scan follows the branches that leave the flags alone --
  a B to its destination, a CBZ/CBNZ/TBZ/TBNZ down both edges, each
  straight run under its own 32-instruction window, 128 instructions
  and 8 pending edges in all -- and refuses on a reader, an indirect
  jump, a path leaving the scanned buffer, an expired window or an
  exhausted bound. Against what the fall-through proof alone reported,
  librustc_driver keeps 2,305 of 2,494 pairs (the rest overrun a
  window), clang, uutils and dyld all of theirs, and HotSpot's C1
  1,453,660 of 1,454,156. SpiderMonkey Ion keeps none of its 1,358,
  whose paths leave the code blob the dump holds, and Baseline 1,434
  of 2,058, 352 of the others stopping at a `b.al`, which the scan
  counts as a reader. Outside HotSpot, none of the pairs still refused
  reaches a real reader in the dump: they overrun a window, leave the
  blob, or stop at a `b.al`.

## compare-zero signed-branch foldable into TBZ/TBNZ

* `cmp wn, #0 ; b.lt target` (or `b.ge`/`b.mi`/`b.pl`) folds to
  `tbnz wn, #(datasize-1), target` (or `tbz`). After any of the
  zero-test spellings -- `CMP Rn, #0` / `CMP Rn, ZR` / `CMN Rn, #0` /
  `CMN Rn, ZR` / `TST Rn, Rn` -- `V == 0` and `N = sign(Rn)`, so
  `B.LT` (N != V) reduces to "N == 1" -- exactly a test of the sign
  bit. `B.MI` directly tests `N`; `B.GE`/`B.PL` are the inverse.
* Range: `TBZ`/`TBNZ` use a 14-bit signed offset (~32 KB reach),
  vs. `B.cond`'s 19-bit (~1 MB). The fold is suggested only when
  the target fits in the TBZ encoding.
* Soundness: same NZCV-liveness scans as the CMP-branch check
  above, on the fall-through and at the branch target. The rewrite
  drops the CMP/TST, so downstream code that observes N/C/V before
  they're overwritten would see different values; the scans suppress
  on any flag-reader. Shares the
  existing CMP/TST pending slot, which is sufficient because the
  sign-only and EQ/NE conditions are mutually exclusive at the
  same B.cond.
* Same win as the CMP -> CBZ fold: one fewer instruction, and the
  branch no longer carries an NZCV dependency.

## TST single-bit + B.EQ/NE foldable into TBZ/TBNZ

* `tst w0, #(1<<5) ; b.eq target` instead of `tbz w0, #5, target`.
  Same for `b.ne` -> `tbnz`. Only the immediate-form `TST` is
  matched (`ANDS XZR, Rn, #imm`) and only when the immediate is a
  single power-of-two bit.
* Range: `TBZ`/`TBNZ` use a 14-bit signed offset (~32 KB reach),
  much shorter than `B.cond`'s 19-bit (~1 MB). The fold is
  suggested only when the target fits in the TBZ encoding.
* Soundness: same NZCV-liveness scan as the CMP-branch check, on both
  edges -- the fall-through by the deferred scan, the taken edge by
  `nzcv_dead_at_target` from the branch target. The taken-edge proof
  came late: the fold assumed it until `tools/rwfuzz all` ran a
  rewrite into a target that read the TST's flags (53 of 158 findings
  in 100,000 programs).
* Same win as the CMP -> CBZ fold: one fewer instruction, and the
  branch no longer carries an NZCV dependency.

## MOV #1 + LSL + TST + B.EQ/NE foldable to LSR + TBZ/TBNZ

* `mov w9, #1 ; lsl w8, w9, w8 ; mov w9, #0x6009 ; tst w8, w9 ; b.ne L`
  instead of `mov w9, #0x6009 ; lsr w8, w9, w8 ; tbnz w8, #0, L`: the
  variable bit test `(1 << n) & m != 0`, which is how switch lowering
  and bitset code ask whether n is in a set.
* Why `lsr`: `TBZ`/`TBNZ` carry the bit number in the encoding, and
  here it is a run-time value; AArch64 has no bit test indexed by a
  register (x86's `bt`, RISC-V's `bext`). Bit n of m is bit 0 of
  `m >> n`, so the right shift brings it to a bit `TBZ` can name. Both
  register shifts take the amount modulo the width, so the identity
  holds for every n, with no range check. The 1 goes too: a shift by
  a register has no immediate operand, which is why the original had
  to load it.
* Two instructions fewer with the mask in a register (a constant
  loaded between, or a variable): the `mov` of 1 and the `lsl` go, the
  `tst` becomes the `lsr` and the branch the `tbz`/`tbnz`. One fewer
  with an immediate mask (`tst w8, #0x3c`): the `mov` of 1 loads the
  mask instead, which encodes because the `tst` held it.
* Matched: a `movz #1` of either width, then an `lsl` (LSLV) of it by
  another register into d, then a `tst` of d of the shift's width,
  then `b.eq`/`b.ne` directly after it. Between the `mov` and the `lsl`
  nothing touches the 1; between the `lsl` and the `tst` nothing reads
  or writes d, writes n, or transfers control (the field folds' gap
  rule), and the 1 is not read unless something overwrote it first.
  A mask in the register still holding the 1 is refused, and an
  immediate mask needs that register untouched, to carry it from the
  `mov`'s place. The branch must be within the 32 KB a `tbz` reaches.
* Soundness: the `tst` goes, d ends up holding `m >> n` instead of
  `1 << n`, and the 1 is never loaded, so the flags, d and (unless the
  gap overwrote it) the 1's register must be dead on both edges: at
  the target by the target walks, on the fall-through by
  `armlint_advance_pending_bts`, where `-m aapcs64` lets a call or
  return end a scratch register. The finding spans `mov` through
  branch, so a branch into it is refused by the side-entry gate.
  `tools/rwfuzz arith` plants the shape with both mask kinds and gaps
  that touch the registers; with each of the six guards removed in
  turn it reports mismatches (from 1 to 1,542 in 200,000 programs),
  with all of them 0.
* LLVM 23 emits `lsr` + `tbz` for the branch itself (llvm-project
  313a382161a9, "AArch64: Add TBZ/TBNZ matcher for x & (1 << y)");
  LLVM 22, the one rustc 1.97 and Apple clang 21 are built on, and GCC
  14 do not. A select on the test with a constant mask still comes out
  as `mov #1 ; lsl ; tst ; csel` in LLVM trunk (2026-12), where a
  variable mask gets `lsr ; tst #1 ; csel`; that form is not matched.
* **Corpus, 2026-12-07** (default flags / `-m aapcs64`):
  librustc_driver 958 / 3,077, Firefox's XUL 3, Debian 13 on the Pi 5
  3,006 / 5,254 (219M instructions). The objdump census of the shape
  is far larger (about 5,500 in librustc_driver, 17,300 on the Pi):
  GCC tests one shifted 1 against several masks in a row, where d stays
  live, and many branches end in a return or a tail call the
  default flags cannot see past.

## zero compare of a shifted register + B.EQ/NE replaceable by TST

* `cmp xzr, x0, lsr #47 ; b.ne target` instead of
  `tst x0, #0xffff800000000000 ; b.ne target`. Comparing the zero
  register against a shifted register asks whether the register is
  zero in the bits the shift keeps: the high ones for `lsr` and for
  `asr` (whose sign fill is zero exactly when they are), the low ones
  for `lsl`. `cmn` sets Z the same way. The mask is a run of ones at
  one end of the register, so it always encodes as a logical
  immediate.
* The count stays at two; the gain is in the compare itself. Arm's
  optimization guides give an arithmetic instruction with an `lsr`,
  `asr` or large `lsl` operand two cycles and a logical immediate
  one, and the cores that fuse a flag-setting instruction with the
  conditional branch after it take `tst` with an immediate but not a
  shifted-register compare (LLVM's `isArithmeticBccPair` and
  `isCmpBccPair` draw the same line).
* Not matched: an unshifted register, which is a plain zero test,
  and a first operand other than the zero register, which is a real
  compare.
* Soundness: only Z survives. `cmp` leaves C set when the kept bits
  are zero and N and V from the negation; `tst` clears C and V and
  copies the top kept bit to N. So only `b.eq`/`b.ne` close the pair,
  and the flags must be dead on both edges: the taken one by
  `nzcv_dead_at_target`, the fall-through by the deferred scan the
  CMP-branch check uses.
* A one-bit mask (`lsr #63`) yields a `tst` that the TBZ fold above
  takes in turn.
* SpiderMonkey's arm64 `fallibleUnboxPtr` emitted the shape after its
  unboxing `eor` (Firefox bug 2101503). Its JIT code for JetStream 3
  has 151,573 such pairs and 3,998 findings: nearly every other
  branch goes to a bailout entry that jumps out of the function's
  code, where the flags cannot be followed. The clang-built shell
  that emitted it has none in its own 4.5M instructions.

## TST single-bit + CSET/CSETM foldable into UBFX/SBFX

* The materialising sibling of the check above: the bit feeds a bool
  instead of a branch. `tst w0, #0x10 ; cset w8, ne` computes
  `(w0 >> 4) & 1`, which is `ubfx w8, w0, #4, #1` -- one flag-free
  instruction. `CSETM` (0 or all-ones) is the sign-extending extract,
  `sbfx w8, w0, #4, #1`.
* Conditions: `NE` folds directly (Z clear exactly when the masked
  bit is set). `MI` is accepted as its synonym when the isolated bit
  is the producer's sign bit -- N *is* that bit -- and is
  constant-false for any lower bit. `EQ`/`PL` would need an inverted
  extract, which has no single-instruction form (`ubfx` + `eor #1` is
  back to two), and every other condition is constant after `TST`
  (which clears C and V). Constant-condition shapes are left alone.
* Widths: `CSET`'s 0/1 result zero-extends identically at either
  width, so all W/X producer/consumer combinations fold; the extract
  renders at the consumer's width, bumped to X when the bit lives in
  the high half. `CSETM`'s all-ones must replicate at the CSETM's own
  width, so a W-form `CSETM` of a bit above 31 has no
  single-instruction form and is skipped. Cross-width register reads
  are exact -- bit k < 32 of `Xn` and `Wn` are the same bit.
* The rewrite deletes the `TST` and writes no flags, so all four
  flags it set disappear; emission defers through the same forward
  NZCV-liveness scan as the TBZ folds until the flags are provably
  dead (overwritten, or a safe terminator, before any reader).
* Win: two instructions to one, the scratch bool no longer rides on
  an NZCV dependency, and the flags stay free for the surrounding
  schedule. This shape is common in naive codegen materialising
  `(flags & F) != 0` into a register.

## single-bit test + CBZ/CBNZ foldable into TBZ/TBNZ

* The flag-free spelling of the check above: a producer that isolates
  one bit `k` of `Rs` into a scratch register, immediately followed by
  `cbz`/`cbnz` of the scratch. The scratch is zero iff `Rs[k]` is
  zero, so the pair is a single `tbz`/`tbnz Rs, #k` with the same
  target -- `and w8, w9, #0x10 ; cbz w8, L` -> `tbz w9, #4, L`.
  Recognised producers: a non-flag-setting AND with a one-bit mask,
  and the one-bit UBFM/SBFM extracts (`imms == immr`) --
  `ubfx/sbfx Rd, Rs, #k, #1` and the sign-bit aliases
  `lsr/asr Rd, Rs, #(datasize-1)` (the SBFM forms yield 0 or -1,
  still zero exactly when the bit is clear). No NZCV is involved on
  either side, so no flag-liveness scan is needed.
* What needs proving instead is register liveness: the rewrite
  deletes the producer, so the masked scratch must be dead afterward
  -- on BOTH edges of the branch. The forward register-liveness scan
  proves the fall-through path: the scratch is overwritten before any
  read, and a direct branch on the way is followed through
  `reg_dead_at_target` (an unconditional one ends the scan, a
  conditional one lets it go on), as the dead-MOV deferral does; a
  call, a return or an indirect branch ends it unproven. The taken
  path is proven either by `reg_dead_at_target` from the branch
  target, at the consumer, or by containment: the target lies within
  the span the scan proved, from the fall-through to the kill or the
  followed branch, so the taken edge enters that clean span and runs
  to the same end. The canonical skip-a-small-block shape --
  `and w8, w9, #0x10 ; cbz w8, 1f ; add x1, x2, x3 ; 1: mov w8, #0`
  -- folds by containment. Maglev's `Int32ToBoolean` of `x & mask`
  is a diamond instead -- `and w1, w0, #0x8 ; cbnz w1, 1f ;
  add x0, x28, #false ; b 2f ; 1: add x0, x28, #true ; 2: ...` -- whose
  target lies past the fall-through's `b`, so it needs the branch
  walk on both edges. Unlike the NZCV checks, which assume flags are
  dead at branch targets (block-local by convention), no such
  assumption is made here: a general-purpose register is routinely
  live into a branch target.
* A W-form `cbz` after a producer isolating bit >= 32 is rejected:
  the zero-extended field sits wholly in the discarded high half,
  making the branch constant -- dead-branch territory, not this
  fold. `ANDS` producers are excluded (deleting one loses the NZCV
  write; the `Rd = ZR` spelling belongs to the TST check), as are ZR
  sources (constant branches) and ZR destinations. The TBZ
  displacement is range-checked against the signed 14-bit encoding,
  though the liveness proof restricts it far more tightly in
  practice.
* Same win as the TST fold -- one fewer instruction -- plus the
  scratch register is freed.
* Where the deletion cannot be proven, the branch alone is rebound
  ("CBZ/CBNZ of a live single-bit test foldable to TBZ/TBNZ", the
  producer stays) to a TBZ of the source bit at the branch. That needs
  the source to still hold the bit there: an out-of-place producer, or
  an AND, which leaves the bit where it was. An in-place extract has
  moved it -- after `lsr x2, x2, #63` the bit is bit 0 -- and
  `tools/rwfuzz all` ran the rebind past one before the check
  required it.

## NEG + CBZ/CBNZ foldable to CBZ/CBNZ of the source

* `neg w8, w8 ; cbz w8, L` branches on whether `-x` is zero, and `-x`
  is zero exactly when `x` is -- at either width, since `-x mod 2^w =
  0` iff `x mod 2^w = 0` -- so `cbz w8, L` on the un-negated value does
  the same and the NEG goes. The .NET 11 NegatedZeroCompare shape
  (dotnet/runtime#124332); in libcrypto it is OpenSSL's constant-time
  `!x` written as `0 - x` (`ldrb w8, [x24, #6] ; neg w8, w8 ; cbz
  w8`), in clang a `std::deque` move's `neg x8, x2 ; cbz x8` before a
  call.
* **The shape.** NEG is the `SUB Rt, ZR, Rn` alias with no shift and
  no S: a shifted source (`neg w8, w1, lsl #1`) changes which values
  are zero, and NEGS writes the flags. The branch must have the NEG's
  width: an in-place W negation zeroes bits 63:32 that the deletion
  leaves alone, which an X-form branch would see. A ZR source is a
  constant zero (a decided branch, not this fold); a ZR destination is
  a discarded result.
* **The proof.** The deletion stops writing `-x` into `Rt`, so `Rt`
  must be dead on every edge where it held `-x`. In place (`Rt ==
  Rn`) the edge where `x = 0` is exempt -- `-0 = 0`, so the NEG
  changed nothing there -- and a CBZ needs only its fall-through
  proven, a CBNZ only its target; out of place both edges need it.
  So do both at W width, where the NEG zeroes bits 63:32 on that edge
  too, unless they were already zero (check_redundant_zext's facts at
  the NEG); `tools/rwfuzz arith` found the exemption taken for a W
  NEG whose X register was read at the target.
  The fall-through is the register-liveness scan every
  producer-deleting fold uses (which follows a direct branch to its
  target), the target the word-level `reg_dead_at_target` walk. A
  call ends either unproven: no PCS assumption. The finding spans
  both instructions, so a branch onto the CBZ -- a path on which `Rt`
  holds something else -- fails the central side-entry gate.
* **Corpus, 2026-10-06.** libcrypto 12, clang 1, librustc_driver 1,
  go 1, no other check moved. The shape census (TODO's row) counted
  libcrypto 53, clang 55, rustc 29, go 4 with no deadness applied,
  and the proof is what separates the two: libcrypto's other 41 sites
  flow the negated byte into a loop whose paths reach a call before
  any overwrite, clang's 21 out-of-place sites die at a `bl` two
  instructions on (`neg x8, x2 ; cbz x8 ; mov x0 ; mov x1 ; bl`), and
  its in-place ones are loop counters (`neg x11, x11 ; L: cbz x11 ;
  ... ; add x11, x11, #16 ; b.ne L`) whose CBZ is the loop header --
  live, and a branch target besides.
* Saves an instruction and a cycle of dependent latency in front of
  the branch; the fused `cmp`/`b.cond` objection to EOR+CBZ does not
  apply, since the CBZ was already there.

## CSET + CBZ/CBNZ foldable into B.cond

* `cset w8, eq ; cbnz w8, L` instead of `b.eq L`. The CSET
  materialises a condition the flags already hold and the branch
  immediately re-tests it: `cbnz` branches exactly when the condition
  held, `cbz` exactly when it did not, so the pair is a single
  `b.<cond>` (`b.<inverse cond>` for `cbz`) with the same target --
  NZCV is untouched between the adjacent pair, so the `b.cond` reads
  the same flags the `cset` did. The temp is 0 or 1 zero-extended
  across the full X register, so W and X producers and branches fold
  in every combination. `cbz`/`cbnz`'s imm19 carries over into
  `b.cond`'s identical imm19 (the displacement grows by the deleted
  producer's slot, range-checked at the encoding's positive limit).
* Two sibling consumers fold the same producer without any branch:
  * `cset w8, eq ; eor w9, w8, #1` -> `cset w9, ne` -- EOR #1
    inverts the boolean, which is the inverted-condition CSET.
    Immediates other than 1 and `eor` writing SP (`Rd = 31` in a
    logical immediate) are excluded.
  * `cset w8, eq ; neg w9, w8` -> `csetm w9, eq` -- negation maps
    1 to all-ones, exactly CSETM, condition unchanged. Shifted and
    flag-setting (`negs`) forms are excluded.
  Both rewrites take the consumer's width (sound at any combination,
  by the same zero-extension argument).
* The rewrite deletes the CSET, so its temp must be dead afterward.
  For the branch consumer that means dead on BOTH edges, and emission
  defers through the same two-edge scan as the single-bit fold: the
  forward scan proves the fall-through path, following direct
  branches, and `reg_dead_at_target` or containment covers the taken
  edge. For EOR/NEG, a consumer that
  overwrites the temp itself kills it on the spot and emits
  immediately; otherwise emission defers through the plain forward
  register-liveness scan.
* Raw CSINC condition fields AL/NV are excluded when opening the
  producer: `ConditionHolds` treats both as always-true, so the
  "cset" is the constant 0, not a conditional. ZR destinations
  (discarded results) are excluded on both sides.
* The win is one instruction and a freed temp register, and the
  `b.cond` spelling is what compilers emit for the shape -- the
  `cset`+`cbnz` form appears when a boolean materialised for one
  purpose is then only branched on.

## `BR x30` foldable to RET

* An indirect branch through the link register is a spelled-out
  return: `br x30` and `ret` transfer to the same address, set no
  flags, and write no registers. The one bit of daylight is the
  branch-type hint, and the return-address predictor keys on it --
  RET pops the prediction stack that the matching BL pushed, while
  BR is predicted as an ordinary indirect branch, so a `br x30`
  return both mispredicts itself and desynchronizes the stack for
  the returns around it. The Neoverse software optimization guides
  and the Apple Silicon guide state the rule directly: returns use
  RET. ("BR x30 foldable to RET", `-> ret`.)
* Two shapes are not returns and are left alone. Code entered with
  a hand-set link register and no BL -- `adr x30, L` followed within
  four instructions by a B, B.cond, CBZ/CBNZ or TBZ/TBNZ -- has no
  entry on the prediction stack, so RET there would pop someone
  else's: every BR x30 that the direct control flow reaches from such
  an entry is skipped. ART's Baker read barrier thunks are the
  motivating case (`adr x30, L; cbnz x20, thunk`). And a BR x30 whose
  preceding straight-line code adjusts x30 with an ADD or SUB
  immediate branches somewhere other than the return address. Both
  need the scanned buffer.
* A 1-for-1 canonicalization with nothing to prove: no flags, no
  liveness, and a single-instruction finding is sound from any
  entry. Under BTI the rewrite only relaxes the target's requirement
  (an indirect BR needs a landing pad; RET is exempt). On FEAT_GCS
  hardware (Armv9.4 shadow stacks) the two genuinely diverge -- RET
  pops and checks the guarded stack, BR x30 bypasses it -- which is
  an argument for the rewrite, not against: a genuine return must be
  RET there, and code bypassing the pop deliberately (context
  switchers, unusual trampolines) is exactly what a reviewer wants
  surfaced.
* Composition: applying the rewrite turns `autiasp ; br x30` into
  the split epilogue that the `-m pauth` fold then takes to `retaa`,
  and under `-a pac` the same word also appears in the
  unauthenticated-indirect audit. The authenticated BRAA/BRAAZ forms
  differ in encoding and never match.
* Where the shape lives: compilers emit `ret`, and none of the six
  reference binaries -- nor dyld or libobjc, both rich in hand
  assembly -- contain a single instance. The catch population is
  hand-written assembly, mechanical ports, and JIT emitters.

## branch to the next instruction is a no-op

* A direct branch whose target is the instruction immediately after
  it transfers control exactly where fallthrough would have: taken
  or not taken, execution arrives at the same place. B, B.cond and
  BC.cond, CBZ/CBNZ, and TBZ/TBNZ write no register and no flags,
  so the instruction is a pure no-op regardless of the condition's
  value -- deletable with no condition or liveness reasoning at all,
  while it costs fetch bandwidth, a predictor slot, and (for the
  conditional forms) a possible misprediction. ("branch to the next
  instruction is a no-op", `-> delete: control falls through either
  way`.)
* BL is the one deliberate exclusion: it writes x30 even over a
  zero-length span, and `bl .+4` is the classic get-the-PC idiom in
  old position-independent code -- deleting it would break its
  actual purpose. The distance test is exactly imm == 1 in
  instruction units; imm == 0 is branch-to-self, a spin loop with
  entirely different semantics. Deleting a branch that is itself a
  branch target is sound: the entering path falls through to the
  same successor.
* Composition: a degenerate `cbz`/`tbz` to the next instruction can
  simultaneously draw a fold suggestion from the branch-shape checks
  (a CBZ-to-next of a masked temp is still "foldable to TBZ") --
  both findings are individually true, and the deletion is the
  better rewrite for that shape.
* Unlike the BR x30 canonicalization, this shape is genuinely
  present in compiler output: 37 instances across five of the six
  reference binaries (10 in ssh, 9 in gh, 8 in libcapstone, 5 each
  in zsh and sshd; ls has none). Every ssh instance is an
  unconditional `b .+4` (raw word 0x14000001, each byte-verified) --
  empty-basic-block and merged-tail artifacts the compilers never
  cleaned up.

## conditional branch over a B foldable to the inverted branch

* A conditional branch that skips exactly one instruction, an
  unconditional B:

  ```
  cbnz w20, 1f              ; JavaScriptCore's wasm baseline: every
  b    L                    ; conditional is a skip over a jump
  1:
                            ->  cbz w20, L
  ```

  The pair goes to L when the condition fails and falls through when
  it holds, which is one conditional branch to L on the opposite
  condition: `cond ^ 1` for B.cond, CBZ for CBNZ, TBZ for TBNZ, and
  the reverse. Neither instruction writes a register or a flag, so
  nothing about liveness enters into it.
* L must be within the conditional form's reach, 1 MiB for B.cond and
  CBZ/CBNZ and 32 KiB for TBZ/TBNZ, from the B's own slot and from
  one word either side of it, since the code closes up by one. Beyond
  that the pair is how a far conditional branch is spelled, and it
  stays.
* L must be in the conditional's own function, by the symbols or
  function starts of the file. Mach-O has no relocation for a
  conditional branch, so a compiler targeting it spells every
  conditional tail call this way and no recompile changes it: all 12
  of /bin/bash's pairs are such calls, and none is reported. A scan
  with no function anchors reports nothing.
* Not matched: BL (it links); B.AL and B.NV, which have no inverse;
  BC.cond, whose hint the rewrite would drop; and a B whose
  displacement is zero, an object file's branch awaiting its
  relocation. A branch from elsewhere onto the B would fall through
  where it used to jump, and the side-entry gate drops those.
* An emitter leaves the pair when it reserves a far jump for every
  conditional and never shortens the ones that turn out near; a
  compiler, when it relaxes branches before layout settles.
* **Corpus, 2026-12-11:** the code JavaScriptCore's JITs generate for
  JetStream 3 (53.2M instructions) **99,491**: the wasm baseline
  73,060, DFG 15,959, Baseline 4,323. By form, B.cond 55,445,
  CBZ/CBNZ 41,769, TBZ/TBNZ 2,277. Another 333,000 pairs there are
  out of the conditional's reach, most of them an exception check's
  jump to a shared thunk. Among system binaries: /bin/bash 0,
  /usr/bin/ssh 0, /usr/lib/dyld 3.
* **Verification.** `test_branch_over_branch` and
  `fixtures/branch_over_branch.s`.

## bitfield op via two shifts foldable into UBFX/SBFX or UBFIZ/SBFIZ

* `lsl wd, ws, #a ; lsr wd, wd, #b` folds depending on the
  relationship between `a` and `b`:
  * `b >= a`: extraction. `ubfx wd, ws, #(b-a), #(datasize-b)`.
    With `asr` it folds to `sbfx` (sign-extending).
  * `b < a`: insertion. `ubfiz wd, ws, #(a-b), #(datasize-a)` --
    places `ws[datasize-a-1 .. 0]` at `wd[datasize-b-1 .. a-b]` with
    bits below `a-b` zeroed. With `asr` it folds to `sbfiz`
    (sign-extending the high bits from `ws[datasize-a-1]`).
  * Same for X-form.
* Currently requires the consumer's `Rd` and `Rn` to equal the LSL's `Rd`
  so the shift result is dead after the rewrite.
* Fuse win (see the shift fold): two shifts become one bitfield op --
  one fewer instruction, second shift off the critical path.

## shift-and-mask bitfield extraction foldable into UBFX

* `lsr wd, ws, #n ; and wd, wd, #((1<<w)-1)` extracts bits
  `ws[n+w-1 .. n]`; equivalent to `ubfx wd, ws, #n, #w` (capping
  `w` at `datasize-n` when the mask is wider than the LSR-fillable
  bits). Same for X-form.
* Mask must be a contiguous run of low bits with no rotation
  (`immr=0` and `(N, imms)` encoding `S+1=w` ones at the
  appropriate element size); rotated/non-contiguous masks like
  `#0x6` are correctly skipped.
* Fuse win (see the shift fold): shift + mask become one `UBFX` --
  one fewer instruction, the mask off the critical path.
* `ASR` folds the same way while the field stays below the sign
  fill: within bits `[n+w-1 .. n]` an arithmetic and a logical shift
  agree bit for bit, so `asr wd, ws, #n ; and wd, wd, #((1<<w)-1)` is
  `ubfx wd, ws, #n, #w` when `n + w <= datasize`. Past that the mask
  keeps copies of the sign bit, which no `UBFX` produces, so there is
  no width cap to fall back on and the pair is refused. A field that
  reaches the top renders as `UBFX`'s `LSR` alias. Reported as
  "ASR+AND foldable into UBFX". The producers are JavaScript's
  arithmetic `(x >> 8) & 0xff` -- SpiderMonkey's Ion and
  JavaScriptCore emit `asr w1, w2, #8 ; and w1, w1, #0xff` -- V8's
  small-integer untagging (`asr w4, w4, #1`) ahead of a mask, and
  gc's `Slicemask(x) & 1`, `neg x4, x3 ; asr x4, x4, #63 ; and x4,
  x4, #1`, which is `lsr x4, x4, #63`: gc's ARM64 rules fold
  `(ANDconst (SRLconst x))` into `UBFX` but have no `SRAconst` twin.
* The `AND` may write a register other than the shift's. The rewrite
  still deletes the shift -- `lsr w9, w4, #24 ; and w10, w9, #0xff`
  is `ubfx w10, w4, #24, #8` -- so the shift's destination must be
  dead after the `AND`, which the forward register-liveness scan
  proves (`defer_dead_mov`). The `UBFX` reads the shift's source at
  the `AND`'s position, unchanged by the adjacent shift unless it
  shifted in place, and then the deleted shift leaves it as it was.
  That covers V8's `lsr w9, w4, #24 ; and w10, w9, #0xff`, whose
  temp is overwritten two instructions later.
* Corpus (166.2M instructions, JIT dumps included): 734 `ASR+AND`
  findings and 36 more `LSR+AND` ones, and no other check moved.
  `ASR`: go 351 (341 of them `Slicemask(x) & 1`), V8 165,
  JavaScriptCore 124, SpiderMonkey 94; the out-of-place `LSR`: V8 31,
  clang 3, rustc 2. The .NET 11 census had counted 661 in-place
  `ASR` pairs and 73 out-of-place `LSR` ones as ceilings; the deadness
  proof keeps half the latter.
* Verified by execution (`tools/rwfuzz ubfx`, the harness described
  under the redundant zero-extension check): 300,000 random programs
  with planted shift + mask pairs, each of the 816,010 folds armlint
  reported (192,451 of them out of place) run natively against the
  original on six random states, gave identical `x0..x7` and NZCV
  every time. Folding the 511,868 pairs armlint refused anyway
  changed the result 264,721 times, and builds that let an `ASR`
  fold past the sign fill or report an out-of-place `AND` without
  the deadness proof fail within 3,000 programs.

## mask-and-shift bitfield extraction foldable into UBFX

* The opposite ("mask then shift-right") order from the check above.
  `and wd, ws, #mask ; lsr wd, wd, #n` where `mask` is a single
  contiguous run of 1s `[lo, hi]`; the LSR reads and writes the AND's
  destination. The surviving bits are `ws[hi .. n]`, so the pair is
  equivalent to a single `ubfx wd, ws, #n, #(hi+1-n)`. Same for
  X-form. Examples: `and w0, w1, #0xff0 ; lsr w0, w0, #4`
  -> `ubfx w0, w1, #4, #8`; `and x0, x1, #0xffff00 ; lsr x0, x0, #8`
  -> `ubfx x0, x1, #8, #16`.
* Foldable only when `lo <= n <= hi`. `lo > n` would leave the field
  above bit 0 (e.g. `and w0,w1,#0xff00 ; lsr w0,w0,#4` keeps
  `w1[15:8]` at bits `[11:4]`, which has no single-UBFX form), and
  `n > hi` shifts the whole run out (a degenerate zero result). When
  `lo < n` the mask's low bits below the shift are simply dropped by
  the LSR, and the fold still holds (the extracted field is
  `ws[hi .. n]`).
* The mask is decoded to its concrete value (the AArch64
  `DecodeBitMasks` reconstruction) and accepted only as a single
  contiguous, non-wrapping run: replicated patterns (`esize < datasize`,
  e.g. `0x0f0f0f0f`) and rotated masks that wrap the top of the
  register leave a gap and are skipped. `ANDS` (flag-setting) is
  excluded -- dropping it would lose the NZCV write.
* The `LSR` need not follow directly; see the gap rule in the next
  section.
* Fuse win (see the shift fold): mask + shift become one `UBFX` --
  one fewer instruction, the shift off the critical path.

## mask-and-shift-left foldable into UBFIZ, or shift round-trip into a clearing AND

* The left-shift mirror of the two checks above (an `LSL`, rather than
  an `LSR`/`AND`, is the consumer):
  * `and wd, ws, #((1<<w)-1) ; lsl wd, wd, #n` keeps the low `w` bits
    and shifts them up by `n`; equivalent to `ubfiz wd, ws, #n, #w`
    (capping the width at `datasize-n` when `n+w` would overflow, since
    the high bits shift out). Example: `and w0, w1, #0xff ;
    lsl w0, w0, #4` -> `ubfiz w0, w1, #4, #8`.
  * A *zero-extension* keeps the same low field as that `AND`, so it
    folds identically (reported as "zero-extend + LSL foldable into
    UBFIZ"). The recognised producers are `uxtb`/`uxth`/`uxtw` (the
    UBFM aliases, `w` = 8/16/32) and the W-form `mov wd, ws`
    (`orr wd, wzr, ws`, which zero-extends the low 32 bits, `w` = 32).
    `uxtw` and the W-form `mov` establish a 32-bit field consumed by a
    *64-bit* `lsl`, so they fold into an `X`-form `ubfiz`; `uxtb`/`uxth`
    keep a 32-bit-register field consumed by a `W`-form `lsl`. Example:
    `mov w0, w0 ; lsl x0, x0, #2` -> `ubfiz x0, x0, #2, #32` (the
    .NET 7 idiom). The producer's result width must match the `lsl`
    and the emitted `ubfiz`, so a cross-width pair such as
    `uxtb w0, w1 ; lsl x0, x0, #4` is conservatively left unflagged.
  * A *sign-extension* is the signed twin (reported as "sign-extend +
    LSL foldable into SBFIZ"): `sxtb`/`sxth` (W or X) and `sxtw`,
    whose result is the low field with every bit above it a copy of
    the field's top bit, which is what `SBFIZ` leaves above the field
    it inserts. Example: `sxtw x0, w0 ; lsl x0, x0, #8` -> `sbfiz x0,
    x0, #8, #32`. The width is capped the same way: `sxth x9, w1 ;
    lsl x9, x9, #60` keeps four bits. Here the widths must match for
    a second reason: a `W`-form `sxtb` clears the top half, where an
    `X`-form `sbfiz` would carry the sign into it.
  * `lsr wd, ws, #a ; lsl wd, wd, #a` (equal shifts) is a round-trip
    that clears the low `a` bits; equivalent to `and wd, ws, #~((1<<a)-1)`
    (the high mask is always a valid bitmask immediate). Example:
    `lsr w0, w1, #4 ; lsl w0, w0, #4` -> `and w0, w1, #0xfffffff0`.
* `LSR` + `LSL` with *unequal* shifts is not folded: the surviving
  field is neither low-aligned nor zero-aligned, so it has no single
  `UBFM`/`AND` form (the `LSL` + `LSR` order, by contrast, always folds
  -- see the two-shift check above). The `LSL` must read and write the
  producer's destination, and `ANDS` (flag-setting) is excluded by the
  low-mask decoder.
* The shift need not follow directly, here or in the `UBFX` check above.
  The rewrite deletes the producer and has the shift read the producer's
  source at its own position, so the producer survives instructions that
  neither read nor write its destination, do not write its source, and do
  not transfer control, up to 15 of them -- the rule of the
  [ADD/SUB immediate chain](#addsub-immediate-chain-foldable-to-one). The
  finding spans producer through shift, so the side-entry gate refuses a
  branch into the gap. On ART's Android 17 output (core boot image and
  two apps, 21.6M instructions) the gap adds 148 `AND`+`LSL` findings to
  226 and 2 zero-extension ones to 28, nearly all
  `and w7, w0, #7 ; ldr x10, [x9, x10, lsl #3] ; lsl w7, w7, #3`, an
  independent load scheduled between; no gapped `AND`+`LSR` occurs there.
* Fuse win (see the shift fold): two instructions become one, with the
  shift/mask off the critical path.
* **Corpus, 2026-12-02**, the sign-extension arm: SpiderMonkey's
  wasm code for JetStream 3 **511**, the code V8 ran for it 97,
  Firefox's libxul 13, librustc_driver 2, clang 2; none in
  SpiderMonkey's Ion and Baseline code. No other check's count moves.

## redundant zero-extension after a producer that already zeroed those bits

* Generalises the previous "redundant UXTW after W-form ALU" rule
  to size-aware producer/consumer pairs. The check tracks the
  threshold `P` at which the producer guarantees `Rt[63:P] == 0`;
  a consumer that clears bits above `C` is redundant when `P <= C`.
* Baseline thresholds: any W-form data-processing write gives
  `P = 32` (the W write zeros `X[63:32]` -- the producer set covers
  `ADD/SUB` immediate/shifted/extended, logical immediate,
  `MOVZ/MOVN/MOVK`, bitfield `SBFM/BFM/UBFM`, `EXTR`, logical
  shifted register, `ADC/SBC`, conditional select, DP-3/2/1-source),
  and the W-form integer loads (any addressing mode) give their
  access width: 8 for `LDRB Wt`, 16 for `LDRH Wt`, 32 for `LDR Wt` /
  `LDRSB Wt` / `LDRSH Wt`.
* Value-derived thresholds pin `P` tighter -- and, since they bound
  the whole 64-bit result, qualify X-form producers too:
  * `UBFM` (both forms), from the field geometry: an extraction
    (`imms >= immr` -- the `UBFX`/`LSR`/`UXTB`/`UXTH` shapes) leaves
    a field of `imms-immr+1` low bits, so `P` is that width
    (`lsr w8, w9, #24` gives `P = 8`); an insertion (`imms < immr`
    -- the `UBFIZ`/`LSL` shapes) tops out at
    `P = datasize-immr+imms+1`, so an `LSL` gets no sharpening
    (`P = datasize`).
  * `AND`/`ANDS` immediate (both forms): the result is a subset of
    the mask, so `P` = the mask's top set bit + 1
    (`and x0, x1, #0xff` gives `P = 8`). `ORR`/`EOR` propagate
    `Rn`'s high bits and keep only the generic W-form threshold.
  * `MOVZ` (both forms): the value is fully known, so `P` = its bit
    count (`movz w0, #0x12` gives `P = 5`).
  * `CSINC Rd, ZR, ZR, cond` (the `CSET` family): the result is 0
    or 1 regardless of the condition, so `P = 1`.
  An X-form producer whose computed `P` is 64 guarantees nothing
  and is skipped.
* Recognised consumers, each requiring `Rd == Rn == producer.Rd` so
  the consumer is purely dead:
  * an in-place `UBFM` with `immr = 0` of any width `C = imms+1` --
    the `UXTB`/`UXTH`/`UXTW` aliases and the general
    `UBFX Rd, Rd, #0, #C`; the full-width copies (`MOV Wd, Wn`
    at `imms = 31`, and the X-form no-op at `imms = 63`) clear
    nothing and are excluded;
  * an AND-imm whose mask is a contiguous run of `C` low bits (any
    width, e.g. `#0x1f` for `C = 5`), in W or X register variants;
  * `MOV Wd, Wd` (`ORR Wd, WZR, Wd` with `Rm = Rd`; the W-form
    register MOV writes back through the W register and so clears
    X[63:32], giving `C = 32`).
* Example flags: `add w0,w1,w2 ; uxtw x0,w0`; `ldrb w8,[x9] ; and
  w8,w8,#0xff`; `lsr w8,w9,#24 ; and w8,w8,#0xff` (`P = 8`);
  `ubfx w8,w9,#3,#4 ; uxtb w8,w8` (`P = 4`); `and x0,x1,#0xff ;
  uxtb w0,w0` (X-form producer); `cset w8,eq ; and w8,w8,#1`
  (`P = 1`). Counter-examples (not flagged): `ldr w0,[x1] ; uxth
  w0,w0` -- LDR W loads 32 valid bits, so UXTH would actually clear
  bits 31..16; `orr w0,w1,#0xf ; uxtb w0,w0` -- ORR can propagate
  high bits of `w1`.
* A sharpened threshold can make this check and a bitfield fold
  fire on the same pair: `lsr w8, w9, #24 ; and w8, w8, #0xff` is
  also the [`LSR+AND -> UBFX`](#shift-and-mask-bitfield-extraction-foldable-into-ubfx)
  shape with the width capped. The two findings offer equivalent
  one-instruction outcomes -- drop the dead AND, or fuse the pair
  -- and both are reported, like the CMP-drop/CBZ-fold overlap.
* The producer need not sit directly before the consumer. Each
  register carries its own fact -- `P`, and the instruction that set
  it -- until something writes the register again, so a mask is
  caught wherever it lands. The shape that motivated it is
  JavaScriptCore's WasmBBQ tier re-zero-extending an `i32` it loaded
  a few instructions earlier:

  ```
  ldr   w2, [x17, w2, uxtw]     ; P = 32
  ldr   w16, [x26, #0x39d0]     ; a tier-up counter bump and a
  add   w16, w16, #1            ; call setup that leave w2 alone
  str   w16, [x26, #0x39d0]
  ldur  x3, [x19, #0x58]
  mov   w8, #0x4670
  mov   w2, w2                  ; a no-op
  ```

  LLVM's are the cross-block version, a mask that survived into the
  block after its load's (`ldrh w10, [x9] ; ldr x9, [x9, #8] ;
  cmp x10, #0xc ; b.eq ... ; and w10, w10, #0xffff`).
  * What ends a fact is anything that may write the register. That
    set comes from `insn_gpr_write_mask`, which over-reports rather
    than miss one, because a missed write is the unsound direction.
    It counts the base of a writeback address -- Capstone 5 flags
    `ldr x0, [x1], #8`'s base as read only -- and every GPR operand
    Capstone 5 leaves without access flags (the atomics, CAS/CASP,
    MOPS, `LDRAA`/`LDRAB`, the SVE and MTE scalar forms); an
    earlier scanner that trusted `cs_regs_access` instead carried a
    fact through `ldaddalb w0, w0, [x8]` as if w0 still held the
    `mov w0, #0` before it. Every fact also ends at a branch target
    (a side entry arrives without it), a call (the callee may write
    anything), an unconditional transfer (the next instruction is
    reachable only as a target, and not every target is direct), an
    exception or `UDF`, and the end of the region. A conditional
    branch keeps them: the fall-through path keeps its registers.
  * The finding spans the producer through the consumer, so the
    central side-entry gate covers the gap too, and prints the gap
    as one elided line (`... 4 instructions ...`).
  * A consumer that changes nothing leaves the fact in place, so
    `ldrb w0, [x1] ; mov w0, w0 ; uxtb w0, w0` reports both against
    the `LDRB` (strict adjacency took the `MOV` as the `UXTB`'s
    producer, `P = 32`, and missed the second). One that changes the
    value is a producer itself and replaces the fact.
  * The same change added the B/H/W LSE atomics (`LD<op>`, `SWP`,
    `LDAPR`) and the load-acquire/exclusive forms (`LDAR`, `LDAXR`,
    `LDXR`, `LDLAR`) as producers: each returns its value
    zero-extended by access size. The integer-load masks already
    matched some atomics, with the looser bound of the load they
    alias (`ldaddalb` decoded as `LDRSB W`, `P = 32`), so the
    atomics are decoded first. JavaScriptCore's atomic byte load is
    `mov w0, #0 ; ldaddalb w0, w0, [x8] ; and w0, w0, #0xff`, and
    go's `internal/runtime/atomic` loads are `ldarb w1, [x0] ;
    ubfx x1, x1, #0, #8`.
  * Corpus, JIT dumps included (166.2M instructions: the eight
    compiled binaries, V8 and SpiderMonkey on Octane, SpiderMonkey
    and JavaScriptCore on JetStream 3): 28,526 more findings and
    no other check moved. JavaScriptCore 27,183 (95% WasmBBQ),
    rustc 640, clang 452, go 84 (61 `ldarb` and 21 `ldar` +
    zero-extension -- adjacent, the atomics being new producers),
    SpiderMonkey 88, uutils 43, V8 34, ssh 2. The earlier
    JavaScriptCore zero-extension fix (its `js3-zfix3` dump) took the
    adjacent ones from 3,028 to 55 and left the gapped ones (27,027
    to 26,714): an emitter-side fix wants the same per-register fact.
  * Verified by execution (`tools/rwfuzz zext`): 300,000 random
    programs of W/X arithmetic, loads, atomics, compares, forward
    branches and calls, run
    natively before and after deleting each of the 476,957 consumers
    armlint flagged (342,039 across a gap) on six random register,
    flag and memory states each, gave identical `x0..x7` and NZCV
    every time. The harness has teeth: deleting consumers armlint
    did not flag changed the result 87,354 times in 185,504, and
    builds with write invalidation or the call reset removed fail
    within 2,000 programs.

## `MOV Xd, Xd` is a literal no-op

* The X-form register MOV alias (`ORR Xd, XZR, Xm, LSL #0`) with
  `Rm = Rd` reads `Xd` and writes the same 64 bits back; the
  instruction has no architectural effect and can be removed. It shows
  up occasionally in hand-written assembly and in legacy object code.
* The W-form `MOV Wd, Wd` is NOT a no-op: writing through `Wd`
  clears `X[63:32]`. It is handled instead as a consumer of the
  redundant-zero-extension check above, where it fires only when a
  preceding producer already zeroed those bits.

## redundant sign-extension after a producer that already replicated the sign

* Mirror of the zero-extension framework above. The check tracks two
  thresholds `(S, W)`: the producer guarantees `Rd[W-1:S] =
  sign(Rd[S-1])`. A consumer `SXTB / SXTH / SXTW` with thresholds
  `(S_c, W_c)` is redundant iff `S_p <= S_c` AND `W_p == W_c` AND
  `Rd == Rn == producer.Rd`.
* Recognised producers: the sign-extending integer loads
  `LDRSB / LDRSH / LDRSW` in any addressing mode, and any `SBFM`,
  with `S` from the field geometry: an extraction (`imms >= immr`)
  leaves a field of `imms-immr+1` low bits and replicates its sign
  upward, so `S` is that width -- this covers the `SXTB`/`SXTH`/
  `SXTW` aliases (`immr = 0`, `S` = 8/16/32), `ASR Rd, Rn, #k`
  (`imms = datasize-1`, so `S = datasize-k`), and the general
  `SBFX Rd, Rn, #lsb, #w` (`S = w`); an insertion (`imms < immr`,
  the `SBFIZ` shape) places the field with its top at bit
  `datasize-immr+imms` and replicates from there, so `S` is one
  above that (`sbfiz w0, w1, #8, #8` gives `S = 16`). `S ==
  datasize` -- the full-width copy, or an `SBFIZ` whose field
  reaches the top bit -- leaves no sign-replicated region and is
  not a producer. `W = datasize` throughout. (S, W) maps for the
  canonical SXT* pairs: `LDRSB Wt` / `SXTB Wd,Wn` -> (8, 32);
  `LDRSH Wt` / `SXTH Wd,Wn` -> (16, 32); `LDRSB Xt` /
  `SXTB Xd,Wn` -> (8, 64); `LDRSH Xt` / `SXTH Xd,Wn` -> (16, 64);
  `LDRSW Xt` / `SXTW Xd,Wn` -> (32, 64). Example flagged pairs:
  `asr w0, w1, #24 ; sxtb w0, w0` (S_p=8 = S_c=8); `asr x0, x1,
  #48 ; sxth x0, w0`; `sbfx w0, w1, #4, #8 ; sxtb w0, w0` (the
  extracted byte's sign is already replicated).
* `W_p == W_c` (not `<=`) because a W-form consumer writes back
  through `Wd` and zeros `X[63:32]`, which differs from an X-form
  producer's sign-extended upper half. Example flagged: `ldrsb w0,
  [x1] ; sxtb w0, w0`; `ldrsh x0, [x1] ; sxth x0, w0`; `ldrsb w0,
  [x1] ; sxth w0, w0` (S_p=8 subsumes S_c=16 within W=32).
  Counter-example: `ldrsb w0, [x1] ; sxtb x0, w0` -- producer left
  `X[63:32] = 0`, consumer would set those bits to sign of byte;
  not redundant.
* Same producer state also feeds a "dead sign-extension" path: if
  the next instruction is a zero-ext consumer (`UXTB`/`UXTH`/`UXTW`
  or general in-place `UBFX #0`, `AND` with low-mask, or
  `MOV Wd, Wd`) that clears bits `>= C_c` with `C_c <= S_p`, the
  consumer overwrites every sign-extended bit and the producer can
  be deleted outright. No width-matching constraint is needed --
  when widths mismatch, the W-form auto-zero of `X[63:32]` covers
  the upper half. Example flagged: `sxtb w0, w0 ; uxtb w0, w0`
  (drop the `sxtb`); `sbfx w0, w0, #0, #5 ; and w0, w0, #0x1f`
  (drop the `sbfx`).
* The dead path only fires for an *in-place* sign-extension -- an
  `SBFM` with `immr = 0` (so the data stays in the low bits) and
  `Rn == Rd` (so the low bits are `Rd`'s own). Every other producer
  writes fresh data into the bits the consumer keeps, so deleting
  it would change the result:
  * `ASR`, `SBFX` with `lsb > 0`, and `SBFIZ` relocate the field --
    e.g. `asr w0, w1, #24 ; uxtb w0, w0` keeps `w1[31:24]`, whereas
    dropping the `ASR` would keep `w1[7:0]`.
  * An extend with `Rn != Rd` copies from `Rn`: `sxtb w0, w1 ;
    uxtb w0, w0` needs the re-sourcing rewrite `uxtb w0, w1`, not a
    deletion.
  * The sign-extending loads bring the value in from memory:
    `ldrsb w0, [x1] ; uxtb w0, w0` would need `ldrb w0, [x1]` --
    dropping the load loses the access.
  The last two shapes have valid one-instruction rewrites that
  re-source the consumer rather than delete the producer. This check
  stays silent on all of these; the register shape is the
  [AND/extend chain](#andextend-chain-foldable-to-one) fold's, which
  reports `uxtb w0, w1`, and the load shape is reported by neither.

## mask or extend read only by narrower stores

* A store writes the low bits of its data register. A mask or extend
  that keeps at least those bits, made only to be stored, changes
  nothing the store writes:

  ```
  and  w3, w3, #0xffff
  strh w3, [x0]            ->  delete the AND

  uxtb w1, w0
  strb w1, [x2, #5]        ->  strb w0, [x2, #5]

  sxth w1, w0              ; two stores, both of the low bits
  strh w1, [x2, x4, lsl #1]  ->  strh w0, [x2, x4, lsl #1]
  strb w1, [x5]              ->  strb w0, [x5]
  ```

  GCC PRs 104387, 95650 and 96031 report the shape; it is what a
  narrowing conversion leaves when the value's only use is a store of
  the narrow type.
* The producers: `and` with an immediate whose low 8 bits or more are
  set, and `ubfx` or `sbfx` from bit 0 of 8 bits or more -- `uxtb`,
  `uxth`, `sxtb`, `sxth`, `sxtw`. The bits kept are the mask's trailing
  ones or the field's width. The stores: integer `strb`, `strh` and
  `str w` by unsigned, unscaled or register offset.
* Constraints checked:
  * Every read of the result, until it is overwritten, is the data of
    a store no wider than the bits kept, whose address does not use
    the result. A store with writeback, a pair, or any other read
    ends the match, on either edge of a branch; under `-m aapcs64` a
    call or return ends a scratch register.
  * In place the producer deletes and the stores stay as they are.
    Out of place each store takes the source, which must still hold
    its value there: a write to it refuses any later store.
  * At least one store (a result never read is the dead-write
    check's), at most seven.
* **Left to other checks:** a mask or extend that changes nothing at
  all, which the [known-bits](#andubfx-that-known-bits-make-a-no-op),
  [redundant zero-extension](#redundant-zero-extension-after-a-producer-that-already-zeroed-those-bits)
  and [redundant sign-extension](#redundant-sign-extension-after-a-producer-that-already-replicated-the-sign)
  checks report; this one runs after them and skips an instruction
  one of them has just reported. Without that, 68 of libavcodec's 201
  findings were reported twice.
* Corpus, 2026-12-08 (`-m aapcs64` in parentheses): Debian 13 on the
  Pi 5 6,886 (6,953). libslang has 5,481 of them: its code keeps every
  local on the stack, as unoptimized code does, and narrows each `char`
  before storing it. The other 3,989 files have 1,405: libavcodec 133,
  libSvtAv1Enc 80, libx264 66. Firefox XUL: 8 (30). librustc_driver: 9
  (16). No other count changed.
* **Verification.** `test_narrow_store_mask` (14 word-level cases),
  `fixtures/narrow_store_mask.s`, and rwfuzz's mem shape 27: a mask or
  extend of 8, 12, 16, 24 or 32 bits and one to three stores of its
  result, in place or not, now and then a store wider than the bits
  kept, another read of the result, or the source overwritten. 100,000
  programs: 7,500 rewrites executed, 0 mismatches. Removing the width
  test, the source-overwritten test or the other-read test, or
  counting four bits more than the mask keeps, gives mismatches.

## AND/extend chain foldable to one

* The mirror of the two redundant-extension checks above. They delete
  a *second* mask or extension that changes nothing; this deletes, or
  merges away, a *first* one whose effect the second discards. The
  producer is an AND-type op, leaving `Rs & mask` (`AND #imm`,
  `UXTB`/`UXTH`/`UBFX #0, #w`, `MOV Wd, Wm`), or an SXT-type one,
  sign-extending a low field (`SXTB`/`SXTH`/`SXTW`/`SBFX #0, #w`); the
  consumer, adjacent and reading its destination, is `AND`/`ANDS`/`TST
  #imm`, `UXT*`/`UBFX #0` or `SXT*`/`SBFX #0`. The pair is one
  instruction in three ways:
  * **The consumer reads only bits the producer passed through
    unchanged**, so it can read the producer's source instead:
    `and w8, w8, #0xff ; and w8, w8, #0x3f` -> `and w8, w8, #0x3f`
    (rustc's UTF-8 decoding), `sxtw x0, w1 ; sxtb w0, w0` ->
    `sxtb w0, w1` (the .NET 11 post's TruncateAfterWidening, where the
    idea came from), `mov w0, w2 ; and x19, x0, #0x7fffffff` ->
    `and x19, x2, #0x7fffffff`.
  * **Both are masks**: one `AND` of the intersection, when it
    encodes. `and w9, w20, #0xffffff00 ; and w9, w9, #0xffff` ->
    `and w9, w20, #0xff00`. When only the W form encodes it, the
    rewrite is W-form -- a W write zero-extends, so the X result is the
    same: `and x8, x21, #0xffffffff ; and x8, x8, #0xfffffffffffffffd`
    -> `and w8, w21, #0xfffffffd`. An empty intersection is
    `mov Rd, #0`.
  * **An SXT followed by a wider SXT, or by a mask keeping all of it**,
    is the producer's own extension at the consumer's width or into the
    consumer's register: `sxtb w8, w9 ; sxtw x8, w8` -> `sxtb x8, w9`.
    (Not a no-op: the W producer left bits 63:32 zero.)
* An `ANDS`/`TST` consumer recomputes N and Z from the same value at
  the same width, and C = V = 0 either way, so its flags survive every
  rewrite that keeps its width -- which rules out the W-form merge (N
  would move from bit 63 to bit 31) and the empty intersection (a MOV
  sets no flags). An `ANDS` producer is never deleted: its flags would
  go with it.
* **What the redundant-extension checks own stays theirs.** A consumer
  that overwrites the producer's destination and changes nothing is
  their shape -- the rewrite deletes the consumer -- and every in-place
  case `check_redundant_zext` and `check_redundant_sext`'s first arm
  report is such a no-op, so this check refuses exactly those. An
  `ANDS` in that position cannot be deleted (it owes the flags), so
  there it merges into the producer instead: `and w8, w9, #0xf ;
  ands w8, w8, #0xff` -> `ands w8, w9, #0xf`. The in-place SXT whose
  field an in-place zero-extension keeps is `check_redundant_sext`'s
  dead-sign-extension arm, decided here with that arm's own consumer
  decoders. On 300,000 random encoding pairs the three checks never
  report the same pair. The one intended overlap is
  `check_and_lo32_mov`, which respells an X-form low-32 mask that this
  check deletes when a second mask follows.
* The rewrite deletes the producer, so its destination must be dead
  after the consumer: a consumer that overwrites it proves that on the
  spot, and any other defers through the forward register-liveness
  scan (`defer_dead_mov`). The central side-entry gate drops a pair
  whose consumer is a branch target -- a path entering there sees
  whatever the other predecessor left in the register.
* **Verified against a reference model.** `tools/net11scan.py` carries
  the same classification in Python, checked by its `--selftest`
  against the two-instruction semantics for 556,690 classified pairs.
  The C check was then compared with it on 600,000 random pairs (half
  with in-place producers, for the dead-SXT exclusion): the two agree
  on every pair, and every one of the 146,898 rewrites armlint
  rendered, assembled back with llvm-mc, computes the chain's value
  with the chain's destination and source, `ANDS` staying `ANDS` at
  the same width.
* Corpus (2026-09, 56.8M instructions): **347 findings** -- librustc_driver
  1.97.1 143, a Release clang 24 95, uutils 0.10.0 62, the SpiderMonkey
  JIT under Octane 32, the V8 JIT under Octane 7, dyld 4, libcrypto
  3.6.4 3, ssh 1, go and bash 0 -- and no other check's count moved.
  All use the first two arms: 238 narrowings and 109 merges. The UTF-8
  continuation-byte decode `and w8, w8, #0xff ; and w8, w8, #0x3f` is
  69 of rustc's and 45 of uutils', and `and x16, x12, #0x7f ;
  tst x16, #0x40` (or `#0xff`) 26 and 17 more; 44 of clang's are
  `and x8, xN, #0xffffffff` followed by a mask clearing one bit (bit 2,
  30 or 1), which merges into one W-form `and`; every SpiderMonkey
  finding is a `mov w, w` zero-extension that the next instruction
  narrows (`sxtb`, `and #0xff`, `sxtw`, ...). The census counts 897
  candidates (405 in place): every in-place one that did not become a
  finding has a branch into its consumer -- 113 in clang, 7 in rustc
  -- and the rest failed the liveness proof.

## W-form shift + SXTW foldable into SBFX/SBFIZ

* A 32-bit shift or bitfield op, then `SXTW` of its result:
  * `asr w1, w1, #11 ; sxtw x1, w1` -> `sbfx x1, x1, #11, #21`
  * `lsl w8, w9, #3 ; sxtw x8, w8` -> `sbfiz x8, x9, #3, #29`
  * `sbfx w0, w1, #3, #9 ; sxtw x0, w0` -> `sbfx x0, x1, #3, #9`, and
    the same for `SBFIZ`.
* Why it holds: each producer leaves bit 31 equal to its field's top
  bit or a copy of it. `ASR`, `SBFX` and `SBFIZ` sign-extend the field
  to bit 31; `LSL #k` puts the field's top bit at bit 31. So the
  `SXTW` sign-extends the producer's field to 64 bits, which is what
  the X-form `SBFX` or `SBFIZ` of the same field does. An extraction
  keeps its `immr`; an insertion's field lands at `32 - immr`, which in
  64 bits is `immr + 32`.
* GCC asks for it in two open missed-optimization bugs, PR 118648
  (`a[1] = t >> 11` with `long *a`) and PR 127288 (`*a = *b >> 2`);
  LLVM folds those, but not every shape, below.
* Not this check's:
  * `LSR`, `UBFX`, and a `UBFIZ` whose field stops short of bit 31
    leave bit 31 clear, so the `SXTW` only zero-extends.
  * An `SBFM #0` producer (`SXTB`/`SXTH`/`SBFX #0`) followed by `SXTW` is
    the [AND/extend chain](#andextend-chain-foldable-to-one)'s
    (`sxtb w8, w9 ; sxtw x8, w8` -> `sxtb x8, w9`).
  * An X-form producer's `SXTW` reads its low half, and is not a W
    field extended.
* The `SXTW` need not follow directly. Gaps follow the field folds'
  rule: nothing in between reads or writes the producer's destination,
  writes its source, or branches, and the central side-entry gate
  refuses a branch into the gap. The rewrite deletes the producer, so
  an `SXTW` writing another register defers the producer's destination
  through the forward register-liveness scan.
* It may co-fire with the [extend folds into an extended-register
  operand](#extend-foldable-into-shiftedextended-register-form) and
  [the address folds](#sxtw--register-offset-ldr-foldable-into-the-load)
  when the `SXTW` feeds an `ADD` or an access. Each saves the
  same one instruction.
* Corpus, 2026-12-08 (default flags; `-m aapcs64` in parentheses):
  * Debian 13 on the Pi 5, GCC 14, 219M instructions: 5,344 (5,371).
    4,015 are `LSL`, 1,306 `ASR` and 23 `SBFIZ`. 3,513 have a gap, and
    472 write the `SXTW` to another register. libavcodec 592, libaom
    334, Xvnc 323, libclang-cpp 172, libx264 169.
  * Firefox XUL: 177 (187), 172 of them `LSL` (`lsl w14, w17, #3 ;
    sxtw x14, w14`, an `int` index scaled before widening).
  * librustc_driver 1.97.1: 17 (18), all `LSL`, 12 across a gap.
  * Nothing else changed but one "ADD/SUB immediate chain foldable to
    one" in libavcodec, lost to the shared deferral slots: with this
    check's deferrals removed, it comes back.

## self-op identities (`AND/ORR/EOR/SUB/BIC/ORN/EON Rd, Rs, Rs`)

* `AND Rd, Rs, Rs` and `ORR Rd, Rs, Rs` collapse to `MOV Rd, Rs`
  (identity). `EOR Rd, Rs, Rs`, `SUB Rd, Rs, Rs`, and `BIC Rd, Rs,
  Rs` (= `Rs AND NOT Rs`) collapse to `MOV Rd, XZR` (zero). `ORN
  Rd, Rs, Rs` (= `Rs OR NOT Rs`) and `EON Rd, Rs, Rs` (= `Rs XOR
  NOT Rs`) collapse to `MOV Rd, #-1` / `MOVN Rd, #0` (all-ones).
  Both W- and X-form.
* The flag-setting variants `ANDS Rd, Rs, Rs`, `SUBS Rd, Rs, Rs`,
  and `BICS Rd, Rs, Rs` are deliberately NOT flagged: writing `Rd`
  while setting flags is the user's intent (combined zero-test +
  register copy or register zero).
* `Rd = 31` (result discarded) and `Rn = 31` (`ZR` source, not a
  real self-op) are excluded.
* On uarches with move elimination, `MOV Rd, Rs` is zero-cycle
  while `AND/ORR Rd, Rs, Rs` goes through the ALU. `EOR Rd, Rs, Rs`
  is the canonical x86 zero idiom; the canonical AArch64 form is
  `MOV Rd, XZR`.

## vector self-op identity (`AND/ORR/EOR/SUB/BIC Vd, Vn, Vn`)

* The vector twin of the scalar self-op check above, on the ASIMD
  three-same forms whose two source registers are the same:

  ```
  eor v26.16b, v26.16b, v26.16b  ->  movi v26.2d, #0
  and v0.16b,  v1.16b,  v1.16b   ->  mov  v0.16b, v1.16b
  orr v0.16b,  v0.16b,  v0.16b   ->  delete
  ```

* `EOR`, `BIC` and `SUB` collapse to zero; `AND` and `ORR` give the
  operand back. `ORN` gives all-ones, which needs a different rewrite
  (a `MOVI` with a 0xFF immediate) and does not occur in the corpus, so
  it is decoded and declined rather than mis-reported. `BSL`/`BIT`/`BIF`
  share `EOR`'s U bit, separated by size, but read the destination as a
  third source -- a different shape.
* **One member must never be flagged.** `orr Vd, Vn, Vn` with
  `Rd != Rn` *is* the canonical spelling of the vector `MOV`: the
  assembler emits it for every `mov vd.16b, vn.16b`. Only its in-place
  form, writing a register its own value, is a finding. Counting the
  copies inflated a first pass over this shape from 353 to **2,158**,
  a 6x overcount.
* The `MOVI` rewrite uses a `2D` arrangement whatever the source's was.
  That is right for a `D`-form self-op too: every AArch64 SIMD
  instruction with a 64-bit arrangement zeroes the upper half of its
  destination, so the two are the same value.
* No liveness argument, and no side-entry question. The rewrite is
  1-for-1 into the same destination with the same value; nothing is
  deleted except in the in-place identity case, and no flags, memory
  or FP exceptions are involved. That case is a no-op only at `16B`:
  at `8B` the identity zeroes the upper half like every 64-bit
  arrangement, which deleting it would keep, so it is left alone (it
  is that zeroing's spelling); `tools/rwfuzz fp` found the deletion. A
  branch landing on the instruction is harmless because the semantics
  do not change.
* **What it saves is issue, not size.** `MOVI` with a zero immediate is
  on Neoverse V2's "Zero Latency MOVs" list (SWOG section 4.12, whose
  members "do not utilize the scheduling and execution resources of the
  machine") and on Apple Firestorm's rename-eliminated set. The self-op
  is on neither: V2's tables charge the ASIMD logical group latency 2,
  throughput 4 on the V pipe, the same as a general `MOVI`, and the
  zero form is carved out of that cost while `eor Vn, Vn` is not. Every
  site in the corpus is in place, so the self-op also carries a false
  dependency on the register's own previous value. Neoverse N1's guide
  documents no such elimination at all -- its section 4 has no
  zero-latency list -- so this is "cheaper on newer cores, neutral on
  older", the same shape as
  [the low-32 fold](#low-32-zero-extension-foldable-to-mov-wd-wn).
* Corpus: **353** findings across 28.4M instructions (315 libcrypto, 28
  go, 10 dyld) -- exactly the swept population, because this candidate
  has neither an encodability condition nor a deadness gate to lose
  sites to. 351 are `eor Vd, Vd, Vd` and 2 are in-place `orr`; no
  `sub` or `and` self-op occurs. 315 of the 353 are in one function,
  OpenSSL's `_asm_aescbc_sha1_hmac`, where they zero accumulators four
  at a time inside the stitched AES-CBC + SHA1-HMAC loop.

## ZR-operand ALU spelling (`AND/ORR/EOR/BIC/ORN/EON/ADD/SUB/MUL Rd, Rn, ZR`)

* An ALU instruction whose **Rm** operand is the zero register
  collapses, because one input is a known constant:

  ```
  orr w0, w1, wzr  ->  mov w0, w1        add / sub / eor / bic likewise
  and w0, w1, wzr  ->  mov w0, wzr       mul likewise
  orn w0, w1, wzr  ->  mov w0, #-1
  eon w0, w1, wzr  ->  mvn w0, w1
  ```

* **Rm is the deliberate side, and it is what keeps the alias table
  out.** Every canonical degenerate spelling puts ZR in *Rn*: `mov Rd,
  Rm` is `orr Rd, ZR, Rm`, `neg Rd, Rm` is `sub Rd, ZR, Rm`, `mvn Rd,
  Rm` is `orn Rd, ZR, Rm`. Those are the assembler's own output for
  three of the most common instructions in any binary, and reporting
  them would be nonsense. Requiring `Rm = 31` with `Rn != 31` excludes
  all of them without enumerating a single alias.
* `Rd = 31` is excluded too: that instruction writes nothing and
  belongs to the dead-ZR-destination candidate, which the corpus
  measures at zero.
* The **S-variants are excluded** (`ANDS`/`BICS`/`ADDS`/`SUBS`). Their
  flag write is a second result the rewrite would drop, which is the
  dead-flag candidate's question, not this one. The first version of
  the ADD/SUB mask left the S bit free and reported three `adds` in go,
  taking the corpus figure to 95 against a swept 90 -- the discrepancy
  is what found the bug.
* Only the unshifted forms are matched. A shifted ZR is still zero, so
  `orr w0, w1, wzr, lsl #3` would fold identically; admitting it would
  make the reported figure diverge from the swept population for no
  new shape. Recorded rather than done.
* No liveness argument and no side entry, like the two self-op checks:
  1-for-1 into the same destination with the same value, no flags, no
  memory.
* Corpus: **90** findings across 28.4M instructions, every one in
  librustc_driver -- exactly the swept population. By operation: 67
  `orr`, 14 `and`, 7 `add`, 2 `sub`. No `mul`, `bic`, `orn` or `eon`
  site occurs, so four of the nine decoded members are carried on the
  strength of the encoding rather than of the corpus.

## adjacent LDR/STR foldable into LDP/STP

* Two `LDR Wt, [Rn, #imm]` (or X-form) to consecutive offsets fold
  into a single `LDP Wt1, Wt2, [Rn, #imm7*4]`. Analogous for stores ->
  `STP`. Both W- and X-form supported, and the SIMD&FP S/D/Q sizes
  (scales 4/8/16) coalesce the same way into their own `LDP`/`STP`
  forms -- the FP B and H sizes have no pair encoding and are not
  flagged. Load+load and store+store only; no mixing of direction,
  size, or register file.
* Why it helps: one paired access replaces two single ones -- halving
  the load/store instruction count (decode/issue slots, code size) and,
  on most cores, the number of memory micro-ops. This is the inverse of
  the LDP-with-writeback caveat noted for the post-index fold: the plain
  pair forms are a win, whereas pairing *with* writeback can cost extra
  micro-ops on Apple cores.
* Both spellings of the addressing mode are decoded: the
  unsigned-offset form (`LDR`, imm12 scaled by the access size) and
  the unscaled one (`LDUR`, a signed 9-bit byte count). Assemblers
  choose per instruction -- JSC's arm64 MacroAssembler, for one, emits
  `LDUR` for every displacement under 256 -- so a single run of
  accesses routinely comes out as a mix, and matching only the scaled
  form misses both the all-unscaled runs and the mixed pairs. Offsets
  are therefore normalized to signed bytes before comparison, and a
  pair fires whichever way each half is spelled.
* Because the unscaled form can express displacements the pair form
  cannot, the imm7 test is explicit rather than implied by the
  encoding: the lower of the two byte offsets must divide evenly by
  the transfer size and lie within -64..63 of them. The alignment half
  of that is what the scaled imm12 used to guarantee for free, and it
  is what keeps the rewrite off addresses where `LDP`/`STP` has
  implementation-defined behaviour on AArch64 (some cores fault even
  where a single `LDR`/`STR` works under `SCTLR_EL1.A = 0`).
* Pre- and post-indexed accesses are not paired here: they write back
  to the base, so they are not interchangeable with a plain pair. Two
  of them in a row that move the base by their own width -- a pop or
  a push -- are the [writeback pair
  fold](#adjacent-writeback-ldrstr-foldable-into-a-writeback-ldpstp)'s.
* **Apple cores do not forward to or from a pair.** A store is normally
  forwarded straight to a load that reads it before the store reaches
  the cache. Daniel Lemire measured an M2 failing to do that for a pair
  load in 2024: two STRs read back by one LDP ran 2.35x slower than by
  two LDRs (1.6 against 0.68 ms a loop), where Graviton 3 ran the pair
  faster. SpiderMonkey stopped using LDP/STP in its push and pop on
  Darwin because forwarding "to/from LDP/STP instructions doesn't seem
  to work on some Apple Silicons" (Firefox Bug 2073458, September
  2026). So the fold is sound everywhere but can cost time on Apple
  silicon where the pair's slots are in flight, and a finding says so
  when it can see that:
  an LDP whose slots the youngest store before it wrote, or an STP
  whose slots the first access after it reads, when that neighbour
  moves a single register (a pair there forwards no better unfolded),
  through the same base register with nothing writing it in between,
  no branch target or control transfer crossed, and within sixteen
  instructions. The finding appends, for example, `(Apple cores: the
  store 1 instruction earlier would not forward to the pair)`; its name
  and count do not change.
  * A store through another base register is not traced, even where
    it aliases. SpiderMonkey's Baseline pushes an operand through its
    stack pointer x20 and reads both operands back through x29, 1.13M
    times in the JetStream 3 dump, and those findings carry no note.
    So the note is a lower bound: on Apple targets, check any pair
    near stores to the same memory.
  * Corpus (166.2M instructions): 31,366 of about 1.88M pair findings
    carry it. JavaScriptCore has 28,730, 23,564 of them reverse-order
    LDPs that read back a frame slot a `stur` wrote the instruction
    before (Baseline's `stur x0, [x29, #-0x50] ; ldur x1, [x29,
    #-0x48] ; ldur x0, [x29, #-0x50]`). SpiderMonkey has 2,634 and LLVM
    output 2, each of those two a volatile stack slot (dyld's
    `mach_continuous_time`, OpenSSL's `DH_compute_key`); V8 and go have
    none. The scan runs only when a pair finding is emitted and costs no
    measurable time.
* Constraints checked: same base register `Rn`; same access size
  (both W, both X, or the same S/D/Q); same direction (load/load or
  store/store); consecutive offsets (`imm12_2 = imm12_1 + 1` in
  scaled units); `Rt1 != Rt2` for LOADS only -- `LDP`/`LDPSW` with
  `Rt1 == Rt2` is CONSTRAINED UNPREDICTABLE, but stores have no such
  restriction, so a repeated source pairs fine
  (`str x5, [sp] ; str x5, [sp, #8]` -> `stp x5, x5, [sp]`); for
  integer loads, the first instruction's
  `Rt != Rn` (else the first load clobbers the base before the
  second load reads it) -- a SIMD&FP `Rt` can never alias the
  integer base, so that guard does not apply to FP pairs. The LOWER
  of the two byte offsets must also be a multiple of the transfer size
  and fit LDP's signed 7-bit imm7 in units of it.
* Reverse-order pairs (`ldr Rt2, [Rn, #imm+1] ; ldr Rt1, [Rn,
  #imm]` -- higher offset first) are also coalesced, into a
  `ldp Rt1, Rt2, [Rn, #imm]` with the Rt operands ordered by
  ascending address. The load-aliasing concern is about source
  order, not address order, so the constraint is on the FIRST
  instruction in source order regardless of which offset it
  targets.
* Four consecutive LDR/STRs fold into TWO non-overlapping
  LDP/STPs (after firing, the state resets so the second LDR
  isn't also used as the first of a new pair).
* Atomicity caveat: a single LDP is NOT atomic across its two
  halves (AArch64 doesn't guarantee single-copy atomicity for
  pairs), but neither are two separate LDRs. So the rewrite
  doesn't change ordering or atomicity guarantees -- acquire /
  release variants use different opcodes.
* Adjacent `LDRSW Xt, [Rn, #imm]` pairs (`LDURSW` included) fold
  analogously into a single `LDPSW Xt1, Xt2, [Rn, #imm7*4]`. Same
  constraints (same base, consecutive offsets, distinct Rts, first
  `Rt != Rn`, lower offset within a 4-byte-scaled imm7), with the
  added requirement that
  the kind matches: a pending `LDR` does not pair with an `LDRSW`
  (different opcode, different sign-extension semantics). LDPSW is
  always 64-bit destination, load-only, 4-byte transfer.

## adjacent writeback LDR/STR foldable into a writeback LDP/STP

* A pop or a push one register at a time, where `s` is the width each
  access transfers:
  * `ldr a, [n], #s ; ldr b, [n], #s` -> `ldp a, b, [n], #2s`,
    reported as "adjacent writeback LDRs foldable into a writeback
    LDP";
  * `str a, [n, #-s]! ; str b, [n, #-s]!` -> `stp b, a, [n, #-2s]!`,
    reported as "adjacent writeback STRs foldable into a writeback
    STP";
  * and the same for loads pre-indexed down, stores post-indexed up,
    and `LDRSW` pairs, reported as "adjacent writeback LDRSWs foldable
    into a writeback LDPSW".
* Why the forms match:
  * The post-indexed pair accesses `n` and then `n+s` and leaves `n+2s`,
    which is what the post-indexed `LDP`/`STP` does.
  * The pre-indexed pair moves `n` to `n-s`, accesses it, then moves to
    `n-2s` and accesses that. That is the pre-indexed pair at `#-2s`,
    with the second access's register first, because it sits at the
    lower address.
  * Post-indexed down and pre-indexed up have no single pair: the
    pair's writeback and its first slot would differ.
* Why it helps: one instruction instead of two, and one base update
  instead of two on cores that crack a writeback access into an access
  and an add.
* Constraints checked:
  * The kinds pair as the [plain pair
    fold](#adjacent-ldrstr-foldable-into-ldpstp)'s do: W, X, `LDRSW`
    into `LDPSW`, and the S, D and Q registers, the same kind, base and
    direction both times. A step of two registers leaves a gap between
    the slots and does not pair.
  * A load pair needs two different registers: `LDP` with
    `Rt1 == Rt2` is CONSTRAINED UNPREDICTABLE.
  * An integer data register equal to the base is UNPREDICTABLE under
    writeback already, so such an access never opens or closes a pair.
    `str xzr, [sp, #-8]!` is fine: 31 is ZR as the data register and SP
    as the base. The pair's step, two registers, always fits imm7.
  * The two accesses are adjacent. Three pops make one pair and four
    make two, as in the plain fold. A branch onto the second access
    reaches it alone, and the side-entry gate refuses the finding.
* The Apple forwarding note of the plain pair fold applies here too:
  the finding says so when the youngest store before a pop wrote one of
  its slots, or the first access after a push reads one, through the
  same base and with no branch target crossed.
  * SpiderMonkey's Darwin `pushRegs`/`popRegs` avoid the pair on
    purpose (Firefox Bug 2073458), and with a different shape: an
    offset access and one writeback access for the whole block
    (`ldr x1, [x20, #8] ; ldr x0, [x20], #16`), which this fold does
    not match.
  * The pops it does flag come from VIXL's single-register `Pop`
    (`ldr dst, [sp], #8`) called once per register.
  * On Apple targets the note marks only the pops whose slot armlint
    can see in flight, so it is a lower bound. Baseline's `str x16,
    [x20, #-8]! ; ldr x19, [x20], #8 ; ldr x2, [x20], #8` carries no
    note where a `cbnz` lands on the first pop, because the scan does
    not look back past a branch target.
* Corpus, 2026-12-07:
  * SpiderMonkey's JIT under Octane (3.6M instructions, the hooked
    js shell on macOS): 7,375, all through its pseudo stack pointer
    x20. Of these, 7,076 are pops:
    * the frame epilogue's `x29`/`x30`, 4,079, and RegExp's
      `x30`/`x29`, 201;
    * Baseline's `x19`/`x2`, 2,677;
    * other register pairs, 119.
  * The other 299 are trampoline pushes of `x30` and `x29`. Two carry
    the Apple note.
  * Another 2,014 adjacent pops are refused as side entries. About
    1,750 of them pop `x1` and `x30` after a call, where a branch skips
    the push of `x1`, the call and the pop of `x1` and lands on the pop
    of `x30` (a GC post-barrier's fast path, in the case traced).
  * librustc_driver and Firefox's XUL: none.
  * Raspberry Pi OS (Debian 13, GCC 14, 219M instructions): 335 in
    seven files:
    * hand-written vector kernels loading Q registers two at a time
      (`ldr q2, [x0], #16 ; ldr q3, [x0], #16`): onnxruntime 166,
      XNNPACK 100, libcrypto 45;
    * GCC's unrolled store loop in Qt's `QImage::fill` (`str x0, [x2],
      #8` twice), 19 across Qt 5 and 6;
    * libswscale 4, Boost.Log 1.

## adjacent zero stores foldable into STR xzr

* Two consecutive W-form stores of the zero register --
  `STR WZR, [Rn, #imm12*4] ; STR WZR, [Rn, #(imm12+1)*4]` -- write the
  same eight bytes as a single `STR XZR`. This is a refinement of the
  LDP/STP coalescer above: rather than the `STP WZR, WZR` a generic
  pair fold would emit, both sources being the zero register let one
  wider store replace the pair outright.
* Why it helps: a single 8-byte store replaces two 4-byte stores --
  one fewer instruction (decode/issue slot, code size) and one fewer
  store micro-op.
* When the combined 8-byte offset is a non-negative multiple of 8 the
  rewrite is the scaled `STR XZR, [Rn, #off]`; an odd 4-byte slot
  (`off % 8 == 4`) is not encodable in the scaled form and is reported
  as the unscaled `STUR XZR, [Rn, #off]`. The source offsets are bounded
  by the coalescer's imm7 gate (lower imm12 <= 63), so the byte offset
  is in [0, 252] -- in range for whichever form applies.
* Only the W-form collapses. Two X-form zero stores span sixteen bytes,
  which has no single-GPR-store equivalent (`STP XZR, XZR` is already
  the canonical 16-byte zero store); they are left to the ordinary pair
  logic. Reverse order (higher offset first) folds the same way.
* A mixed pair, where only one source is the zero register, is not a
  candidate for the single store and coalesces into an ordinary `STP`
  -- now with the zero operand correctly rendered as `wzr` rather than
  the non-assemblable `w31`.

## STP wzr, wzr foldable into STR xzr

* A standalone `STP WZR, WZR, [Rn, #imm7*4]` (W-form, signed offset, no
  writeback) zeroes eight contiguous bytes -- exactly what a single
  `STR XZR` does -- but as a store-pair operation. Replacing it with the
  single store drops a micro-op on cores that crack the pair, with no
  change in architectural effect.
* Like the two-store consolidation above, the rewrite is the scaled
  `STR XZR` when the byte offset is a non-negative multiple of 8 and the
  unscaled `STUR XZR` otherwise (an odd 4-byte slot or a negative
  offset). The W-form imm7 yields byte offsets in [-256, 252], all in
  range for whichever form applies.
* Only the 32-bit pair collapses. `STP XZR, XZR` zeroes sixteen bytes
  and has no single-GPR-store form; it is the canonical 16-byte zero
  store and is left alone.
* Soundness: the match is by encoding, requiring `opc = 00` (W-form),
  the signed-offset addressing mode (no writeback), and `L = 0` (store),
  with both transfer registers = 31. Pre- and post-indexed writeback
  forms additionally update `Rn`, so they are NOT equivalent to a plain
  `STR` and are excluded by the addressing-mode bits; `STNP`
  (non-temporal) and the load (`LDP`) likewise do not match.

## BFXIL and BFI bitfield-insert synthesis

* The "clear a field, isolate the same field from a source, OR the two
  together" idiom collapses to a single bitfield-insert. With the field
  at the low end it is `BFXIL`; at an arbitrary position `lsb` it is
  `BFI`:
  * `AND Rd, Rd, #~mask ; AND Rt, Rs, #mask ; ORR Rd, Rd, Rt`
    -> `BFXIL Rd, Rs, #0, #w` (with `mask = (1<<w)-1`)
  * `AND Rd, Rd, #~(mask<<lsb) ; UBFIZ Rt, Rs, #lsb, #w ; ORR Rd, Rd, Rt`
    -> `BFI Rd, Rs, #lsb, #w`
  The clear and isolate may appear in either order, and the ORR's
  second-and-third operands in either order. Both W- and X-form. The
  check detects the 3-instruction window with strict adjacency.
* The clear is an in-place AND (`Rd == Rn`) whose mask, reconstructed to
  its concrete value, zeros a single contiguous run of `w` bits at
  position `lsb`; rotated or split masks have no single-field form and
  are rejected. The isolate is either a low-mask `AND Rt, Rs, #mask`
  (`lsb == 0`) or a `UBFIZ Rt, Rs, #lsb, #w` (`lsb > 0`); when the field
  reaches the top of the register the UBFIZ encodes identically to `LSL`
  and is matched the same way. The ORR is logical-shifted-register with
  LSL #0.
* Clear and isolate are told apart by whether the AND writes in place: a
  clear is always `AND Rd, Rd, ...`, while a sound isolate writes a
  separate temp. This matters because an in-place low-mask AND -- e.g.
  one clearing a field that reaches the top bit -- matches both shapes;
  `Rd == Rn` fixes the role.
* Aliasing constraints needed for the rewrite to be semantically
  equivalent: `Rt != clear.Rd` (else the isolate clobbers the cleared
  register in place), `Rt != Rs` (else the isolate modifies the source --
  the insert leaves `Rs` unchanged), and `Rs != clear.Rd` (the
  degenerate case where `Rs` is the just-cleared register yields the
  wrong result -- the original sequence zeros the field, but `BFI Rd, Rd,
  ...` would re-read it).
* Useful for hand-written assembly and legacy object code.

## BFI and BFXIL synthesis from AND + shifted ORR

* The two-instruction insert whose field reaches the top of the
  register. Merging a source through a shifted ORR truncates it, so
  no isolate is needed and the whole idiom is the in-place clear
  plus the merge:
  * `AND Rd, Rd, #((1<<k)-1) ; ORR Rd, Rd, Rm, LSL #k`
    -> `BFI Rd, Rm, #k, #(W-k)`
  * `AND Rd, Rd, #~((1<<(W-k))-1) ; ORR Rd, Rd, Rm, LSR #k`
    -> `BFXIL Rd, Rm, #k, #(W-k)`
  Both W- and X-form, strict adjacency. Reported as "BFI synthesis
  via AND-ORR" and "BFXIL synthesis via AND-ORR".
* The canonical instance is UTF-8 decoding, `(acc << 6) | (byte &
  0x3f)`: `and w8, w8, #0x3f ; orr w8, w8, w10, lsl #6` ->
  `bfi w8, w10, #6, #26`. LLVM emits the `bfi` for that expression
  in isolation but not inside the decoder loops -- libxul carries a
  3-bit `bfi` on the very next line of one of them -- and both
  Rust's `core::str::next_code_point` and Gecko's decoder ship the
  pair. **2026-09 sweep:** the check reports **620** in
  librustc_driver (rustc 1.97.1), **758** in Firefox 155's
  linux-aarch64 `libxul.so` and **352** in uutils coreutils, a shift
  of 6 being nearly all of it and the BFXIL twin a handful (2 and 1),
  with no other check's count moving. The pairscan prediction made
  before the check was written -- 430 + 4 X-form, 662 + 16 + 1 BFXIL,
  307 + 2 BFXIL -- was exact for every site whose registers pairscan
  spells as a plain `w`/`x`, and the surplus (186, 79, 43) is
  entirely sites on x16/x17/x19/x20/x29/x30, which its normalization
  names `ip0`/`ip1`/`tr`/`mr`/`fp`/`lr` and the substring that made
  the prediction did not cover. A prediction is exact only for the
  population it was actually counting.
* Soundness: `ORR ... LSL #k` writes bits `[W-1, k]` with
  `Rm[W-1-k, 0]` and leaves `[k-1, 0]` alone; BFI writes exactly the
  same bits from the same source and preserves the rest. The AND
  must therefore clear *exactly* `[W-1, k]`: a narrower mask (`#0x1f`
  under `LSL #6`) clears a bit the insert would keep, and a wider
  one (`#0x7f`) keeps a bit the ORR merges into, so only the mask
  equal to the complement of the overwritten range folds. The LSR
  twin is the mirror image. Both instructions must write `Rd` in
  place -- an AND into a separate register would need `Rd` to hold
  its source first, and an ORR into a separate register leaves the
  masked value live in `Rd` -- and `Rm` must be neither `Rd` (the
  ORR would read the masked value, which BFI does not) nor `ZR`
  (nothing is merged). ASR and ROR shifts bring in bits no insert
  expresses; `LSL #0` is the plain combine of the three-instruction
  check above. ANDS is excluded, since the rewrite would lose its
  flags. The ORR overwrites the masked value on the spot, so no
  register is dropped and nothing defers; a branch onto the ORR is
  refused by the side-entry gate. The rewrite was checked against
  the two-instruction form on 2M random inputs before the check was
  written.
* Why it helps: one fewer instruction and one fewer uop. The AND
  feeding the ORR was already a two-cycle chain, so the insert's
  latency is never worse.

## Zeroing MOVI then vector compare foldable to compare-with-zero

* The AArch64 SIMD compares have a register form (`CMEQ`/`CMGE`/`CMGT Vd,
  Vn, Vm`, and the FP `FCMEQ`/`FCMGE`/`FCMGT`) and a compare-against-zero
  form (`CMEQ`/`CMGE`/`CMGT`/`CMLE`/`CMLT Vd, Vn, #0`, FP `... #0.0`). A
  `MOVI Vz, #0` that materializes an all-zero vector, immediately consumed
  by a register compare against `Vz`, is the zero form spelled in two
  instructions.
* The fold drops the `MOVI` and rewrites the compare to the `#0` form:
  * `movi v16.4s, #0 ; cmeq v16.4s, v16.4s, v0.4s` ->
    `cmeq v16.4s, v0.4s, #0`.
  * `CMEQ`/`FCMEQ` are symmetric, so the zero may sit in either source.
    The ordered compares are not: a zero *left* operand flips the sense,
    because `0 >= X` is `X <= 0` and `0 > X` is `X < 0`. So `cmge Vd, Vz,
    X` becomes `cmle Vd, X, #0` and `cmgt Vd, Vz, X` becomes `cmlt Vd, X,
    #0` (likewise `fcmle`/`fcmlt`); a zero *right* operand keeps the
    mnemonic (`cmge`/`cmgt`/`fcmge`/`fcmgt ..., #0`).
* Soundness: the `MOVI` is deleted, so the zero must be dead
  afterwards. A compare that overwrites the zero register (`Vd == Vz`)
  proves that on the spot -- the common compiler output, a throwaway
  zero temp that the compare reuses as its destination. A compare that
  writes a *different* register (`movi v0.2d, #0 ; fcmgt v31.4s,
  v0.4s, v1.4s`) defers through the forward vector-register liveness
  scan and reports once the zero is overwritten before any read. That
  scan takes a written vector operand as read too unless the writer is
  on its list of full overwrites, because vector writers that keep
  part of the register are everywhere (accumulators, lane inserts,
  bitwise selects, the ORR/BIC immediates, the narrowing `*2` forms).
  The list is the scalar FP classes, the SIMD&FP loads, and four
  vector forms: `MOVI`/`MVNI` and the vector `FMOV` immediate, `DUP`,
  the vector `ORR` (`MOV`), and `SSHLL`/`USHLL`. An immediate move's
  access is read off its encoding, since Capstone 5 marks the
  destination of `MVNI` and of the vector `FMOV` as read.
* **Corpus, 2026-12-02**, the deferred tier: SpiderMonkey's wasm code
  for JetStream 3 gains **484** (483 -> 967), its SIMD code zeroing
  a scratch register in front of each compare. Nothing changes in
  its Ion and Baseline code, the code V8 ran for JetStream 3, clang,
  librustc_driver or Firefox's libxul.
* **Corpus, 2026-12-02**, the four vector forms: of that code's 1,595
  deferrals 484 proved, 842 stopped at a write the scan did not list
  (`movi` 579, `dup vN.4s, wN` 116, `mov vN.16b, vM.16b` 83, `sshll`
  64), 183 ran out the window, 65 met a branch and 21 a read. With
  the four listed every one of the 842 proves: 967 -> **1,809**. No
  other corpus has more than one such deferral, and no other count
  moves. Verified by `test_vreg_overwrite_forms`, the fixture's cases
  9 and N0, and `tools/rwfuzz`'s fp shape 5, whose tail now ends the
  zero with each listed form and with four that keep part of it; a
  mutant that takes the ORR/BIC immediates as overwrites fails it, as
  does one that takes every AdvSIMD write.
* The producer's arrangement is irrelevant: any zeroing `MOVI` clears all
  128 bits (a 64-bit form zeros the upper half too), so `movi v3.8b, #0`
  feeds a `.16b` compare as well as a matching `.4s` zero does. Only a
  `MOVI` (including `MOVI Vd.2D`) with an all-zero immediate qualifies;
  `MVNI`, a non-zero immediate, and the MSL ones-filling `cmode`s yield
  non-zero vectors and are excluded.
* Not matched: the unsigned compares (`CMHI`/`CMHS`) and the bitwise
  `CMTST` have no direct compare-with-`#0` equivalent (e.g. `CMHI Vd, X,
  Z` is `X != 0`, which the `#0` forms cannot express), and the absolute
  FP compares (`FACGE`/`FACGT`) and the half-precision compares are
  likewise left alone.
* Saves an instruction and frees a register: the zero vector no longer
  needs to be materialized or to occupy a register.

## CSEL same-operand identity (`CSEL Rd, Rn, Rn, cond`)

* When the CSEL's `Rn == Rm`, both branches produce `Rn`, so the
  cond is irrelevant and the instruction is equivalent to `MOV Rd,
  Rn`. The CSEL also reads NZCV for no reason. Both W- and X-form.
* Only `CSEL` (op2 = 00) is flagged. The other members of the
  conditional-select family -- `CSINC`, `CSINV`, `CSNEG` -- have
  different "else" branches (Rn+1, ~Rn, -Rn) and are NOT identities
  when `Rn == Rm`. The decoder enforces `(op & 0x7FE00C00) ==
  0x1A800000`, which fixes op2 = 00.
* `Rn = Rm = 31` (`csel Rd, zr, zr, cond`) is a constant zero that
  still reads NZCV, and is reported with the rewrite `mov Rd, #0` --
  the MOVZ spelling Apple's cores eliminate at rename, not the ORR
  `mov Rd, zr`. LLVM emits it for an if-converted diamond whose two
  arms both became zero, beside sibling selects off the same compare
  (`cset w27, lo ; csel w19, wzr, wzr, lo ; csinc x21, x8, xzr, hs`):
  rustc 46, clang 43, uutils 2, bash 2 (2026-10-06). The .NET 10
  `IsDefaultValue` code (`fcmp d0, d0 ; csel w0, wzr, wzr, eq`) was
  the prompt.
* `Rd = 31` (result discarded) is excluded: that instruction is dead
  outright, and respelling a dead instruction is not the advice.

## FCSEL same-operand identity (`FCSEL Vd, Vn, Vn, cond`)

* The FP mirror of the check above: `FCSEL` is a pure bit-pattern
  select -- no arithmetic, no NaN processing -- so `Vn == Vm` makes
  the condition irrelevant and the instruction a register copy,
  `fmov Vd, Vn`. Both `FCSEL` and `FMOV (register)` zero the vector
  register above the written lane, so the rewrite is exact for the
  full 128 bits; the pointless NZCV read disappears too, freeing the
  select from its flags dependency.
* Single and double precision only; half precision (FEAT_FP16) is
  not matched, consistent with the other FP checks. FP registers
  have no ZR/SP encoding, so no operand exclusions apply -- even the
  fully self-referential `fcsel d0, d0, d0, cc` folds (to
  `fmov d0, d0`, which is not a no-op: both spellings rewrite the
  lane and zero above it).

## ADD/SUB #0 is redundant

* The non-flag-setting `ADD Rd, Rn, #0` or `SUB Rd, Rn, #0` is a no-op
  when `Rd == Rn` and is equivalent to `MOV Rd, Rn` when `Rd != Rn`.
  At W width the in-place form still zeroes bits 63:32, so it is a
  no-op only where the known-bits engine has them zero already;
  `tools/rwfuzz all` ran the deletion of `add w6, w6, #0` from an `x6`
  with its top half set. The explicit `ADD #0` shows up occasionally
  in real code, notably as a way to set up a function argument from a
  callee-saved register.
* The `ADDS`/`SUBS` flag-setting variants are not flagged: writing
  `Rd` and setting `Z = (Rn == 0)` may both be wanted. The SP
  encoding (`Rd = 31` or `Rn = 31`) is also excluded because that's
  the canonical `MOV (to/from SP)` alias and the only way to spell
  `MOV X0, SP` / `MOV SP, X0`.
* The `Rd == Rn` case is further suppressed when immediately
  preceded by `ADR`/`ADRP` with the same `Rd`: that's a
  page-relative addressing pair (`adrp x8, page ; add x8, x8,
  #pageoff`) where the linker happened to resolve `pageoff` to 0.
  Removing the `ADD` requires re-linking, not an assembler rewrite,
  so it's not actionable.

## ADD/SUB immediate chain foldable to one

* Two adjacent non-flag-setting `ADD`/`SUB` immediates adjusting the
  same register are one instruction's worth of arithmetic:
  * `add x11, sp, #0x130 ; add x11, x11, #0x81` -> `add x11, sp, #0x1b1`
  * `sub x8, x29, #0x100 ; add x8, x8, #0x30` -> `sub x8, x29, #0xd0`
  ("ADD/SUB immediate chain foldable to one"). The kinds mix freely:
  each instruction contributes a signed amount, and the fold renders
  whichever of `ADD`/`SUB` carries the sum -- or `MOV` when the two
  cancel exactly.
* **The sum must encode.** `ADD`/`SUB` immediate is a 12-bit unsigned
  field, optionally shifted left by 12; the two ranges do not overlap
  above 4095, since the shifted form reaches only multiples of 4096.
  That single gate is also what keeps the compiler's own split of a
  wide constant unflagged, with no special case for it: `add x8, x8,
  #0x1, lsl #12 ; add x8, x8, #0x20` sums to 0x1020, which is neither
  an imm12 nor a multiple of 4096, so the already-minimal pair fails
  the test.
* **Widths must agree.** A W-form producer zero-extends its 32-bit sum
  into the full register before an X-form consumer reads it, which
  64-bit arithmetic on the original source does not reproduce.
* **Both instructions must be non-flag-setting.** An `ADDS`/`SUBS`
  producer cannot be deleted without losing its NZCV write. An
  `ADDS`/`SUBS` *consumer* is excluded for a subtler reason: the
  folded instruction computes the same result but not the same flags,
  because C and V depend on the intermediate the fold erases. With
  `x9 = -1`, `add x8, x9, #1 ; adds x0, x8, #1` leaves C = 0 where
  `adds x0, x9, #2` leaves C = 1.
* Soundness otherwise: the rewrite deletes the producer, so its
  destination must be dead afterward. A consumer writing that same
  register kills it structurally and emits on the spot -- the dominant
  shape; a fresh destination defers through the forward
  register-liveness scan. A producer whose destination is SP (`Rd` =
  31 in this encoding) never opens: the stack pointer is never dead,
  because an asynchronous signal delivered between the two
  instructions observes the intermediate value. A zero adjustment on
  either side is not a chain but a redundant instruction, left to
  [`ADD/SUB #0 is redundant`](#addsub-0-is-redundant) so no window is
  reported twice.
* **The two adjustments need not be adjacent.** The fold is about the
  two constants, not about the instructions being neighbours, so the
  scan runs a bounded window rather than a single slot. It gives up on
  whichever comes first: a read of the intermediate (the producer must
  stay for that use, so nothing is saved), an overwrite of it (there is
  no chain left to close), a control transfer, or the window expiring.
* The window watches the producer's **source** as well, which no
  adjacency-based fold has to. The rewritten instruction reads it at
  the consumer's position rather than at the producer, so anything
  moving it in between makes the folded constant come off the wrong
  base. When the source is SP the register-liveness scan cannot help --
  `arm64_gpr_num` maps SP to -1 -- so the encodings that write it are
  matched directly, the same recovery the multi-use ADD fold makes.
  Any other source is watched through `insn_writes_reg`, which errs
  toward a write (`insn_gpr_write_mask`): it once asked the access
  model the deadness proofs use, which errs the other way and misses
  the writes Capstone 5 leaves unflagged, and `tools/rwfuzz arith` ran
  the fold past an `ldadd x2, x7, [x28]` that wrote the source (a
  post-index base was missed the same way). The fix reaches every
  fact the four callers keep: this window, the multi-use ADD's
  source, the S-variant fold's gap and the CSET recompare's temp.
* `insn_count` spans producer through consumer rather than a fixed 2,
  so the central side-entry gate covers the gap exactly: a branch
  landing between them reaches the second adjustment on a path that
  never made the first.
* One tracked chain at a time. An unrelated ADD/SUB immediate inside
  the gap replaces the pending one, so a chain straddling another is a
  false negative, never a wrong finding.
* The gap is worth **+771** findings on the corpus (26,893 -> 27,664),
  770 of them in librustc_driver. The swept candidate population --
  two adjustments on the same register with the intermediate untouched
  across the gap and no control transfer between -- is 6,039, so about
  one in eight survives the deadness proof and the side-entry gate.
* **Where the shape comes from.** Two unrelated behaviours produce it
  in roughly equal measure: LLVM's instruction selection and the
  linker's GOT relaxation. Classifying the findings by what feeds the
  opening instruction: of librustc_driver's 27,595, 14,074 (51.0%)
  are global-address arithmetic, where the open is the `add` of an
  `adrp`/`add` page pair; 13,096 (47.5%) are stack-address
  arithmetic, where the open is `sp`- or frame-pointer-relative; 425
  (1.5%) are neither. clang-24's 37,258 split 14,379 / 21,675 /
  1,204.
* **The stack half is instruction selection.** A bare `ISD::FrameIndex`
  is selected to `ADDXri <FI>, 0` with a hardcoded zero immediate (the
  `ISD::FrameIndex` case in `AArch64DAGToDAGISel::Select`), so an
  interior pointer into an alloca that escapes becomes two
  instructions before frame layout is even considered:

      %0:gpr64sp = ADDXri %stack.0.a, 0, 0
      %1:gpr64sp = nuw ADDXri killed %0, 8, 0

  which resolves to `add x8, sp, #0x320 ; add x8, x8, #0x8`. The
  offset was never expensive: `rewriteAArch64FrameIndex()` already
  adds whatever immediate an `ADDXri` carries to the resolved frame
  offset, so selection could have put the constant there and simply
  did not. Memory operands escape the shape because
  `SelectAddrModeIndexed` folds `FrameIndex + offset` into the
  addressing mode -- the same address used by a load is one
  `ldr x0, [sp, #0x328]` -- which is why the shape marks *escaping*
  interior pointers specifically. Nothing downstream repairs it:
  `LocalStackSlotAllocation` leaves the pair untouched, and
  `AArch64MIPeepholeOpt` coalesces `ADDXrr` but not `ADDXri` chains.
* **The global half is the linker's GOT relaxation.** 13,990 of
  librustc_driver's 14,074 global chains, and 14,253 of clang-24's
  14,379, are one shape: a C++ vtable's address point, the vtable
  symbol `__ZTV...` plus 16, stored into a new object. The compiler
  reaches a vtable that another translation unit defines through the
  GOT, since it might live in another image:

      adrp x8, __ZTV1A@GOTPAGE
      ldr  x8, [x8, __ZTV1A@GOTPAGEOFF]
      add  x8, x8, #16

  When the vtable turns out to be in the same image, the linker
  rewrites the GOT load into `add x8, x8, #pageoff` and leaves the
  `add #16` behind. Two translation units built by Xcode's clang and
  linked into a dylib by ld-27037.1 reproduce it exactly: `adrp x8,
  0x4000 <__ZTV1A> ; add x8, x8, #0x0 ; add x8, x8, #0x10`. This
  section used to blame `performGlobalAddressCombine`, which folds a
  constant offset into a symbol's relocation addend
  (`sym@PAGEOFF+16`) and declines when the offset runs past the
  object's size. It never sees these offsets: the 16 applies after
  the load. Of the other 210 global chains, the 185 whose target is a
  named object stay inside it, so the size decline could cover at
  most the remaining 25. Folding the address point is the linker's
  to do. LLVM marks the ADRP and the GOT load with an AdrpLdrGot
  optimization hint, but no hint covers the ADD after them, and
  ld-27037.1 applies none of the hints anyway (see the ADR/ADRP note
  under [value numbering](#value-already-in-its-register-local-value-numbering)).
* **The two halves are not equally actionable.** The stack half is a
  plain missed optimization -- the constant is available at selection
  and the frame-index rewrite already accepts it. Folding it there
  removes 3,893 of 3,893 chains from the 25 largest translation units
  of an LLVM+clang build, and 0.35% of all instructions emitted, with
  no translation unit getting larger. That corpus is all stack family:
  measured on unlinked objects, where `add xN, xN, @PAGEOFF` still
  carries a zero immediate awaiting relocation, so the open half of a
  global chain does not yet exist. The global half is a *relink*-level
  observation, for the same reason as the `adrp`+`add` note under
  [`ADD/SUB #0 is redundant`](#addsub-0-is-redundant): armlint reads
  the linked image, where the GOT load is already an ADD and it can
  check that `pageoff + 16` still encodes, but the compiler, which
  cannot know the vtable will be in the same image, has to emit the
  load. Both halves are sound rewrites of the binary in hand, which is
  what the check reports.
* **The rate is C++, not Rust.** The check reports 27,595 findings in
  `librustc_driver` (26.0M instructions) and 37,258 in clang-24
  (21.9M), against 46 in dyld, 11 in go, 11 in libcrypto, 5 in ssh and
  1 in bash. But librustc_driver links LLVM in statically, compiled
  from C++ by Xcode's clang, and by the containing function's symbol
  that part of it -- 12.5M instructions not in a Rust-mangled
  function -- holds 25,786 of the findings, 2,071 per million
  instructions. The 13.5M instructions in Rust functions hold 1,809,
  134 per million, and clang-24, all C++, runs at 1,703. So what the
  check measures here is large C++ frames and C++ vtables; the Rust
  rate sits between dyld's 272 per million and ssh's 44. In the stack
  half the second immediate is a field offset; in the global half it
  is 16, the address point.
* Verification: `tools/shapescan.py` independently identifies 46,115
  candidate chains in `librustc_driver`; armlint reports a strict
  subset of them, with no finding outside that set, the remainder
  suppressed by the side-entry gate or an unproven liveness scan. A
  random 400 of the reported folds were assembled and executed against
  their original pairs over 5,000 random register states each: every
  suggestion computes the identical value.

## redundant zero-CMP/TST after a flag-setting ALU

* `adds/subs/ands/bics/adcs/sbcs Rd, ... ; cmp Rd, #0 ; b.eq/b.ne L`
  -- the S-variant ALU already set `Z = (Rd == 0)`, so the `CMP/TST`
  is recomputing the same `Z`. The `B.EQ/B.NE` can read the
  S-variant's flags directly; the `CMP/TST` is dead.
* Currently requires the full three-instruction window: S-variant
  immediately followed by `CMP Rd, #0` / `CMP Rd, ZR` / `TST Rd, Rd`,
  immediately followed by `B.EQ`/`B.NE`. The same forward
  NZCV-liveness scan as the CMP+B.cond check confirms that
  downstream code does not observe N/C/V (which the S-variant sets
  differently from the `CMP`), and since 2026-11-10 the same target
  walk proves the branch's target: `tools/rwfuzz arith` ran the drop
  into a target that read C.
* Combines with the CMP+B.cond -> CBZ/CBNZ check above: both fire
  on the matching pattern, giving the user a choice between
  dropping the `CMP` (and keeping the `B.cond`) or folding the
  `CMP`+`B.cond` pair into a `CBZ`/`CBNZ`. Both rewrites have
  identical downstream behaviour.

## ADD/SUB/AND/BIC + zero-CMP foldable to S-variant

* The mirror of the check above, one S bit over: when the producer
  does NOT set flags but has a flag-setting twin, converting it makes
  the zero test droppable --
  `add w0, w1, w2 ; cmp w0, #0 ; b.eq L` ->
  `adds w0, w1, w2 ; b.eq L`. Producers: `ADD`/`SUB` (immediate,
  shifted-register, extended-register) and `AND`/`BIC` (immediate for
  `AND`, shifted-register for both) -- every form spells its
  S-variant as the mnemonic plus "s", including the `NEG` alias
  (`SUB` from ZR), whose twin is `NEGS`. `ORR`/`EOR` have no S-forms
  and never match.
* Flag argument: `Z` is bit-identical (`Rd == 0` computed either
  way), and so is `N` (the sign of `Rd` under every zero-test
  spelling). `C` and `V` differ -- `CMP Rd, #0` pins `C = 1`,
  `V = 0`, the `CMN`/`TST` spellings pin `C = 0`, `V = 0`, while the
  arithmetic S-variants compute the operation's real carry and
  overflow. The `B.EQ`/`B.NE` itself reads only `Z`; emission defers
  through the same forward NZCV-liveness scan as the sibling check
  (in a dedicated pending slot) until any later N/C/V read is ruled
  out -- conservative for `N`, which actually agrees. The logical
  S-forms pin `C = V = 0` exactly like `TST`, so `ANDS`/`BICS` after
  a `TST` consumer is flag-exact; the scan is applied uniformly
  anyway.
* Exclusions: `Rd = 31` producers (SP for the immediate and extended
  forms -- an observable write the S-variant would redirect to ZR --
  and a dead ZR write for the shifted ones); `ADD`/`SUB` immediate
  with `imm == 0` (the redundant-ADD/`MOV`-from-SP shapes owned by
  the ADD/SUB #0 check, whose `mov` alias spelling must not gain an
  "s"); and `ADC`/`SBC`, whose S twins exist but which read the very
  carry the surrounding code is testing -- left to a future
  extension. Width (W vs X) of the zero test must match the
  producer's.
* Same three-instruction window as the sibling, and the same
  interplay: the CMP+B.cond -> CBZ/CBNZ fold also fires on the
  matching pair, so the user chooses between converting the ALU (and
  dropping the `CMP`) or folding `CMP`+`B.cond` into a `CBZ`/`CBNZ`.
* What it saves: one instruction -- the zero test -- and its NZCV
  def-use disappears into the ALU op the code already executes. The
  shape is common in hand-written assembly and naive codegen, which
  compute a value and then test it in two steps.

## SUB + CMP of identical operands foldable to SUBS

* `sub wd, wn, wm ; cmp wn, wm` -> `subs wd, wn, wm`, and the same
  with the pair in the other order (`cmp wn, wm ; sub wd, wn, wm`).
  `CMP Rn, Rm` is `SUBS ZR, Rn, Rm` -- the identical subtraction --
  and NZCV is a function of the operands only, never Rd, so the
  folded `SUBS`'s flags are bit-identical to the `CMP`'s in all four
  bits. Unlike the zero-CMP fold above, whose C/V diverge, no
  flag-liveness scan is needed: downstream may read any condition,
  and the finding emits at the pair.
* The operand match is by encoding: the `CMP` must be exactly the
  `SUB`'s word with the S bit set and `Rd = 31`. One comparison
  therefore covers the immediate, shifted-register and
  extended-register forms and enforces equal widths, shift
  types/amounts and extend options; the reversed compare
  (`cmp wm, wn`) never matches, since subtraction is not symmetric.
* In the SUB-first order the `CMP` runs after the `SUB` wrote `Rd`,
  so `Rd` must not be one of the compared registers -- there the
  `CMP` read the difference, and the folded `SUBS` would compare
  pre-`SUB` values. The CMP-first order writes nothing before the
  `SUB` and needs no such restriction (`cmp x1, x2 ; sub x1, x1, x2`
  folds). `Rd = 31` producers are excluded: SP for the immediate and
  extended forms -- `SUBS`'s `Rd = 31` is ZR, so the fold would drop
  an observable SP update -- and a dead ZR write for the shifted
  form. An immediate of 0 is excluded across the family: the pair is
  degenerate (the ADD/SUB #0 check's shapes), and the `ADD` side's
  MOV-from-SP alias spelling must not gain an "s". The S-variant
  spelling is the ALU's mnemonic plus "s" (`NEGS` for the `NEG`
  alias). A compare that closes an ALU-first pair still opens a
  compare-first pending, so `sub ; cmp ; sub` chains report both
  folds.
* The `ADD` + `CMN` family folds by the identical argument -- `CMN
  Rn, Rm` is `ADDS ZR, Rn, Rm`, the same addition -- and is reported
  as "ADD + CMN of identical operands foldable to ADDS":
  `add x0, x1, x2 ; cmn x1, x2` -> `adds x0, x1, x2`, either order.
  The word match pairs families automatically (an `ADD`'s compare
  spelling is `CMN`, a `SUB`'s is `CMP`; `ADD` + `CMP` never
  matches). `ADD` commutes, so a *swapped* compare
  (`add x0, x1, x2 ; cmn x2, x1`, in either order) also folds for the
  plain unshifted register form: the CMN sums the same values, so all
  four NZCV bits match. Only that form swaps -- a nonzero shift
  amount breaks the symmetry (`Rn + (Rm << s) != Rm + (Rn << s)`),
  the immediate form has no second register, the extended form
  applies its extension to Rm only, and subtraction does not commute
  at all (`cmp x2, x1` after `sub x0, x1, x2` never folds).
* What it saves: one instruction -- the compare -- with zero flag
  risk. The shape appears when code computes a difference and
  separately compares the same operands: hand-written bounds checks
  and naive codegen; optimizing compilers emit the `SUBS` directly.

## ADD + CMP of the sum with an operand foldable to ADDS

* An unsigned sum is below either of its operands exactly when the
  addition carried out of the top bit, and `adds` leaves that carry in
  C. A compare of the sum with an operand, read only for that, folds
  into the addition:

  ```
  add  x1, x24, x0         ; librustc_driver: a + b < b,
  cmp  x1, x0          ->  adds x1, x24, x0
  b.lo L                   b.hs L

  add  x13, x13, x0        ; the overflow as a value
  cmp  x13, x0         ->  adds x13, x13, x0
  cset w27, hs             cset w27, lo
  ```

  This is the unsigned overflow test written as a comparison (GCC PR
  116815). It is the addition's counterpart of the
  [SUB + CMP](#sub--cmp-of-identical-operands-foldable-to-subs) fold,
  but not flag-exact as that one is: the compare's flags and the
  `adds`'s agree only on what the carry tests ask, so the readers
  change condition.
* The conditions: after `cmp sum, operand`, LO is "carried" and
  becomes HS, and HS becomes LO. After `cmp operand, sum`, HI is
  "carried" and becomes HS, and LS becomes LO. An alias that names the
  inverse of its encoded condition (`cset`, `cinc`, ...) maps the same
  way, since the map commutes with inversion.
* Constraints checked:
  * The `add` is the plain register form or the immediate form,
    without flags, and the `cmp` directly follows it in the plain
    register form at the same width. The operand compared is one the
    `add` read and not the sum's own register, so it still holds its
    value (`add x8, x8, x10 ; cmp x8, x10` folds; `cmp x8, x8` does
    not).
  * Every reader of the compare, until NZCV is overwritten, is one of
    the two mapped conditions: `b.cond`, the `csel` family and its
    aliases, `fcsel`, `ccmp`/`ccmn` and `fccmp` (which then overwrite
    the flags). Any other condition, a read of the flags as a value
    (`adc`, `mrs`), a call or an unknown transfer ends the match.
  * A branch's taken edge is not followed, so the flags must be dead
    at its target.
  * The rewritten readers must fit the detail line with the `adds`.
* Corpus, 2026-12-08 (the same with `-m aapcs64`): librustc_driver
  411 -- 251 under a branch, 119 a `cset`, 34 a `csel`, 7 a `ccmp`.
  Firefox XUL 141. Debian 13 on the Pi 5 922, libLLVM 246 of them. No
  other count changed.
* **Verification.** `test_add_carry_cmp` (14 word-level cases),
  `fixtures/add_carry_cmp.s`, and rwfuzz's arith shape 49: a sum
  compared with an operand in either order under one or two readers,
  now and then another condition, an `adc`, a third register, the
  other width, an addend of 0 or the flags left live. 100,000
  programs: 2,494 rewrites executed, 0 mismatches. Seven guards
  removed one at a time each give mismatches: the condition filter,
  the map for the compare turned round, the operand test, the width
  test, the flags-read test, the branch-target test, and the test
  that the operand is not the sum's register.

## SUBS/ADDS + CMP/CMN of identical operands: redundant compare

* The S-producer sibling of the fold above: when the ALU is ALREADY
  flag-setting, the adjacent compare of its own operands recomputes
  the NZCV the producer just set --
  `subs x0, x1, x2 ; cmp x1, x2` -> drop the `cmp` (same for
  `ADDS` + `CMN`, including the swapped-operand `CMN` for the plain
  unshifted form, by the same commutativity argument). Nothing else
  is rewritten -- no mnemonic gains an "s" -- so even the `imm = 0`
  spellings need no exclusion here.
* A producer with `Rd = 31` is itself a compare, so adjacent
  duplicate compares (`cmp x3, x4 ; cmp x3, x4`) report under the
  same check. Chains report per pair: a compare that just closed one
  pair opens the next.
* The compare must not read the producer's destination (`Rd` among
  the compared registers reads the result, not the original
  operand). Distinct from the
  [redundant `CMP` after S-variant](#redundant-zero-cmptst-after-a-flag-setting-alu)
  check, which flags the compare of the RESULT against zero; this
  one flags the compare of the operands, and it needs no NZCV scan:
  the flags after the drop are bit-identical, unconditionally.

## compare whose flags are overwritten unread

* A compare writes no register: `CMP`/`CMN` are `ADDS`/`SUBS`
  discarding into the zero register, `TST` is `ANDS` doing the same,
  and `CCMP`/`CCMN` have no destination field at all. So a compare
  whose NZCV nothing reads before some later instruction rewrites all
  four flags has no effect whatever, and the rewrite is a deletion:
  `cmp w9, #8 ; cmp w9, #6` -> drop the first.
* This is the one member of the dead-flag family worth reporting.
  Dropping the `s` off an `adds`/`subs`/`ands` whose destination is
  still live is the same instruction count, the same encoding size and
  the same latency and port on every AArch64 core -- the flag write
  itself is a byproduct of the adder and costs a rename slot, not a
  cycle. Deleting a compare returns a whole instruction slot: a fetch
  slot, a decode slot, a ROB entry. The energy is in the instruction,
  not in the flags it wrote.
* The deadness proof accepts exactly one stopper, a later full write
  of NZCV (`LIV_OVERWRITE`). The shared advancer
  (`armlint_advance_pending`) would also accept a call or a return,
  because the PCS leaves the condition flags undefined across both --
  LLVM states that rule in as many words, and its machine outliner
  leans on it, outlining only ranges where NZCV is dead, which is why
  the tail of an `_OUTLINED_FUNCTION_*` is a place these turn up. But
  that is an argument about a callee rather than about code in front
  of the scanner, and hand-written assembly is free to ignore it: a
  context restore ending `msr nzcv, x8 ; ret` reads perfectly dead to
  a PCS-trusting scan. Deleting an instruction is not where that
  argument gets spent, so `armlint_advance_pending_dc` refuses both
  terminators. The corpus figures below are for the overwrite arm
  alone.
* No side-entry gate, despite the window spanning several
  instructions. Only the head is deleted and nothing else in the
  window changes, so a path entering in the middle never executed the
  compare and cannot observe flags it did not write. The finding is
  one instruction wide and is reported that way. This is why armlint
  reports more sites than the standalone survey that motivated the
  check: that survey abandoned a candidate whenever a branch target
  fell inside the window, a caution the deletion does not need.
* `FCMP`/`FCMPE` and `FCCMP`/`FCCMPE` are excluded even though they
  are equally destination-free. They also set the FPSR cumulative
  exception bits, and with the matching FPCR trap enabled may trap on
  a NaN, so deleting one drops architectural state an NZCV scan cannot
  see. They still count as killers -- an `fcmp` does overwrite all
  four flags -- just never as the deleted instruction. `ADCS`/`SBCS`
  into the zero register are omitted for population rather than
  soundness: the corpus has none.
* Overlaps [`SUBS`/`ADDS` + `CMP`/`CMN` of identical
  operands](#subsadds--cmpcmn-of-identical-operands-redundant-compare)
  on exactly one shape, an adjacent pair of identical compares, where
  that check calls the second redundant and this one calls the first
  dead. Both rewrites are correct and both fire; the corpus contains
  no such pair.
* **Corpus: 315 sites** across the 28.5M-instruction sweep -- 306 in
  `librustc_driver`, 9 in `go`, and zero in `libcrypto`, `dyld`,
  `bash`, `ssh` and `zsh`. The shape is overwhelmingly one compare
  followed by another within a handful of instructions (`cmp` + `cmp`
  accounts for nearly all of it), which is why the strict-adjacency
  discipline the rest of the flag checks use would find only about a
  third of them: the surveyed distance histogram runs +1: 57, +2: 59,
  +3: 26, +4: 25, +5..7: 8.
* Where the shape comes from: the same late-pipeline restructuring
  that leaves the other flag residue behind. Tail merging and the
  machine outliner move code across block boundaries after the
  compare's consumer has already been rewritten or dropped, and
  nothing re-runs dead-code elimination on the flags afterwards. A
  representative `librustc_driver` site interleaves three of armlint's
  findings at once -- `cmp w9, #8 ; cmp w9, #6 ; csel x10, x8, x8, eq
  ; cmp w9, #4 ; mov x8, x8 ; cmp w9, #5` -- two dead compares, a
  [same-operand CSEL](#csel-same-operand-identity-csel-rd-rn-rn-cond)
  and a [literal no-op `mov`](#mov-xd-xd-is-a-literal-no-op).
* The other half of the dead-flag family -- an `adds`/`subs`/`ands`
  with a live destination whose flags are equally dead -- is measured
  and deliberately unimplemented; see
  [TODO.md](TODO.md#flag-fold-leftovers).

## ADD #1 + CSEL foldable to CSINC

* `add wt, ws, #1 ; csel wd, wn, wt, cc` instead of
  `csinc wd, wn, ws, cc`: CSINC's else-branch is an increment
  (`Rd = cond ? Rn : Rm + 1`), the exact mirror of the
  [`NEG` -> `CSNEG`](#neg--addsub-foldable-to-subadd)
  and `MVN` -> `CSINV` consumers. The else slot carries the
  condition over; the then slot swaps operands and inverts it
  (`csel wd, wt, wm, cc` -> `csinc wd, wm, ws, !cc`).
* The rewrite reads the same NZCV the `CSEL` did (the non-S `ADD`
  writes no flags) and reads `ws`, which still holds its original
  value at the consumer once the `ADD` is deleted -- even for the
  in-place `add wt, wt, #1`. AL/NV are excluded (the select is
  unconditional and the then-slot inversion would still be
  always-taken); `Rd = 31` discards the select; both slots reading
  `wt` is the [CSEL identity](#csel-same-operand-identity-csel-rd-rn-rn-cond)'s
  shape; widths must match. Register 31 in ADD-immediate means SP
  for both `Rd` and `Rn`, while CSINC's slots are ZR-flavoured, so
  SP source/destination never open.
* A destination overwriting `wt` reports immediately; a fresh
  destination defers through the forward register-liveness scan.

## compare-zero sign CSET/CSETM foldable into LSR/ASR

* `cmp x1, #0 ; cset x0, lt` instead of `lsr x0, x1, #63`, and
  `cmp x1, #0 ; csetm x0, lt` instead of `asr x0, x1, #63` (`#31`
  for the W forms; `mi` works the same way). Materializing "is
  negative" is just moving the sign bit down: subtracting zero can
  neither borrow nor overflow, so the compare leaves `N = sign(Rn)`,
  `Z = (Rn == 0)`, `C = 1`, `V = 0`, and both LT (`N != V`) and MI
  (`N`) reduce to the bare sign bit. `CSET` writes it as 0/1 --
  exactly the logical shift (the `UBFM` alias) -- and `CSETM` writes
  it replicated as 0/all-ones -- exactly the arithmetic shift (the
  `SBFM` alias). This is the value-materializing twin of the
  [compare-zero signed-branch fold](#compare-zero-signed-branch-foldable-into-tbztbnz).
* The rewrite deletes the compare and sets no flags, so emission
  defers until NZCV is provably dead (any later flag reader -- even
  `b.eq` -- discards), the same rule as the CSSC MAX/MIN/ABS folds.
* The GE/PL complements are matched by neither: `cset x0, ge` needs
  `lsr` + `eor #1` and `csetm x0, ge` needs `mvn` + `asr` -- two
  instructions for two, no win to report.
* The widths must agree. The instructive counterexample is the X
  `CSETM` after a W compare: it writes a 64-bit 0/all-ones mask,
  which no single W-form shift produces (`asr w, w, #31`
  zero-extends its 32-bit mask) -- the sound-but-fiddly mixed `CSET`
  combinations are gated with it for uniformity. `Rn = 31` compares
  SP, which the shift cannot name; AL/NV condition fields (a
  constant, not a conditional) and ZR destinations (dead code) never
  match.
* Only the `CMP Rn, #0` producer opens. `tst x1, x1` and
  `cmn x1, #0` pin the same `N`/`V` and would fold identically, but
  those zero-test spellings are left for a later pass.
* Provenance: this is precisely the rewrite Go's ARM64 compiler
  backend adopted in
  [CL 801282](https://go-review.googlesource.com/c/go/+/801282)
  ("use right shift to compute >= 0 and < 0", 2026) -- binaries from
  older compilers and hand-written assembly still carry the
  two-instruction shape.

## compare with 0 or -1 + CSEL/CSINV clamp foldable to a logical op of the sign

* A register clamped at 0 or -1 by a compare and a select of it and ZR
  is one logical op of the register and its sign mask, `x ASR #(width -
  1)`, which is 0 for `x >= 0` and all ones below:
  * `cmp w20, #0 ; csel w0, w20, wzr, ge` (max(x, 0)) -> `bic w0, w20,
    w20, asr #31`
  * `cmp x3, #0 ; csel x2, xzr, x3, gt` (min(x, 0)) -> `and x2, x3, x3,
    asr #63`
  * `cmn w5, #1 ; csinv w4, w5, wzr, ge` (max(x, -1)) -> `orr w4, w5,
    w5, asr #31`
  * `cmp x1, #0 ; csinv x0, x1, xzr, lt` (min(x, -1)) -> `orn x0, x1,
    x1, asr #63`
* GCC asks for the ORR in PR 125640. GCC 14 emits the BIC shape most:
  max(x, 0) is a CMP and a CSEL there.
* The compare is `CMP Rn, #0`, `TST Rn, Rn` or `CMN Rn, #1`, directly
  followed by a `CSEL` of `Rn` and ZR (either way round: the inverted
  condition picks `Rn`) or a `CSINV Rd, Rn, ZR` at the same width.
  After `CMP #0` or `TST` the signed conditions read the sign (`V = 0`),
  and `MI`/`PL` are `LT`/`GE`. After `CMN #1` the signed conditions
  compare with -1, but `MI`/`PL` test the sign of `x + 1`, which
  `INT_MAX + 1` gets wrong, so they stay out. `x > 0 ? x : -1` is not a
  clamp (`x = 0` gives -1) and stays out too.
* The compare goes and the logical op sets no flags, so the finding
  waits for NZCV to die unread. Under `-m cssc` the same pair is also
  `smax`/`smin` with an immediate, and both findings are reported.
* Corpus, 2026-12-08: Debian 13 on the Pi 5 1,318 (`-m aapcs64` the
  same), Xvnc 304 and the two VNC servers 204 and 124 of them;
  librustc_driver 3; Firefox XUL 1. No other count changed.

## CMP + CSEL of the subtrahend or zero + SUB foldable to SUBS + CSEL

* A conditional subtract, `x - (c ? m : 0)` after `CMP x, m`, is
  `c ? x - m : x`, and `SUBS` computes `x - m` along with the very
  flags the `CMP` set, so a `CSEL` of the difference and `x` replaces
  the select and the `SUB`:
  * `cmp x0, x1 ; csel x1, x1, xzr, hs ; sub x0, x0, x1` -> `subs x1,
    x0, x1 ; csel x0, x1, x0, hs`
  * `cmp x9, x8 ; csel x8, xzr, x8, lo ; sub x8, x9, x8` -> `subs x8,
    x9, x8 ; csel x8, x9, x8, lo`
* GCC 16 regressed into the first shape (PR 127538), so GCC 14 has
  little of it; LLVM emits the second, ZR first.
* Any condition works, since the flags are the compare's either way.
  The three are adjacent and at one width. The `CSEL`'s register `Rt`
  takes the difference instead of the select, so it must not be the
  minuend (the `SUBS` would overwrite it before the `CSEL` reads it)
  and must be dead after the `SUB` unless the `SUB` wrote it.
* Corpus, 2026-12-08 (`-m aapcs64` in parentheses): librustc_driver 136
  (224); Firefox XUL 159 (200); Debian 13 on the Pi 5 78 (90), 60 in
  `sq`. No other count changed.

## CMP #0 + CSET NE + SUB foldable to SUBS #1 + CINC (saturating decrement)

* `x - (x != 0)`, a decrement that stops at 0, is `x - 1` with the
  borrow undone: `SUBS #1` borrows exactly when `x` is 0, leaving -1
  and C clear, and a `CINC` on `LO` (C clear) brings that back to 0:
  * `cmp x1, #0 ; cset w9, ne ; sub x9, x1, x9` -> `subs x9, x1, #1 ;
    cinc x9, x9, lo`
* GCC PR 124848 asks for the rewrite (`x == 0 ? 0 : x - 1`); LLVM
  emits the three-instruction form too.
* The compare is `CMP Rx, #0` or `TST Rx, Rx`, then `CSET Rt, NE`, then
  `SUB Rd, Rx, Rt`, adjacent, the compare and the `SUB` at one width
  (the `CSET`'s 0 or 1 reads the same in either view). `HI` is `NE`
  after `CMP #0`, which sets C, but never holds after `TST`, which
  clears it -- rwfuzz caught the first version taking it after both.
  The `CSET` must not write the compared register.
* The `SUBS` sets other flags than the compare, so NZCV must die
  unread, and the `CSET`'s register must die unless the `SUB` wrote
  it; both are proved on both edges of a branch.
* Corpus, 2026-12-08 (`-m aapcs64` in parentheses): librustc_driver 225
  (235); Debian 13 on the Pi 5 260 (261), git 56, scalar 43 and
  git-shell 42 of them; Firefox XUL 0. No other count changed.

## MUL by constant foldable to shift/add

* `mov xc, #(1<<N) ; mul xd, xa, xc` instead of `lsl xd, xa, #N`
  (power-of-2 multiplier). Same for W-form.
* `mov xc, #(2^N + 1) ; mul xd, xa, xc` instead of
  `add xd, xa, xa, lsl #N`.
* Why it helps: the multiply runs on a dedicated, multi-cycle,
  limited-throughput pipe (~3-4 cycle latency), whereas `LSL`/`ADD` are
  single-cycle on any ALU pipe -- lower latency, and the multiplier is
  left free for other work.
* Reuses the MOVZ/MOVK chain state, so wide constants assembled
  via `MOVZ + MOVK` (e.g. `2^16 + 1`) are caught too. The MOV's
  width must match the MUL's. MUL is the canonical alias for
  `MADD Rd, Rn, Rm, ZR`; explicit `MADD` with a non-zero
  accumulator is the
  [MOV + MADD/MSUB check](#mov--maddmsub-foldable-to-shifted-addsub)'s
  shape.
* The `2^N - 1` case is intentionally not folded. AArch64 has no
  single shifted-register form that computes `x*(2^N - 1)`:
  `SUB Xd, Xn, Xn, LSL #N` gives `x*(1 - 2^N)`, the negation, so
  the rewrite would be two instructions (`LSL+SUB` or `SUB+NEG`)
  at parity with `MOV+MUL` in count.
* Dead-constant verification (shared by every MOV-chain fold --
  `MNEG`, `UDIV`, `MOV + ADD/SUB`, `MOV + AND/ORR/EOR`, `MOV + CCMP`,
  `MOV + FMOV/SCVTF/UCVTF`, `MOV #0 + use`, the register-offset fold,
  and the MOVI zeroing fold's `MOV #0` form): the reported saving
  assumes the constant register was materialised solely to feed this
  one consumer, and armlint verifies that before reporting. When the
  consumer itself overwrites the constant register, the chain is dead
  on the spot and the finding emits immediately; otherwise it is
  deferred through a bounded forward register-liveness scan and
  emitted only once a later instruction overwrites the register
  before any read or control transfer. A read, branch, call, return,
  or window expiry discards the finding -- the MOV must stay, so
  there is nothing worth reporting (the consumer rewrite itself --
  the `lsl`/`add #imm`/etc. -- would remain valid either way).
  One shape is suppressed outright across the family: the consumer's
  surviving operand being the constant register itself
  (`mul xd, xc, xc`, `udiv xd, xc, xc`, `add xd, xc, xc`, ...). There
  the rewrite would still read `xc`, so the MOV could never be
  deleted even if nothing else uses it -- and an op whose every input
  is a known constant folds to another constant anyway, which is the
  rewrite a reader actually wants.

## MNEG by constant foldable to NEG/SUB

* Direct symmetric counterpart to the MUL strength reduction.
  `MNEG Rd, Rn, Rm` is the canonical alias for
  `MSUB Rd, Rn, Rm, ZR`; same MOV-chain plumbing applies, including
  the dead-constant caveat and the multiplier-avoidance win noted under
  the MUL check.
* `mov xc, #1 ; mneg xd, xa, xc` -> `neg xd, xa`
* `mov xc, #(1<<N) ; mneg xd, xa, xc` -> `neg xd, xa, lsl #N`
* `mov xc, #(2^N - 1) ; mneg xd, xa, xc` -> `sub xd, xa, xa, lsl #N`
  The elegant case: `SUB Xd, Xn, Xn, LSL #N` computes
  `x*(1 - 2^N) = -x*(2^N - 1)`, exactly what MNEG needs --
  swapping the sign that prevented MUL from folding `2^N - 1`
  in one instruction lets MNEG fold it cleanly.
* `2^N + 1` is not folded for MNEG: the rewrite is two
  instructions (`ADD-shifted` then `NEG`), at parity with
  `MOV+MNEG`.

## MOV + MADD/MSUB foldable to shifted ADD/SUB

* The non-ZR-accumulator complement of the MUL/MNEG strength
  reductions: `Ra = 31` is the `MUL`/`MNEG` alias and stays with
  those checks; an explicit accumulator rides the fold instead.
  * `mov x8, #8 ; madd xd, xn, x8, xa` -> `add xd, xa, xn, lsl #3`
  * `mov x8, #8 ; msub xd, xn, x8, xa` -> `sub xd, xa, xn, lsl #3`
  A multiplier of 1 (`N = 0`) folds to the plain `ADD`/`SUB`. The
  multiply commutes, so the chain may sit in either multiply operand;
  the other survives as the shifted register.
* Same win as the MUL check, plus the accumulate: the whole MAC
  leaves the multiplier pipe (2-3 cycle latency, limited throughput)
  for a single-cycle shifted `ADD`/`SUB`, and the materialising MOV
  dies. (On cores where a shifted operand beyond `LSL #4` costs a
  second cycle the fold is still never slower than the MAC.)
* Reuses the MOVZ/MOVK chain state (and shares the MUL check's
  dead-constant caveat). Exclusions: `Rd = 31` (result discarded);
  an accumulator that is the constant register (the rewrite still
  reads it); a surviving multiply operand that is the constant (a
  constant-squared shape) or ZR (a zero product -- the pair is a
  register copy of the accumulator). The chain's width must match
  the MAC's. Only a power-of-two multiplier folds: `2^N +/- 1`
  shapes, which the `Ra = 31` checks handle via the doubled-operand
  trick, have no single-instruction form once a distinct accumulator
  occupies the addend slot.
* A MAC whose destination IS the constant register overwrites it at
  the consumer and reports immediately; otherwise emission defers
  through the forward register-liveness scan until the constant
  register is provably dead.

## UDIV by constant foldable to shift

* `mov xc, #(1<<N) ; udiv xd, xn, xc` -> `lsr xd, xn, #N`. Same
  MOV-chain plumbing as the MUL/MNEG checks, including the
  dead-constant caveat.
* Why it helps: integer division is one of the slowest A64 operations
  -- data-dependent and poorly pipelined (often ~10-20+ cycles, low
  throughput) -- whereas `LSR` is a single-cycle ALU op on any pipe.
  This is the largest per-hit win among the strength reductions.
* UDIV is not commutative, so only the divisor (Rm) coming from
  the MOV chain enables the fold; an Rn-from-MOV match would be a
  reciprocal-multiply problem, not a shift. Non-pow2 divisors have
  no single-instruction shift rewrite and are excluded.
* SDIV is intentionally not folded: SDIV by `2^N` is *not*
  equivalent to `ASR by N` on negative dividends (SDIV rounds
  toward zero; ASR rounds toward -inf), so the rewrite would be
  incorrect.
* `C == 0` and `C == 1` are excluded as degenerate/identity. Rd ==
  ZR (result discarded) and Rn == ZR (dividend always zero) are
  excluded as different idioms.

## remainder by power of two foldable to AND

* The three-instruction remainder idiom spelled through the divide:
  * `mov x8, #16 ; udiv x9, x1, x8 ; msub x9, x9, x8, x1`
    -> `and x9, x1, #0xf`
  `dividend - (dividend / 2^N) * 2^N` is `dividend mod 2^N`, and
  `UDIV`'s truncation is the flooring the identity needs for
  unsigned values, so a single `AND` with `2^N - 1` (always a valid
  bitmask immediate -- a run of `N` low ones) replaces all three
  instructions and retires one of the slowest A64 operations. The
  signed (`SDIV`) idiom does NOT fold: for negative dividends the
  flooring `AND` disagrees with `SDIV`'s truncation toward zero.
* The `MSUB`'s multiply commutes (quotient and constant in either
  operand); its accumulator must be the ORIGINAL dividend, which the
  adjacent pair provably left unmodified. At the `UDIV`, the
  quotient must be a fresh register -- overwriting the dividend
  clobbers what the `MSUB` re-reads, overwriting the constant
  clobbers the divisor -- and ZR operands and `N = 0` (dividing
  by 1, the identity) are excluded. All widths must match.
* Deadness: the rewrite deletes the MOV, the `UDIV` and the `MSUB`,
  leaving TWO temporaries -- the quotient and the constant. The
  `MSUB`'s own destination kills one structurally (compilers reuse
  the quotient register); the forward register-liveness scan gates
  the other. A fresh destination would need two proofs at once and
  is conservatively skipped.
* Composes cleanly with the
  [`UDIV` strength reduction](#udiv-by-constant-foldable-to-shift):
  on this shape its dead-constant scan sees the `MSUB` re-read the
  constant and discards, so the two checks never double-report --
  the pair-only `LSR` finding appears exactly when the quotient is
  the real product, and this finding when the remainder is.

## MOV + ADD/SUB foldable to immediate form

* `mov xc, #C ; add xd, xn, xc` instead of `add xd, xn, #C` when
  `C` fits the ADD/SUB immediate encoding (12-bit unsigned with
  optional `LSL #12`: `C` in `[1, 0xFFF]` or `C` a multiple of
  `0x1000` with `C/0x1000` in `[1, 0xFFF]`). Same for `SUB`,
  `ADDS`, `SUBS`, and the `CMP`/`CMN` aliases (S-variant with
  `Rd == ZR`).
* A NEGATIVE constant whose magnitude encodes folds *sign-crossed*
  into the opposite consumer -- `mov x8, #-5 ; add xd, xn, x8` ->
  `sub xd, xn, #5`, and symmetrically `sub` -> `add`, `adds` <->
  `subs`, `cmp` <-> `cmn` -- reported as "MOV + ADD/SUB foldable to
  sign-crossed immediate form". The crossing is exact for every
  flag, not just the result: `SUBS Rn, Rm` with `Rm = -C` computes
  `Rn + NOT(-C) + 1 = Rn + C`, the identical 65-bit sum as
  `ADDS Rn, #C`, so N, Z, C and V agree bit-for-bit (and
  symmetrically for `ADDS` of a negative). MOVN chains reach these
  values naturally.
* Reuses the MOVZ/MOVK chain state (and shares the MUL check's
  dead-constant caveat). ADD is commutative -- either operand may be
  the MOV destination. SUB is not: only `Rm == mov_rd` folds, since
  `Rn == mov_rd` would need a reverse-subtract that AArch64 lacks.
  Width of the MOV chain must match the consumer's.
* `C == 0` is excluded (the no-op / MOV-to-Rn case is covered by
  `check_add_sub_zero`); `ZR` as the non-MOV operand is excluded
  (degenerate MOV/NEG).

## MOV + ADD/SUB foldable to two immediate ADD/SUBs

* `mov w9, #0xdeb8 ; movk w9, #0x1, lsl #16 ; add x21, x0, x9` instead
  of `add x21, x0, #0x1d, lsl #12 ; add x21, x21, #0xeb8`. A constant
  below 2^24 that no single ADD/SUB immediate encodes is still two of
  them: its high 12 bits with `LSL #12`, then its low 12 bits. Built by
  a MOV chain of two or more instructions, it costs three instructions
  and a register where two instructions do. The example is
  [issue #10](https://github.com/gaul/armlint/issues/10)'s, a field
  offset into rustc's global context.
* **The constant is the one the ADD/SUB reads.** A W chain zero-extends
  into an X consumer, which is the example's shape and most of the
  corpus's, and a W consumer reads an X chain's low half, so the X
  chain's other MOVKs go too. A negative constant whose magnitude is
  below 2^24 splits into the opposite operation: `mov x8, #-3 ; movk
  x8, #0xfffd, lsl #16 ; add x19, x22, x8` becomes `sub x19, x22,
  #0x20, lsl #12 ; sub x19, x19, #0x3`, exact modulo 2^width. At W
  width that reaches the constants within 2^24 of 2^32, but a W chain
  read at X width is the positive 32-bit value, never negative.
* **The shape.** ADD and SUB only: an ADDS, SUBS, CMP or CMN split in
  two would set the flags of its second partial sum, not of the whole
  one. The operand rules are the one-immediate fold's: SUB takes the
  constant in Rm only, the other operand is neither ZR nor the
  constant register, and the consumer follows the chain directly.
  An SP base takes the extended-register form (`add x16, sp, x16`,
  which is UXTX with no shift) and splits the same way, the first
  ADD/SUB reading SP; a sum written to SP is left alone, since the
  stack pointer would hold a partial sum between the two.
  With either 12-bit half zero, one immediate does, and that is the
  one-immediate fold's. A chain the
  [suboptimal MOVZ/MOVK sequence](#suboptimal-movzmovk-sequence) check
  reports -- a bitmask immediate, or one longer than its value needs --
  is left to that check: a bitmask ORR and the ADD are two
  instructions as well.
* **The proof.** The rewrite deletes the chain, so the constant's
  register must die: the finding emits at once when the ADD/SUB
  overwrites it (`add x8, x0, x8`), and otherwise when a later write
  meets it before any read or control transfer -- the forward scan
  every MOV fold shares.
* **It saves an instruction, not always time.** The chain builds the
  constant beside the other operand, which then waits on one ADD/SUB.
  The rewrite's two are in series, so that operand reaches the result
  a cycle later. Where it is the late input -- an index a loop has
  just computed -- the fold trades a cycle of the dependency chain for
  the instruction and the register; where it is a base that has long
  been ready, the fold is free. The finding cannot tell which, so each
  one says what it costs, for example `(a cycle more: x0 passes two
  dependent adds)`; its name and count do not change. The sibling
  [register-offset fold](#mov-chain--register-offset-ldrstr-foldable-to-add--immediate-offset)
  moves one ADD in front of the access the same way, and carries no
  note: its base is the object or memory start, seldom the late input.
  In a 2026-11-29 perf profile of JetStream 3 on a Cortex-A76, the 483
  sites of this finding in the V8 code that ran held 0.17% of the
  cycles: 871 samples at 18 of them, 755 at one site in
  8bitbench-wasm. Whether the two-ADD form is faster there was not
  measured.
* **VIXL, 2026-12-03:** 652 in 15,328 generated MacroAssembler loads
  and stores (runtimes/vixl 980736c5), each the sum a pair is then
  read through, 385 of them on an SP base.
* **Corpus, 2026-09-29:** librustc_driver 696, Firefox libxul.so 109,
  go 70, uutils 28, clang 4, HotSpot's javac run 2, SpiderMonkey's
  Octane run 1; V8's Octane run, bash, dyld, ssh and libcrypto none.
  No other check moved.
  * rustc's are led by the offsets `0x1dec0` (181), `0x1b470` (163)
    and the issue's `0x1deb8` (114), and 666 of the 696 are the W
    chain into an X ADD. The issue guessed that LLVM's
    `AArch64MIPeepholeOpt`, which splits these constants into two
    immediates, cannot see through the zero-extension. It can: it
    looks through the `SUBREG_TO_REG`. It refuses a MOV with more
    than one use, and an ADD in a loop that is not loop-invariant,
    and it runs before register allocation, which may then
    rematerialize a constant at each of its uses. 497 of the 696
    sites are in functions that build the same constant again, which
    fits a constant that had several uses when the peephole ran.
  * go's are the gc toolchain's own: runtime constants such as
    10,000,000 in `runtime.sysmon`. clang's `llvm::MD5::body` and a
    HotSpot stub fold MD5's round constants within 2^24 of 2^32
    (`0xfffa3942`, that is `-0x5c6be`) into two SUBs.
  * **The proof is what limits it.** An independent model of the
    shape finds 3,425 candidates in rustc. Every one of armlint's 696
    findings is among them, rendered identically, as are all of
    clang's, libxul's, go's and uutils'. 383 of the 3,425 overwrite
    the constant's register themselves and are reported. Of the other
    3,042, 313 prove, and the rest stop at a call (2,138) or a
    conditional branch (580) before the register dies. Eleven stop
    elsewhere: at a read (5), a jump (3) or the window's end (2), and
    once where another fold's deferral took the single slot the proof
    waits in (see TODO's multi-slot deferral row). At a call the
    register is `x8` in 1,393 of them, the indirect-result register a
    callee may read, and `x9` in 654, dead there by the calling
    convention only; armlint assumes neither. clang's 402 candidates
    are almost all the call case (394).
* **Verified by execution** (`tools/rwfuzz split`): 200,000 random
  programs with planted chains -- W or X, MOVZ- or MOVN-based, now and
  then a third MOVK a W consumer ignores -- of values made of two
  12-bit halves leaning on their ends, some negated, some the fold
  must refuse (one immediate, past 2^24, a bitmask), each feeding an
  ADD or SUB of either width in either operand order, flag-setting or
  shifted now and then, with the constant's register overwritten,
  read or left alone afterwards. Each of the 142,284 rewrites armlint
  reported (44,716 sign-crossed), applied as rendered, ran natively
  against the original on six random states with identical `x0..x7`
  and NZCV. Applying the split to the 293,140 chains armlint refused
  changed the result 142,207 times, and builds that split the
  flag-setting forms, skip the dead-register proof, forget the sign
  crossing, take SUB's constant in Rn, or sign-extend a W chain into
  an X ADD each mismatch within 5,000 programs (298, 1,110, 595, 245,
  87).
* **Across branches (2026-10-04).** The dead-MOV deferral every MOV
  fold shares follows direct branches through reg_dead_at_target (a B
  to its destination, a conditional branch down both edges, under the
  NZCV walk's windows and budget; a call, a return or a CBZ/TBZ of the
  register itself ends it unproven). Firefox XUL: 460 to **544** here,
  +2,128 over all checks; librustc_driver: 696 to 709, +1,683 over all
  checks (the ADD/SUB chain fold +640, ADD + LDR +303). About 2% more
  scan time.

## MOV + CMP + B.EQ/NE against INT_MIN/INT_MAX foldable to B.VS/B.VC

* `mov x8, #0x8000000000000000 ; cmp x0, x8 ; b.eq target` instead
  of `cmp xzr, x0 ; b.vs target`, and `mov x8, #0x7fffffffffffffff ;
  cmp x0, x8 ; b.eq target` instead of `cmn x0, #1 ; b.vs target`
  (`b.ne` -> `b.vc`): an equality test against the most negative or
  the most positive signed value, which no `CMP` immediate encodes.
  Signed overflow singles each out: `0 - x` overflows only for
  `x == INT_MIN` and `x + 1` only for `x == INT_MAX`, so the overflow
  flag of a compare against zero or against one is the equality test.
  Three instructions become two, the constant is never materialized,
  and the pair is still a flag-setting compare and a conditional
  branch, which the cores that fuse `cmp`/`b.cond` fuse as before. The
  constant may sit in either `CMP` slot (equality is symmetric); the
  other operand must be neither ZR nor the constant register, and the
  chain and `CMP` widths must match (`0x80000000` in a W chain is
  `INT32_MIN`; in an X compare it is neither extreme).
* Excluded: every other constant. The four values here are the only
  ones a signed-overflow test selects, and none is an add/sub
  immediate at either sign, so nothing overlaps the [CMP-immediate
  fold](#mov--addsub-foldable-to-immediate-form). Only `b.eq`/`b.ne`
  qualify: the ordered conditions need the subtraction. Any other
  bitmask immediate (`0xffffff`, `0x3fffffff`, `0xffff`) has a
  two-instruction spelling of its own, `eor x8, x0, #C ; cbz x8`,
  and this check reported it for every such constant when it first
  shipped. That spelling trades a fused compare-and-branch, plus a
  `mov` some cores retire at rename, for two issued instructions --
  the objection raised in review of the matching LLVM change
  ([llvm/llvm-project#223123](https://github.com/llvm/llvm-project/pull/223123)),
  which was narrowed to the sign bit in response -- so it is a size
  win that can cost an issue slot, and it moved to
  [TODO.md](TODO.md#microarchinformational-candidates-for-the--a-audit-class)
  as an opt-in candidate.
* Soundness: two proofs on the fall-through path, deferred together.
  The rewritten compare sets N, Z and C from a different subtraction
  (the branch reads only V), so NZCV must be dead after the branch --
  the same scan as the [`CMP #0` -> `CBZ`
  fold](#compare-zero-branch-foldable-into-cbzcbnz): an overwrite by
  `ADDS`/`SUBS`/`ANDS`/..., or a `RET`/`BL`/`BLR`, before any reader
  or unsafe terminator. The MOV chain is deleted, so its register must
  be dead too -- the same forward scan as the other MOV-chain folds,
  which refuses every control transfer including calls (no PCS
  assumption); a constant still read later keeps its chain, and the
  site then saves nothing. One instruction may settle both (`adds x8,
  ...` into the constant register) or settle one while breaking the
  other (`cset x8, lo` reads the flags): the break wins. Sixteen
  undecided instructions expire the scan. The branch's own target
  is proven too, by `nzcv_dead_at_target` and `reg_dead_at_target`
  from it: the fold once left that edge unscanned, as the compare-zero
  fold first did, and `tools/rwfuzz arith` ran rewrites into targets
  that read the flags. On 2026-11-10 that proof cost librustc_driver
  254 -> 115, clang 135 -> 87 and uutils 6 -> 2: the refused sites
  branch to panic paths that reach a call before the constant
  register dies, which the register walk, making no PCS assumption,
  does not see past.
* Why it helps: one instruction and one register go, and what remains
  is the fusable pair. LLVM (clang 23, and trunk as of September 2026)
  and rustc 1.97 emit the three-instruction form, and when the
  constant is reused across a call LLVM parks it in a callee-saved
  register, so the fold also removes that register's spill. The
  constant is overwhelmingly `INT64_MIN`. In Rust it is the
  discriminant of the first dataless variant of an enum whose payload
  holds a `Vec` or `String` and which has two or more such variants:
  rustc places those niches at `isize::MAX + 1` upward (a lone `None`
  takes `usize::MAX`, which `cmn #1` encodes), one site per
  monomorphization. In Gecko it is `TimeDuration`'s `INT64_MIN`
  sentinel (negative Forever), tested by every inlined `ToSeconds` and
  `ToMilliseconds`, with positive Forever (`INT64_MAX`) beside it in
  the vsync and refresh-driver code, and `INT32_MAX` is the HTML5
  tokenizer's sentinel. On Firefox 155's libxul.so 13,019 branch
  compares test a bitmask constant that no `CMP` immediate takes,
  11,262 of them `INT64_MIN` and 653 `INT64_MAX` or `INT32_MAX`, and
  the two proofs land before any control transfer at 1,424 of the
  extreme-valued sites (1,140 sign bit, 284 `INT_MAX`); on
  librustc_driver 1.97 the fold reports 179, on uutils 5. The refused
  remainder is mostly a branch or call arriving before the constant
  register dies, which the fall-through-only scan cannot see past. The
  general `eor` form would add 227, 463 and 11 findings respectively;
  librustc_driver's are mostly 352 tests of a `u16` against `0xffff`,
  the marker `rustc_span` keeps in an inline `Span` for the interned
  format, inlined into every `Span::data` caller.

* **Other consumers (2026-10-04).** A CSEL-family select on eq/ne
  takes vs/vc instead (`cmp x9, x10 ; csel x3, xzr, x0, eq` ->
  `cmp xzr, x9 ; csel x3, xzr, x0, vs`); a select that writes the
  constant register settles that proof itself. A CCMP on eq/ne that
  only reads the flags is left alone (its reader, a branch as a rule,
  would end the register scan unproven). A CCMP on eq/ne that also compares
  against the constant register -- `cmp x12, x10 ; ccmp x11, x10, #4,
  ne` -- becomes `cmp xzr, x12 ; ccmp xzr, x11, #1, vc` (CCMN Rn, #1
  for INT_MAX), Z of its failure flags moved to V, and its own eq/ne
  consumer, the next instruction, closes with vs/vc. Firefox XUL
  (30.3M instructions): **+127** findings (2,397 to 2,524);
  librustc_driver (26.0M): **+10**. A raw scan counts 568 selects and
  621 CCMPs after such a compare; most keep the constant register
  live past the consumer.
* **Across branches (2026-10-04).** The deferral's fall-through scan
  no longer stops at a direct branch: a B is followed to its
  destination and a B.cond, CBZ/CBNZ or TBZ/TBNZ must prove each open
  proof at its target too (nzcv_dead_at_target, reg_dead_at_target),
  after which the fall-through scan goes on. Firefox XUL: 2,522 to
  **3,908**; librustc_driver: 189 to 254. The fold's own taken edge is
  still assumed block-local, as before.

## AND + MOV + CMP of a masked field foldable to UBFX + CMP #imm

* A field extracted with a mask and compared against a constant that
  does not fit the compare immediate, while the constant shifted down
  by the mask's trailing zeros does:

  ```
  and  w9, w22, #0xfc00     ; Firefox: a UTF-16 high-surrogate test,
  mov  w11, #0xd800         ; (c & 0xfc00) == 0xd800
  cmp  w9, w11
  b.eq L                    ->  ubfx w9, w22, #10, #6 ; cmp w9, #0x36 ; b.eq L
  ```

  Four instructions become three, and the constant is never
  materialized. Both compare operands are multiples of 2^tz, so Z and
  C come out the same; N and V do too unless the mask reaches the sign
  bit, when only the equality and unsigned conditions survive.
* **The producers** are found by walking back from the CMP through
  the buffer words, at most a liveness window: the AND of one CMP
  register and the move-wide chain of the other, in either order,
  each the nearest writer of its register, with every other word
  between touching neither register and transferring nowhere. The
  mask must be one run of bits not starting at bit 0, the constant
  inside it and nonzero (zero is a TST), not a compare immediate at
  either sign, and a compare immediate (plain or shifted) once
  shifted. The AND's source must not be the constant register.
* **Three fall-through proofs**, through the B.VS fold's deferral
  with a second register: NZCV dead after the consumer, the constant
  register dead, and the masked register dead, since it now holds the
  shifted field. The consumer -- a B.cond, or since 2026-10-04 a
  CSEL-family select that reads neither register (one that writes
  either settles that proof itself) -- must follow the CMP directly. A
  B.cond's target needs all three too, as the B.VS fold's does since
  2026-11-10 (librustc_driver 26 -> 12, clang 64 -> 45, uutils 46 ->
  35); the fixture's own branches had landed on code reading the
  constant register.
* **Corpus, 2026-10-04:** Firefox XUL (30.3M instructions) **90**,
  surrogate tests and other field compares, **117** with the CSEL
  consumers; librustc_driver (26.0M) 10, then 15. A raw scan finds 562
  `and ; mov ; cmp` triples that qualify before the proofs; the rest
  feed a CSEL or a CCMP, or keep a register live across the branch.
  LLVM 23 emits the four-instruction form; the fold is proposed for
  it on the `aarch64-and-mask-cmp-ubfx` branch.
* **Verification.** `test_and_mov_cmp_ubfx` (11 word-level cases) and
  `fixtures/and_mov_cmp_ubfx.s`.

## MOV + ADD/SUB foldable to the original source

* An in-place ADD/SUB immediate on a register the previous
  instruction copied can read the copy's source instead, and the copy
  deletes:

  ```
  mov x19, x29          ->  sub x19, x29, #0x48
  sub x19, x19, #0x48
  ```

* **The deadness argument is structural, not scanned.** The consumer
  overwrites the destination, so the copied value's only reader is
  the consumer itself: adjacency rules out an intervening read, the
  central side-entry gate rules out a branch onto the consumer, and
  MOV and non-S ADD/SUB leave NZCV alone. Unlike the immediate-form
  fold above, whose constant register must be proven dead by the
  forward scan, nothing defers.
* Two producer spellings, per the recall rule: the canonical GPR copy
  `ORR Rd, ZR, Rm`, and the SP-read alias `ADD Rd, SP, #0` (`mov Rd,
  sp`), whose source drops straight into ADD/SUB's own Rn = 31-is-SP
  encoding. SP-writing movs do not open: deleting one changes which
  values SP transiently holds, and an asynchronous observer (signal,
  profiler) can see the transient. Copies from ZR are constant
  materializations (the MOV #0 and cheap-constant rows' territory).
* Width follows the copy-chain rule: an X consumer of a W copy would
  observe the zeroed upper half, which the original source does not
  hold; a W consumer of an X copy reads the low half of the same
  value and folds. The consumer keeps its immediate unchanged --
  shifted or not -- so encodability is inherited rather than tested.
  `#0` consumers stay in the ADD/SUB #0 row, and the S-variants are
  excluded with the shared non-flag-setting decoder.
* The corpus is JIT code, not the Mach-O sweep: the shape came out of
  adjacent-pair mining of SpiderMonkey's JetStream 3 dump (54.7M JIT
  instructions, converted by `tools/smdump2elf.py`), and the realized
  count there is **126,224** -- 120,822 in the Baseline tier, nearly
  all one emitter, the
  frame-pointer helper `mov x19, x29 ; sub x19, x19, #0x48` that runs
  before every VM call, plus 5,342 in Ion (the pseudo-SP
  re-derivation `mov x20, sp ; add x20, x20, #imm` and relatives).
  The AOT counterpoint is exact: `/bin/bash`, `/usr/bin/ssh` and
  `/usr/lib/dyld` carry **0** instances between them -- LLVM's copy
  propagation never leaves the shape behind, so this is a JIT-emitter
  check.

## MOV to SP overwritten unread

* A MOV to SP whose value the very next instruction overwrites
  without reading it is dead at the data-flow level:

  ```
  mov sp, x20           ->  delete
  sub sp, x20, #0x10        (reads x20, not sp)
  ```

* **The finding deletes the first instruction of the pair, so the
  side-entry gate does not apply.** Every other two-instruction fold
  replaces the window and must suppress when the second slot is a
  branch target; here a side entry skips the MOV on that path anyway,
  so the finding is a single-instruction window, immune by
  construction -- the fixture pins a branch onto the overwriter to
  hold the distinction, and the realized corpus count comes out
  *above* the pair-mined estimate for exactly this reason (the miner
  skipped branch-target pairs; the check correctly keeps them).
* **SP is why the rewrite is advisory rather than mechanical.** For an
  ordinary register the deletion would be unconditional: a signal
  handler can observe any GPR through ucontext, but nothing may depend
  on the register state of asynchronously interrupted code -- the
  model under which every compiler deletes dead code. SP is
  load-bearing rather than merely observable: the kernel writes the
  signal frame below it, so the one-instruction transient the deletion
  removes participates in delivery itself. Whether the older SP value
  is still at-or-below live data is the runtime's stack-discipline
  invariant, which no two-instruction window proves, and the finding
  text carries that caveat. This is the same asymmetry that keeps SP
  writes out of the ZR-operand and copy-fold checks.
* Scope matches the measured population. Producers are the MOV (to SP)
  alias `ADD/SUB SP, Rn, #0`; killers are ADD/SUB immediate writing SP
  without reading it (`Rd = 31`, `Rn != 31`, any immediate). A killer
  with `#0` is itself the next producer, so a run of duplicate syncs
  reports one finding per dead link. Recorded rather than done:
  ADD/SUB (extended register) SP destinations, non-MOV SP-writing
  producers (a pre-sync `sub sp, x20, #8` overwritten by a sync), and
  a gap-tolerant window across instructions that touch neither SP nor
  control flow.
* The population is JIT sync traffic: SpiderMonkey's pseudo-SP
  discipline emits `sp = x20` defensively from independent
  macro-assembler helpers, and adjacent helpers collide. JetStream 3
  corpus: **78,156** findings (47,355 Baseline, 30,778 Ion, 23
  trampoline) against a pair-mined estimate of 75,392; the Octane-era
  estimate was ~3.3K, the suite mix explaining the gap. AOT is not
  quite zero this time: `/bin/bash` and `/usr/bin/ssh` carry none, but
  `/usr/lib/dyld` has exactly one -- `mov sp, x8 ; sub sp, x29, #0x50`
  in `RemoteNotificationResponder::notifyMonitorOfImageListChanges`,
  an alloca-restore immediately re-derived from the frame pointer.

## Value already in its register (local value numbering)

* An instruction that writes a value its destination already holds
  changes nothing and deletes. Nothing is rewritten, so there are no
  encodability questions -- the whole problem is knowing that the value
  is already there:

  ```
  add  x16, x0, x2      ; irregexp: input + pos
  ldrb w1, [x16, #1]    ; checks that read but write none of
  cmp  w1, #0x78        ; the three registers
  b.ne fail
  add  x16, x0, x2      ->  delete; x16 still holds x0 + x2

  cmp  x26, #5          ; librustc_driver: a compare repeated
  b.lo L                ; past the branch that read it
  strb w19, [x8, #4]
  cmp  x26, #5          ->  delete; NZCV is unchanged

  mov  x19, x0          ; a copy restored across a block edge
  ldr  x1, [x1, #0x18]
  cbz  x1, L
  mov  x0, x19          ->  delete; x0 still equals x19

  mov  x16, #0xfc30     ; JavaScriptCore Baseline: the scratch
  add  x4, x25, x16     ; constant rematerialized after its use
  ldr  x2, [x29, x17]
  mov  x16, #0xfc30     ->  delete
  ```

* **Numbering.** Every GPR, SP and NZCV carries a value number, equal
  numbers meaning equal values. A pure data-processing instruction --
  ADD/SUB, the logical forms, move-wide, bitfield, EXTR, the CSEL
  family, ADC/SBC, the compares and CCMP, multiply, divide, variable
  shift, CRC32, the 1-source group, ADR/ADRP -- numbers its result from
  its operation word with the register fields cleared plus its inputs'
  numbers in field order (and NZCV's, if it reads the flags). An X-form
  MOV or ADD/SUB #0 takes its source's number, so values stay equal
  through copies (`mov x2, x1 ; add x3, x2, #8` makes a later
  `add x3, x1, #8` a recompute); a result constants determine -- MOVZ,
  MOVN, a MOVK onto a known value, an immediate logical or ADD/SUB of a
  known value, a MOV of one -- is numbered by the value itself, so
  `mov w8, #-1` and `mov x8, #0xffffffff` are one value. An instruction
  whose destination (and NZCV, for a flag setter) already carries the
  number it would assign is the finding. Keys are compared whole, never
  hashed, so two computations can never share a number by accident; the
  table remembers 64 computations per region, and forgetting one costs
  only findings (a scanner census found more than 99% of recomputes
  within 8 instructions of the original).
* **Integrity.** Anything that may write a slot gives it a fresh
  number -- `insn_gpr_write_mask`'s conservative GPR writes (writeback
  bases, the operands Capstone 5 leaves unflagged), SP writes and
  writebacks, and every flag writer the NZCV classifier or Capstone
  admits. A region ends, every number fresh, at a branch target (a
  side entry arrives with values the region never produced: this check
  deletes the SECOND instruction, so side entries are what binds it),
  after B/BL/BR/BLR/RET, an exception instruction or UDF, and at every
  system instruction but NOP, BTI, the barriers and MRS. Conditional
  branches do not end it: the fall-through keeps its registers.
* **ADR/ADRP.** A PC-relative value moves with the image, so it is
  numbered apart from absolute constants and never matches one, and
  its findings are reported under their own name, "ADR/ADRP of an
  address its register already holds": **6,279**, none of them in JIT
  code -- rustc 2,464, clang 1,982, go 928, uutils 502, bash 202,
  libcrypto 126, dyld 42, ssh 33. In LLVM output they are loads from
  different constant-pool entries that landed on one page (18 of 18
  sampled in rustc: `adrp x8, 0x64b8000 ; ldr q1, [x8, #0x620] ; adrp
  x8, 0x64b8000 ; ldr q2, [x8, #0x630]`), symbols the compiler could
  not have merged. LLVM marks such a pair with an AdrpAdrp
  optimization hint, which ld64 applied by turning the second ADRP
  into a NOP, but Apple's current linker, ld-27037.1, applies none of
  the hints: linking a two-file test, it left an AdrpAdd pair and an
  AdrpLdrGot pair unchanged with the target in range of a single
  `adr`. It also ignores `-ld_classic`, so on macOS only a different
  linker could fix them. go's are its
  assembler rematerializing a global's page into REGTMP (x27) for every
  access, the same global twice included -- a code-generation choice,
  but one no compiler flag reaches. Either way they are counted apart.
* **Left to other checks**, so no instruction is reported twice: a
  self-MOV, an in-place ADD/SUB #0 (including the ADRP + `add #0`
  relink pair, 1,432 of them in rustc, which constants would otherwise
  make a recompute), an in-place low-mask AND or MOV Wd, Wd (the
  redundant zero-extension check, whose known bits the constants often
  agree with), an adjacent X copy-back, an adjacent repeated MOV to SP,
  a compare right after the flag setter it repeats, and a repeated
  compare whose earlier twin nothing read (the dead-compare check
  deletes that one instead).
* **JIT patch sites.** A MOVK that changes nothing, and a MOVZ/MOVN the
  next word continues with a MOVK, are never reported. JavaScriptCore's
  `moveWithPatch` emits fixed-length placeholder sequences --
  `mov x16, #0 ; movk x16, #0, lsl #16 ; movk x16, #0, lsl #32` -- that
  are later patched in place, and two placeholders equal in the
  snapshot need not be equal once patched (6,697 such MOVKs in the JSC
  corpus before the exclusion). For the same reason a whole MOVZ/MOVK
  chain rebuilding a constant its register holds is not a finding, even
  where the value matches: a scanner census counts 66,000 of them, all
  but a few dozen in JIT code (TODO.md).
* **Co-fire.** The folds that delete a MOV of a constant overlap this
  check both ways. A MOV rematerializing a zero its register holds, in
  front of a use that can take ZR, draws this deletion and the MOV #0
  fold's at once (5,280 sites -- two rewrites of one instruction); and a
  fold's deadness proof accepts a later recompute of the same constant
  as the overwrite that kills an earlier MOV. Each rewrite is sound
  alone, not both together. Deduplicating the first would cost the
  MOV #0 fold's own fixture most of its positives, whose fragments each
  rematerialize the zero.
* **Corpus, 2026-09-26** (166.2M instructions): **255,803** findings,
  replacing -- and subsuming -- the 9,689 of the register-register
  ADD/SUB recompute check it generalizes; no other check moved.
  * LLVM output: librustc_driver **16,891** (copies 11,237,
    cmp/tst/cmn 2,943, `mov #imm` 1,912), clang **15,785** (copies
    10,716, cmp/tst 3,855, `mov #imm` 866), libcrypto 998, uutils 845,
    go 463, bash 204, dyld 165, ssh 110. About half the copies (rustc
    4,817, clang 5,726) move an argument back from the callee-saved
    register it was parked in, before a call, on a path that never
    clobbered the argument; the pairs straddle a branch, and
    MachineCopyPropagation works a block at a time. The compares are
    one test repeated after the branch that consumed it.
  * JavaScriptCore, JetStream 3: **152,866** -- Baseline 96,809,
    WasmBBQ 34,954, DFG 8,015, DFGOSRExit 4,392, FTL 3,879, WasmOMG
    2,416, YarrJIT 1,568. By instruction: `mov #imm` 86,390 (the
    MacroAssembler rematerializing its x16/x17 scratch constants), ADD
    49,664 (Baseline's `add x4, x25, #k` metadata pointer formed twice
    around a load, WasmBBQ's `add x17, x22, #off` memory address),
    cmp 9,325, ORR 2,555 (the tag register rebuilt: `orr x28, x27,
    #2`).
  * SpiderMonkey, JetStream 3: Ion **30,763** (17,191 are `mov sp,
    x20` resynchronizing a stack pointer nothing moved; `mov #imm`
    10,130; ASR 1,274), Baseline 12,380 (`mov sp` 6,631, `mov #imm`
    3,868, ASR 1,684), RegExp 14,349 (12,360 ADD -- irregexp's
    lookahead, the old check's 8,836 among them), Other 510; Octane
    6,115. V8, Octane: 3,359 (cmp 1,721, `mov #imm` 889, ADD 615).
* **Verification.** `test_value_recompute` (the old check's cases, the
  S-variant one now a positive, and 35 word-level cases covering every
  exclusion), `fixtures/value_recompute.s`, and `tools/rwfuzz lvn`,
  which plants exact recomputes, second spellings of a constant,
  copy-backs and values equal through a copy behind random gaps:
  100,000 programs, 177,326 deletions executed, 0 mismatches. Its
  control arm, deleting an unflagged instruction whose word ran within
  six slots, changed the result in 35,324 of 86,395 cases, and builds
  with one proof removed each -- the write invalidation, the
  branch-target reset, the flags input to a key, the reset at calls,
  a W copy taken for a copy -- mismatched within 5,000 programs.
  ASan/UBSan clean; the unit tests pass against Capstone 6.0.0-Alpha11.
* Not covered: FP and SIMD registers, values through memory (a store's
  value reloaded), and the rebuilt MOVZ/MOVK chains above; see TODO.md.

## Register write overwritten unread

* A pure register write whose value is overwritten before any
  instruction reads it did nothing, and deletes:

  ```
  add  x4, x25, x16     ; JavaScriptCore Baseline: a metadata pointer
  ldur x2, [x29, #-0xa8]
  mov  x16, #0x3898
  add  x4, x25, x16     ->  delete the first ADD

  sub  w4, w4, #8       ; SpiderMonkey Ion
  ldr  w4, [x10, #4]    ->  delete the SUB

  mov  x4, #0           ; V8: zeroed, then loaded from the constant pool
  ldr  w4, #literal     ->  delete the MOV
  ```

* **Producers** are the GPR writes `check_value_recompute` decodes --
  ADD/SUB, the logical forms, move-wide, bitfield, EXTR, the CSEL
  family, ADC/SBC, multiply, divide, variable shift, CRC32, the
  1-source group, ADR/ADRP -- less a flag setter (its NZCV would need a
  proof of its own), an SP write (the MOV-to-SP check's, with its
  signal-frame caveat), a write of x29 or x30 (the frame record, which
  a signal-time unwinder or profiler reads between any two
  instructions -- gc's prologue sets x29 twice on purpose, which
  accounted for 20 of go's first 100), a MOVK or the MOVZ/MOVN its next
  word continues (a JIT's patch site), and a recompute of the value the
  register already holds (the other check deletes that one).
* **The proof** is the forward register-liveness scan the deferred folds
  already use, run per register: a read keeps the value live, a write
  that does not read it first proves it dead, and anything leaving
  straight-line code -- any branch, a call, a return, an exception
  instruction, UDF, a system instruction but NOP/BTI/the barriers -- or
  thirty-two instructions without an answer leaves it unproven. A decoded
  instruction's reads and write are exact, so only the others reach the
  classifier. Deleting the FIRST instruction needs no side-entry gate: a
  path entering between the two never ran it, and the path through it
  reaches the overwrite without a read. When one instruction kills two
  pending writes (an LDP), the second finding reports on the next
  instruction.
* **Recompute pairs belong to the other check.** An overwrite that
  recomputes the value the register already holds (`add x4, x25, #0xc8
  ; ldur ; add x4, x25, #0xc8`) makes the first write dead and the
  second redundant -- one of the two can go, not both --
  and `check_value_recompute` already reports the second. In the first
  JavaScriptCore file that rule sets aside 17,744 dead writes, and
  85,833 producers are recomputes the other check claims: the scratch
  census that ranked this check, which could only recognize exact
  recomputes, constants and copy-backs, overestimated what was left
  for it about fourfold.
* **The shared classifier had three holes**, all found by this check's
  findings and all closed conservatively for every check that proves a
  register dead: an operand Capstone 5 gives no access flags was not
  read -- the SVE forms it decodes (`add w20, w29, #1 ; mov w19, w29 ;
  index z16.s, w20, #1 ; ... ; lsr x20, x29, #32` in OpenSSL's SVE
  ChaCha20), MTE's IRG (`mov w8, #1 ; irg x22, x22, x8` in dyld's
  allocator) and the FP16 `fmov h2, w11` (rustc) all read a GPR that
  way; BC.cond, whose bit 4 the branch mask pinned, was not a branch;
  and an exception instruction was not a terminator, though a system
  call reads its number and argument registers. The eleven false
  findings those holes made are gone, the exhaustive 2^32 register
  sweep still reports no violation, and no other check's count moved.
* The 2026-08 sweep closed "pure write immediately clobbered" at four
  sites, all go assembler templates -- right for compiled code, where
  dead-code elimination runs after register allocation. The population
  is in JIT code.
* **Corpus, 2026-09-26** (166.2M instructions): **14,195** findings, no
  other check moved. JavaScriptCore 7,923 -- DFG 3,958 (a register
  zeroed, then reloaded by an LDP), DFG and FTL OSR exits 2,095 (the
  tag register rebuilt with `orr x28, x27, #2` and then restored from
  the frame), YarrJIT 1,209, Baseline 340, WasmOMG 182, FTL 77, WasmBBQ
  62. V8 3,255 (a register zeroed or copied, then loaded from the
  constant pool or overwritten by the next MOV). SpiderMonkey Ion 2,610
  (2,254 `sub wN, wN, #k ; ldr wN, [...]`), Baseline 168, Octane 92,
  RegExp 36, Other 23. go 80; rustc 3, clang 3, libcrypto 2 (OpenSSL's
  AES-XTS perlasm: `mov w6, w5 ; ld1 ; subs ; add w6, w5, #2`). About
  3% more scan time.
* **GCC's stack-protector clear stays.** GCC's canary templates end by
  wiping the guard from the register that carried it -- `ldr xN,
  <guard> ; str xN, [sp, #slot] ; mov xN, #0` in the prologue, `ldr
  xN, <guard> ; subs xA, xA, xN ; mov xN, #0` before the epilogue's
  `b.ne` -- so that no later spill or core dump holds it. The
  prologue's clear is usually dead, the register being the next
  statement's scratch, and deleting it would undo what
  `-fstack-protector` asked for, so the three adjacent words exclude
  the MOV. On Fedora 45 that MOV was 80,004 findings, 6.8% of all in
  its linked binaries and 91% of this check's (87,471 to 7,467); on
  Ubuntu 26.10 57,892 (64,013 to 6,121). Every dead write in Fedora's
  bash (99) and git (911) was one.
* **Verification.** `test_dead_write` (27 word-level cases and the
  window at 15 and 16), `fixtures/dead_write.s`, and `tools/rwfuzz
  dead`, which plants a write, a gap and an overwrite that may or may
  not read it first: 100,000 programs, 420,845 deletions executed, 0
  mismatches; the control arm, deleting an unflagged write its
  register gets again within four slots, changed the result in 84,204
  of 246,450 cases; builds with one proof removed -- reads not keeping
  the value live, the classifier skipped, flag setters admitted, the
  scan run past branches -- mismatched within 5,000 programs (5,157,
  86, 760, 706). The fixtures of 45 other checks gain the dead writes
  their back-to-back fragments contain; each was matched against the
  scanner's independent model (361 of 382 agree, the rest explained by
  the window and the exclusions above). ASan/UBSan clean; the unit
  tests pass against Capstone 6.0.0-Alpha11.

## Conditional branch decided by known values

* A conditional branch whose outcome the straight-line path to it
  already fixes is either never taken -- delete it -- or always taken
  -- make it a `b` to the same target, which also leaves the code after
  it unreachable from there:

  ```
  mov  w8, #1           ; librustc_driver: a constant the tail
  cbz  x8, L            ; duplicator left in front of its test
                        ->  delete; never taken: x8 is 0x1

  ldr  w8, [sp, #8]     ; clang: llvm::Expected's error flag,
  tbnz w8, #0, L1       ; tested again by the destructor
  str  w8, [x19]
  tbz  w8, #0, L2       ->  b L2; always taken: bit 0 of w8 is 0

  cmp  x1, #6 ; b.hs L  ; clang: a switch lowered to a compare tree
  cmp  x1, #4 ; b.le L  ; whose last test its own branches decided
  cmp  x1, #5
  b.eq L                ->  b L; always taken: x1 is 0x5

  tst  x26, x19         ; JavaScriptCore FTL: a cell check repeated
  b.ne L1               ; past the branch that read it
  ldurb w0, [x26, #5]
  cmp  w0, #0x21 ; b.lo L2
  tst  x26, x19
  b.ne L3               ->  delete; never taken: the flags here
                            cannot pass ne
  ```

* **Known values.** A forward engine (the `kv_*` functions in
  armlint.c) keeps, for every GPR, the bits known to be zero and known
  to be one and the unsigned and signed range of its W and X views.
  The facts come from constants -- MOVZ/MOVN, a logical immediate from
  ZR, and any result a decoded instruction computes from known inputs:
  ADD/SUB in every form, the logical forms, the bitfield moves, EXTR,
  the multiplies and divides, the variable shifts, the CSSC min/max
  and the 1-source group; from producers that pin bits but not the
  value -- an AND, a bitfield extract or shift, a narrow or W-form load
  (the zeroing-producer table the redundant zero-extension check
  uses), any W-form write, a CSET (0 or 1), a CSEL (what its two
  sources agree on); from producers that bound the signed range but pin
  no bit -- an SBFM (SXTB/SXTH/SXTW, ASR, SBFX/SBFIZ), whose result is an
  S-bit signed value, and a sign-extending load (LDRSB/LDRSH/LDRSW in any
  addressing mode); from copies, an X-form MOV carrying all of its
  source's facts and a W-form one its W view; and from the fall-through
  edge of every conditional branch: CBZ that its register is not zero,
  CBNZ that it is, TBZ that the bit is set, TBNZ that it is clear, and
  a B.cond after a compare with an immediate or with a register whose
  value is known (CMP/CMN/TST, or SUBS/ADDS/ANDS) a bound on the
  register compared. For NZCV the engine keeps the set of the sixteen
  flag states still possible: a flag setter leaves the states its
  operation can produce -- exactly one when both operands are known;
  for a subtraction only states with Z clear, or with Z and C set and N
  and V clear; for ANDS/TST only those with C and V clear -- and every
  B.cond that falls through removes the states its condition accepts.
  A flag setter repeating an earlier one, the same word with its
  registers unwritten since, sets the same flags, so it keeps what the
  branches after the first one learned.
* **Deciding.** A CBZ/CBNZ is decided by its register's range in the
  branch's view, a TBZ/TBNZ by the bit's known value (or a range below
  it). A B.cond or BC.cond is decided first by what its flag setter's
  operation alone allows (`tst w0, #1 ; b.hs` never branches: ANDS
  clears C), then by the compare it reads with what is known of the
  register compared -- as it stands at the branch when the register is
  unwritten since the compare, so the branches between have narrowed
  it -- and last by the flag states left. The finding is the branch
  alone, with the instruction that established the deciding fact shown
  first. A branch to the next instruction is check_branch_to_next's,
  and the AL and NV conditions decide nothing worth reporting.
* **Integrity.** The facts hold on the straight-line path only. A
  region ends, every fact gone, at a branch target (a side entry
  arrives without them), after B/BL/BR/BLR/RET, an exception
  instruction or UDF, at every system instruction but NOP, BTI, the
  barriers and MRS, and at a flush -- check_value_recompute's rule. A
  conditional branch does not end it: the fall-through keeps its
  registers. Every register an instruction may write loses its fact,
  exactly the decoded result's or else whatever `insn_gpr_write_mask`
  over-reports. The engine applies an instruction's effects when the
  next one arrives, so every check reading it sees the state before
  the instruction at hand, wherever it sits in the registry. An
  indirect branch's targets (a jump table's cases) are invisible to the
  target map, as they are to every check that trusts it.
* **JIT patch sites.** A value a MOVK builds is known only when the
  links back to the MOVZ/MOVN are the minimal encoding of the result
  (the MOVZ/MOVK chain check's rule): a JIT's patchable constant is a
  fixed-length MOVZ/MOVK sequence, longer than its placeholder needs
  (JSC's `mov x16, #0 ; movk x16, #0, lsl #16 ; ...`), and a snapshot
  shows the placeholder, not the value the sequence holds once patched
  (check_value_recompute excludes those sequences for the same reason).
  A minimal chain is a constant -- SpiderMonkey Baseline boxes its
  constants as `mov x2, #1 ; movk x2, #0xfff9, lsl #48` and then tests
  the payload -- and decides as a MOVZ does. ADR/ADRP values move with
  the image and are not tracked either.
* **Selects.** The engine decides a CSEL's condition as readily as a
  branch's, but only branches are reported. SpiderMonkey's string
  loads under `spectreStringMitigations` follow a branch with a CSEL on
  the same condition (`tst w16, #0x40 ; b.ne L ; ldr x16, [x4, #8] ;
  csel x7, x16, x7, eq`): architecturally decided, and there to stay
  data-dependent under misspeculation. A census counted 18,028 of those
  in SpiderMonkey, 17,118 in Ion; see TODO.md for the rest.
* **Corpus, 2026-09-26** (166.2M instructions): **18,399** findings,
  12,129 never taken and 6,270 always taken; no other check moved;
  about 1% more scan time on librustc_driver and 4% on the JSC dump.
  * LLVM output **8,344**: librustc_driver 4,546, clang 3,187, uutils
    580, libcrypto 17, bash 7, dyld 4, ssh 3. Decided by an exact value
    3,787, by known bits 2,052, by a compare against a known operand
    that no value of the register can pass or fail 1,082 (`mov x11,
    #0 ; cmp x10, x11 ; b.hs`: a loop's first iteration peeled with its
    counter at zero), by flags an earlier branch narrowed 612 (a
    compare repeated past the branch that read it; DenseMap's iterator
    testing `ptr != end` again), by a nonzero register 438, a range
    296, a TST mask 77. Most are the residue of tail duplication and
    block placement: a block that sets a constant, duplicated in front
    of the block that tests it after the passes that fold such branches
    have run; clang-24 even has `cbz xzr` and `cbnz xzr`. Machine IR has
    no jump threading after register allocation, which is where the
    fix belongs.
  * Go **400**: 252 decided by a nonzero register, a CBZ repeated with
    nothing writing its register between; most of the rest other tests
    repeated, gc's write-barrier flag among them.
  * JavaScriptCore, JetStream 3: **7,422** -- DFG 3,763, FTL 2,058,
    WasmOMG 1,023, Baseline 352, YarrJIT 117, WasmBBQ 109. By flags an
    earlier branch narrowed 3,428 (a cell or type check repeated on an
    unchanged register: `tst x0, x19 ; b.ne` twice), by an exact value
    2,588 (checks run on constant operands: `orr w3, wzr, #7 ; adds w3,
    w3, #0x15 ; b.vs ; ... ; cbnz w3`, a size class computed from a
    constant size).
  * SpiderMonkey, JetStream 3: **1,063** -- Ion 594 (dispatching on the
    type tag of a value it has just boxed with a partly known tag),
    Baseline 407 (boxing an int32, then comparing the result with 0 or
    with a double constant it cannot equal), RegExp 62; Octane 398.
    V8, Octane: **772** -- Maglev 553, TurboFan 200, irregexp 19: the
    sign bit of a zero-extended load tested (`ldrh w9 ; tbnz w9, #31`),
    a byte range-checked against 0xff, a constant range-checked against
    the Smi bounds (`mov x0, #0x13 ; cmp x0, x16 ; b.gt` with x16 =
    0x3fffffff).
* **Verification.** `test_branch_decided` (37 word-level cases: each
  source of a fact, each exclusion), `fixtures/branch_decided.s`, and
  `tools/rwfuzz branch`, which plants a fact -- a test or compare of a
  register, a repeated compare, a constant, a producer's bits, a TST and
  its branch -- in front of a second test, a compare, or a W compare
  against a negative constant: 100,000 programs, 63,851 rewrites
  executed (31,958 always taken), 0 mismatches. Its control arm,
  deleting an unflagged conditional branch or making it a B, changed
  the result in 100,550 of 281,722 cases, and builds with one proof
  removed each -- the branch-target reset, the write invalidation, the
  region end at calls, the view of a CBNZ W, the direction of an
  unsigned bound, the subtraction's flag states, the repeat table's
  register versions, the W view's sign -- mismatched within 5,000
  programs. The fuzzer's register values now include a zero low half
  under a nonzero top half, which the W/X distinction needs; the other
  modes stayed at 0 mismatches. ASan/UBSan clean; the unit tests pass
  against Capstone 6.0.0-Alpha11. Four fixtures of other checks gain
  the decided branches their fragments contain, and thirteen unit-test
  fragments ending in a branch their own instructions decide no longer
  count this check's finding.

## Conditional select decided by known flags

* A CSEL, CSINC, CSINV or CSNEG whose condition the path to it has
  already decided picks the same operand every time, so it is a MOV
  of that operand -- or of the else operation applied to it: ADD #1,
  MVN, NEG, and the constant when the else operand is ZR -- and the
  flag read goes:

  ```
  cmp  w9, #0x2b        ; librustc_driver: tail merging left the
  b.eq L                ; compare repeated after the branch that
  ...                   ; read it, and a CSET/CINC of the repeat
  cmp  w9, #0x2b
  cset w9, eq           ->  mov w9, #0; ne always holds: the flags here cannot fail ne
  cinc x8, x8, eq       ->  delete; x8 selects itself

  mov  w0, #-0x80000000 ; clang: a constant compared, then selected on
  cmp  w0, #0
  cset w0, eq           ->  mov w0, #0; ne always holds: w0 is 0x80000000

  tst  w0, #1
  csel w1, w2, w3, hi   ->  mov w1, w3; hi never holds: tst cannot set flags that pass hi
  ```

  A W-form select of its own register (`csinc w8, w8, w9, ne` decided
  for w8) still zeroes bits 63:32, so it is deleted only where they
  are known zero already, and otherwise left alone; `tools/rwfuzz
  all` ran the deletion from registers with their top half set.

* **The decision** is [the decided-branch check's](#conditional-branch-decided-by-known-values),
  by the same three steps on the same engine: the flag setter's
  operation alone (a TST never sets C), the compare that set the
  flags with what is known of its register -- a constant, a range a
  CBZ or an earlier branch narrowed, known bits -- and the states the
  branches before it left, which a repeated compare inherits. The
  finding is the select alone, with the instruction that settled it
  shown first.
* **Left alone on purpose.** Two shapes are decided by design, and
  the fold would undo a Spectre mitigation whose select exists to make
  a value data-dependent on a bounds check inside the speculation
  window. A select that masks a register to zero in place (`csel x16,
  x16, xzr, ls`): LLVM's jump-table hardening re-compares the index
  after the range branch and masks it -- every one of `/bin/bash`'s 18
  decided selects, `cmp x16, #0x12 ; b.hi default ; cmp x16, #0x12 ;
  csel x16, x16, xzr, ls` -- speculative load hardening masks the same
  way, and SpiderMonkey's `spectreZeroRegister` is this select on the
  compared register. And a select on flags a branch has already
  tested, whichever way: SpiderMonkey's string loads under
  `spectreStringMitigations` follow a branch with a CSEL on the same
  condition (17,118 in its Ion dump against 2 elsewhere, 2026-09-26).
  The first exclusion also costs librustc_driver 121 and clang 1
  in-place masks of the `if c { x } else { 0 }` kind, which a tool
  that cannot tell a hardening pass's output from a programmer's
  idiom accepts as the cheaper error. `csel Rd, Rn, Rn` is the
  [same-operand identity's](#csel-same-operand-identity-csel-rd-rn-rn-cond),
  Rd = ZR a discarded result, AL and NV not conditions.
* **The rewrite** is one for one; a MOV is eliminated at rename on
  Apple's cores and the select's dependency on the flag setter is
  gone either way, so the fold is the "cheaper, not shorter" kind
  until the compare it leaves unread goes too (the dead-compare
  check's finding once the rewrite is applied).
* **Corpus, 2026-10-06:** librustc_driver 627 (CSEL 292, CSET 273,
  CINC 37, CSINC 13, CSINV 6, CNEG 6; 304 decided by a known value, 63
  by the states a branch left, 54 by a range), clang 279 (CSEL 156,
  CSET 108), uutils 123, go 3, libcrypto 1, bash 0; no other check
  moved. The 2026-09-26 census counted 1,082 whose flags no branch
  had tested, LLVM 1,004. Three unit-test fragments and two fixtures
  of other checks carry the finding uncounted, since a CSET's 0-or-1
  compared with zero, or a TST before a HI select, is exactly a
  decided select.

## Operation on known values foldable to MOV #imm

* An ALU instruction every input of which is a known value computes a
  constant; when one instruction materializes it, the instruction
  becomes that MOV, and when the destination already holds it the
  instruction deletes:

  ```
  mov  w8, #1           ; librustc_driver: a bool returned from a
  and  w0, w8, #1       ; block tail duplication gave its constant
                        ->  mov w0, #0x1 (w8 is 0x1)

  mov  w1, #0xe         ; JavaScriptCore Baseline: arithmetic on a
  add  x1, x1, #1       ; constant it materialized a line earlier
                        ->  mov x1, #0xf (x1 is 0xe)

  cbnz x0, L            ; x0 is zero on the fall-through
  add  x1, x0, #5       ->  mov x1, #0x5 (x0 is 0x0)

  mov  x9, #0
  mov  x20, #0
  sub  x9, x9, x20      ->  delete; x9 already holds 0x0
  ```

* **Known inputs** come from the engine behind [the decided-branch
  check](#conditional-branch-decided-by-known-values): constants, what
  constants compute, and values a branch pinned (CBNZ's zero, the
  immediate a B.NE compared against). The operations folded are the
  ones it evaluates: ADD/SUB in every form, the logical forms, the
  bitfield moves (BFM with its destination known too), EXTR, the
  multiplies, divides and variable shifts, the CSSC min/max and the
  1-source group -- never a flag setter or reader, ADR/ADRP or a
  move-wide instruction, and never with an input that is SP or known
  only from a MOVK sequence (a JIT's patch site). At least one input
  must be a register: `sxtw x8, wzr` is an odd spelling of zero, not a
  value anything knew.
* **The rewrite.** One for one, and never worse: MOVZ, MOVN or an ORR
  immediate issues with no input to wait for. What it usually buys is
  the constant's own MOV, which the fold often leaves unread (the
  dead-write check sees that once the rewrite is applied). When the
  value needs two instructions nothing is reported.
* **Left to other checks**, so no instruction is reported twice: a
  recompute of the value the register holds (check_value_recompute,
  which reads the instruction first), a copy (check_cheap_const_copy
  folds a copy of a constant), ADD/SUB #0, `Rs, Rs` operations (the
  self-op check), Rm = ZR, an in-place zero-extension (the redundant
  zero-extension check), and a logical immediate from ZR, which is how
  a constant is spelled. The folds of a MOV'd constant into one operand
  -- MOV + ADD/SUB immediate, MOV + logic bitmask, MOV + shift, the MUL
  and UDIV strength reductions -- see the same instruction when every
  input is known, and several of their negatives hold up `mov x0, #8 ;
  mul x3, x0, x0` as the case a constant fold should take; each rewrite
  is sound alone.
* **Corpus, 2026-09-26** (166.2M instructions): **21,553** findings,
  20,530 folds and 1,023 deletions; no other check moved.
  * LLVM output **11,638**: librustc_driver 7,911 (4,781 of them an
    `and wN, wM, #1` zero-extending a bool constant a duplicated block
    set; ADD 974, ORR 893, LSL 474), clang 3,369 (AND 1,422, ADD 618,
    ORR 583), uutils 345,
    libcrypto 12, dyld 1. Tail duplication and block placement run after
    the passes that fold constants, which is why the pair survives.
  * JavaScriptCore **8,566** (JetStream 3): ADD 4,143, SUB 1,225, AND
    899, SXTW 769, LSR 657, LSL 652 -- arithmetic on constants the
    Baseline and DFG tiers materialized, and on values a B.NE pinned.
    SpiderMonkey 1,035 (Ion 932), V8 287 (178 of them deletions), Go 27.
* **Verification.** `test_const_fold` (24 word-level cases),
  `fixtures/const_fold.s`, and `tools/rwfuzz fold`, which plants one or
  two constants or a value a CBNZ or a CMP + B.NE pinned, a random gap,
  and an operation on them, and applies each rendered MOV by encoding
  it as MOVZ, MOVN or an ORR immediate: 100,000 programs, 167,631
  rewrites executed (7,528 deletions), 0 mismatches. Its control arm,
  replacing an unflagged ALU write by a MOV of a small constant, changed
  the result in 133,914 of 315,969 cases, and builds with one proof
  removed each -- the W-form mask, SUB taken for ADD, SBFM's sign bit,
  UDIV by zero, write invalidation, the branch-target reset, CBNZ W's
  view -- mismatched within 5,000 programs. ASan/UBSan clean; the unit
  tests pass against Capstone 6.0.0-Alpha11. Twelve fixtures of other
  checks gain the folds their scaffolding contains (`mov x1, #7 ; add
  x8, x1, #0x10`), and ten unit-test fragments no longer count this
  check's finding.
* **Results the known bits fix although no input is exact** (added
  2026-10-06). The engine also carries what it knows of a register
  bit by bit -- the bits an AND cleared, a shift emptied or an ORR
  set, a bit a TBZ's fall-through pinned, the 0-or-1 of a CSET -- and
  propagates it through the logical, shift and bitfield operations,
  and through additions and subtractions (below).
  When that pins every bit of a result, the result is a constant
  whatever the inputs' other bits hold:

  ```
  lsl  x5, x10, #8      ; regex-automata: the byte just shifted out
  and  x8, x5, #0xff    ->  mov x8, #0x0 (x5 has no bits outside 0xff..00)

  tbz  w8, #3, L        ; the fall-through has bit 3 set
  and  w8, w8, #8       ->  mov w8, #0x8 (w8 has bits 0x8 set)

  mov  w8, #0           ; AND with zero is zero, whatever w9 is
  cset w9, eq
  and  w0, w9, w8       ->  mov w0, #0x0 (w9 has no bits outside 0x1, w8 is 0x0)
  ```

  The input descriptions name what was known: `has no bits outside
  M` (the bits that may be set, the known zeros and the range's top
  bit folded in, as the AND no-op check puts it), `has bits B set`,
  or `is anything` for an input the result does not depend on, whose
  recorded producer is then not listed. The same one-instruction
  gate and the same exclusions apply. Corpus: librustc_driver +231
  folds and +41 deletions (165 of them an AND, 64 an LSR, 27 a UBFX),
  clang +139 and +18 (124 AND), uutils +27 and +2, libcrypto +1 -- the
  2026-09-26 probe's census (571 across the corpus) within a few
  sites, and no other check moved. By what was known: rustc 137
  zero-confined inputs, 49 with set bits, 86 inputs that did not
  matter; clang 60, 45 and 52. Unit tests hold up the three shapes
  above and a result with a bit left unknown; five older fragments
  that AND disjoint fields to zero, shift a field out, or AND with a
  zero register now carry this fold uncounted, since that is exactly
  what they compute.
* **Known bits through ADD and SUB** (added 2026-12-03). A sum or a
  difference of operands that are not exact still has known bits: an
  aligned pointer plus a multiple of its alignment is aligned, a
  byte plus 1 has nothing above bit 8.

  ```
  and  x9, x9, #~7
  add  x9, x9, #16      ; the low three bits stay zero
  and  x9, x9, #~7      ->  delete (x9 has no bits outside ~7)
  ```

  Every way of filling in the operands' unknown bits gives a sum
  between the least one, the known ones alone, and the greatest, the
  unknown bits all set. A result bit is known where neither operand's
  bit at that position is unknown and those two sums agree there: a
  carry into the position that differs between two fillings would
  differ between the extremes too. This is the transfer function of
  Dougall Johnson's ["Addition with Unknown
  Bits"](https://dougallj.wordpress.com/2020/01/13/bit-twiddling-addition-with-unknown-bits/);
  LLVM's `KnownBits::computeForAddSub` computes the same. A
  subtraction adds the complement, which swaps the known zeros and
  ones, and a carry of 1. The immediate and shifted-register forms
  and their flag-setting twins are read; the extended-register form
  is not, and the immediate form's register 31 is SP, of which
  nothing is known. The facts feed every check on the engine --
  decided branches, known-value folds, the AND no-op. Corpus:
  librustc_driver +154 findings (59 folds to a MOV, 58 branches
  always and 35 never taken, 2 AND no-ops), libxul +27, V8 +23,
  SpiderMonkey's wasm code +15, clang +3; no finding lost.

## AND/UBFX that known bits make a no-op

* An AND with an immediate, or a UBFX from bit 0 (UXTB and UXTH among
  them), whose input the known bits already confine to the mask clears
  nothing. In place it deletes; out of place it becomes a copy:

  ```
  tst  x9, #3           ; librustc_driver: a tagged pointer's tag
  b.ne L                ; tested, then cleared
  and  x9, x9, #~3      ->  delete (x9 has no bits outside the mask)

  ldrb w1, [x0, x2]     ; SpiderMonkey irregexp: a character
  cmp  w1, #0x7a        ; checked against 'z', then masked to index
  b.gt L                ; a 128-entry table
  and  w5, w1, #0x7f    ->  mov w5, w1

  and  w4, w4, #4       ; JavaScriptCore DFG: a flag bit masked
  ...                   ; again after unrelated work
  and  w4, w4, #4       ->  delete

  ldrb w2, [x2]         ; go: a byte ANDed with a bit, then
  and  x1, x2, x1       ; truncated to eight bits
  ubfx x1, x1, #0, #8   ->  delete
  ```

* **The bits.** The input's possible bits are those neither its
  known-zero bits nor its range exclude, from the engine behind [the
  decided-branch check](#conditional-branch-decided-by-known-values):
  a zeroing producer (an AND, a bitfield extract, a narrow or W-form
  load, any W-form write, a CSET, a CSEL of two bounded values, an
  ADD or SUB that leaves bits of its operands known, an RBIT, REV16,
  REV32 or REV, which carry the known bits where they move the value's),
  the fall-through of a TST + B.NE, a TBNZ or a compare, a copy. When all
  of them lie inside the mask the operation passes its input through.
  A W form in place deletes only when the register's top half is
  already zero (known bits, or an X range below 2^32), because the
  instruction clears that half too; out of place `mov Wd, Wn` moves the
  same 32 bits.
* **Left to other checks:** a known value (check_const_fold folds it
  to a MOV of the result), an X-form keep-the-low-half mask out of
  place (check_and_lo32_mov's `mov Wd, Wn`), a mask or extract directly
  after the AND, bitfield operation or W-form copy that bounded its
  input (the AND/extend chain and the shift + AND extraction fold
  those pairs whole), and an
  in-place zero-extension the redundant zero-extension check reports.
  This check runs just before that one, whose per-register facts at
  that point still describe the input, and defers exactly when it
  would fire -- so the facts that only this engine has, from branches
  and from sources further back, still report.
* **Corpus, 2026-09-26** (166.2M instructions): **7,947** findings, no
  other check moved; 3,690 delete and 4,257 become copies.
  * LLVM output **5,046**: librustc_driver 3,070 (facts from a branch
    2,089 -- a tag or range test before the mask; a load 400; a CSET
    332, the `cset w8, lt ; and w0, w8, #1` of a bool returned from
    another block), clang 1,894 (branches 927, CSET 429, loads 340),
    uutils 73, bash 4, libcrypto 3, dyld 2.
  * JavaScriptCore **2,230**, nearly all a mask re-applied to a value
    an earlier AND already masked (1,910 deletions). SpiderMonkey
    **527**, 487 of them irregexp's character-table index masked after
    its range check; V8 62; Go 82 (a bitmap byte test truncated to
    eight bits).
* **Verification.** `test_and_known_noop` (16 word-level cases),
  `fixtures/and_known_noop.s`, and `tools/rwfuzz and`, which bounds a
  register -- by a producer, a TST + B.NE, a TBNZ or a CMP + B.HS, now
  and then a producer and a branch together -- then masks it in place
  or not, with a low mask, a clear-low mask, a single bit or a UBFX,
  sometimes stopping at the bit the TBNZ found clear: 100,000 programs,
  26,849 rewrites executed (7,475 deletions), 0 mismatches. Its control
  arm, making an unflagged AND/UBFX the copy (or deleting it in place),
  changed the result in 83,766 of 202,193 cases, and builds with one
  proof removed each -- the W form's top half, the mask test, a TBNZ's
  fact over-reported, the branch-target reset, write invalidation --
  mismatched within 5,000 programs. ASan/UBSan clean; the unit tests
  pass against Capstone 6.0.0-Alpha11; no other fixture changed.
* Not covered: an out-of-place copy whose producer could write the
  destination itself (`cset w0, lt` rather than `cset w8, lt ; mov w0,
  w8`) -- a retargeting that needs the source register dead.
* **Through a byte swap, 2026-12-08.** GCC 14 masks the result of a
  16-bit byte swap even when the swapped value was a halfword load
  (GCC PR 122592), the shape of every big-endian 16-bit read:
  `ldrh w10, [x5], #2 ; rev16 w10, w10 ; and w10, w10, #0xffff`. The
  engine had left RBIT/REV16/REV32/REV results unknown; it now moves
  the known bits with the value's. Debian 13 on the Pi 5: 11,418 more
  findings (17,505 -> 28,923), harfbuzz-subset 1,796, harfbuzz 1,521,
  libavcodec 1,193, libswscale 400, libfreetype 307. Firefox XUL: 140
  more, and 2 more never-taken branches, a switch over a swapped
  halfword now known not negative. librustc_driver: 14 more. Nothing
  else changed. rwfuzz's and mode follows a producer with one of the
  four now and then; treating them as passing the known bits through
  unmoved gives 770 mismatches.
* **After ORR or EOR, 2026-12-08.** The pair exclusion matched every
  logical immediate, so a mask directly after an ORR or EOR immediate
  was dropped, though an ORR or EOR bounds nothing. GCC PR 77729's
  lowercased byte is the shape:

  ```
  ldrb w0, [x1]
  orr  w0, w0, #0x20
  uxtb w0, w0           ->  delete
  ```

  Limiting the exclusion to AND and ANDS adds 2,027 findings on Debian
  13's 3,990 files (28,923 to 30,950), 13 on Firefox's XUL and 4 on
  librustc_driver; no other check's count moved. Three word-level
  cases and two fixture positives cover it; `tools/rwfuzz and` now puts
  an ORR or EOR of a low mask or one bit directly before the mask in a
  quarter of its programs: 100,000 programs, 20,907 rewrites executed
  (17,586 with the exclusion as it was), 0 mismatches.

## MOV + AND/ORR/EOR/ANDS (or BIC/ORN/EON/BICS) foldable to bitmask immediate

* `mov xc, #C ; and xd, xn, xc` instead of `and xd, xn, #C` when
  `C` is a valid AArch64 bitmask immediate (a rotated run of
  consecutive 1s at one of esize=2/4/8/16/32/64). Same for
  `ORR`, `EOR`, and `ANDS` -- and the `TST` alias (`ANDS` with
  `Rd == ZR`).
* The N = 1 family has no immediate form itself, but computes
  `Rn op NOT(Rm)` -- so when the *inverted* operand is the
  constant, the NOT folds into it and the direct-form immediate
  applies: `mov xc, #C ; bic xd, xn, xc` -> `and xd, xn, #~C`
  when `~C` (at the operation width) is a bitmask immediate.
  Same for `ORN -> ORR`, `EON -> EOR`, `BICS -> ANDS` (NZCV
  matches exactly: A64 logical S-ops set N/Z from the result and
  C = V = 0 in both register and immediate forms), and the
  `TST #~C` alias for `BICS` with `Rd == ZR`. Reported under the
  separate name "MOV + BIC/ORN/EON foldable to bitmask
  immediate".
* Reuses `is_bitmask_immediate` as the encodability predicate; 0
  and the all-ones-at-width are not bitmask immediates, so those
  trivial constants naturally skip on either side of the
  complement.
* AND/ORR/EOR/ANDS are commutative; either Rn or Rm may be the
  MOV destination. BIC/ORN/EON/BICS invert Rm only, so the
  constant must be Rm: `bic xd, xc, xm` computes `C & ~xm`,
  which has no immediate form. Shares the MUL check's
  dead-constant caveat.
* The surviving operand must not be the MOV destination itself
  (`mov xc, #C ; and xd, xc, xc`): the suggested immediate form
  would still read `xc`, so the MOV could never be deleted and
  the rewrite saves nothing. Those shapes are left to the
  self-op identity check.

## MOV + AND/ORR/EOR/ANDS (or BIC/ORN/EON/BICS) foldable to two logical immediates

* The shape above when no one immediate encodes the constant but two
  do, combined by the operation itself:

  ```
  movz w16, #0x10            ; JavaScriptCore, 0x40010
  movk w16, #0x4, lsl #16
  tst  w17, w16              ->  and w16, w17, #0x7fff0
                                 tst w16, #0xfffc001f
  ```

  LLVM's `AArch64MIPeepholeOpt` makes the same rewrite on its MIR,
  and armlint splits the constant as it does:
  * AND, ANDS and TST (`splitBitmaskImm`, LLVM since 2021): the run of
    ones from the constant's lowest set bit to its highest, which
    always encodes, intersected with the constant plus every bit
    outside that run. `0x40010` is `0x7fff0 & 0xfffc001f`.
  * ORR and EOR (`splitDisjointBitmaskImm`, since August 2025): the
    constant's lowest run of ones and the rest. They are disjoint, so
    their OR and their EOR are both the constant: `0xfffe800000000000`
    is `0x800000000000 | 0xfffe000000000000`.
  * BIC, ORN, EON and BICS split `~C` the same way, as the
    one-immediate fold complements it.
* The first operation writes Rd and the second reads it back; ANDS
  sets the flags with the second. TST writes no register, so the first
  mask goes to the constant's register, which the deletion has to
  prove dead anyway.
* Not where one instruction builds the constant, which is LLVM's
  condition too: the MOV and the operation are two instructions
  already. Not where the known-value engine makes one mask equivalent
  either, which is the next section's one-instruction rewrite.
* Soundness and the deferral are the one-immediate fold's: the rewrite
  deletes the chain, so the constant's register must be dead.
* What it saves: the chain's length less one, and the register.
* Corpus: over the chain check's corpus (clang-24, librustc_driver,
  Firefox's `XUL`, go, libcrypto, dyld, bash and ssh, and
  SpiderMonkey's and JavaScriptCore's JetStream 3 output), 1,900
  sites, 1,969 instructions, and `llc` splits each of their constants
  into the same two immediates. JavaScriptCore has 1,250, 991 of them
  that `tst` of `0x40010`. librustc_driver has 295, 238 of them
  W ANDs; clang-24 209; `XUL` 107, 48 of them X ORRs; SpiderMonkey
  29; go 5; dyld and bash 2 each; libcrypto 1. LLVM declines a
  constant with a second use, and its ORR/EOR split is recent; which
  of those left each compiled site is not measured.

## MOV + AND/TST that known bits make a bitmask immediate

* The shape above when the constant is *not* a bitmask immediate but
  the known-value engine confines the other operand, so that one is
  equivalent:

  ```
  cmp  w25, #0x80       ; Firefox: an ASCII character (b.hs leaves
  b.hs L                ; w25 below 0x80)
  mov  w8, #0x5f        ; folded to upper case: 0x5f = 0b1011111 is
  and  w8, w25, w8      ; not a bitmask immediate...
                        ->  and w8, w25, #0xffffffdf (bit 7 and up are
                            zero anyway, so the mask may keep them)
  and  w8, w8, #7       ; a three-bit field tested for two bits
  mov  w9, #5
  tst  w8, w9           ->  tst w8, #0xfffffffd
  ```

* **The bits.** A result bit where the input is known zero is zero
  whatever the mask says, so the mask is free there; it must agree
  with the constant on every bit the input may have set (its
  known-zero bits and its range, as [the no-op AND
  check](#andubfx-that-known-bits-make-a-no-op) reads them). Every
  encodable immediate is tried; a full-width run is preferred to a
  replicated one (`0xfffffffd` over `0x55555555`), then the fewest
  differing bits. BIC/BICS fold through the complement as the sibling
  does, and may land on a smaller immediate (`bic` of 5 on three bits
  is `and #0x2`). ORR and EOR have no free bits: the input's zero bits
  pass the constant's through.
* **What it takes.** The gap in the constant has to be the only gap
  over the bits the input may have set, so a byte with a `mov #5`
  mask does not qualify (bits 3..7 are open and must stay clear): the
  input's bound has to end at the constant's top bit, or the free
  bits must let the run wrap. That is rarer than the immediate-misfit
  audit's "if bits k+ are known clear" hint suggests, which counts the
  constant alone.
* **Left to other checks:** a bitmask constant (the sibling fold), a
  known value (check_const_fold), a result that is always zero.
* **Corpus, 2026-10-04:** Firefox XUL (30.3M instructions) **22**,
  mostly a character bounded by a compare or TBNZ then masked; no
  other check moved.
* **Verification.** `test_mov_logic_known_bits` (13 word-level
  cases) and `fixtures/mov_logic_known_bits.s`.

## MOV + CCMP/CCMN foldable to immediate form

* `mov x8, #5 ; ccmp x0, x8, #0, ne` instead of
  `ccmp x0, #5, #0, ne`. The conditional compares have a register and
  an immediate form; a materialized constant in `[0, 31]` -- the
  immediate form's unsigned `imm5` -- feeding the register form's `Rm`
  is the immediate form spelled in two instructions. Same for `CCMN`;
  the `#nzcv` literal and the condition carry over verbatim.
* Reuses the MOVZ/MOVK chain state, but unlike the strength
  reductions the consumer rewrite alone saves nothing (the register
  and immediate conditional compares cost the same), so the finding
  is emitted only after the same forward register-liveness scan as
  the [`MOV #0` fold](#mov-0--use-foldable-to-zr) proves the constant
  register dead. A conditional compare writes only NZCV -- it can
  never kill the constant itself -- so the finding always defers.
* Not commutative: only `Rm` (the subtrahend for `CCMP`, the addend
  for `CCMN`) has an immediate slot, so a chain feeding `Rn` is not
  folded -- the reversed compare has no encoding. The surviving `Rn`
  must not be the constant register (the rewrite would still read it)
  nor ZR (a degenerate compare-against-zero idiom). Width (W vs X) of
  the chain must match the compare's.
* A non-negative `C` outside `[0, 31]` has no immediate form and is
  skipped. A NEGATIVE constant whose magnitude fits imm5 folds
  *sign-crossed* into the opposite compare -- `mov x8, #-7 ;
  ccmp Rn, x8, #nzcv, cond` -> `ccmn Rn, #7, #nzcv, cond`, and
  symmetrically `ccmn` -> `ccmp` -- reported as "MOV + CCMP/CCMN
  foldable to sign-crossed immediate form". The NZCV agree exactly:
  when the condition holds, the compare of `-C` and the opposite
  compare of `#C` perform the identical 65-bit sum, and when it
  fails both set the carried-over `#nzcv` literal.

## CMP + CCMP chain decidable by one compare

* `cmp w9, #0xfe ; ccmp w9, #0x15, #0x0, ne ; b.eq L` tests
  x != 254 and then x == 21 -- which is x == 21, the first test
  implied by the second -- so `cmp w9, #0x15 ; b.eq L` does it with
  one compare fewer. librustc_driver carries this exact chain
  496 times: one attribute test in `rustc_ast`
  (`Attribute::may_have_doc_links`, `doc_str_and_fragment_kind` and
  the visitors they are inlined into), which LLVM builds from two
  branches without asking whether one implies the other.
* The shape: a `CMP`/`CMN Rn, #imm12` (unshifted), one or more
  `CCMP`/`CCMN Rn, #imm5` of the same register at the same width, and
  directly after them a `B.cond` or a `CSEL`/`CSINC`/`CSINV`/`CSNEG`
  (aliases included) -- up to four compares, one finding line each.
* The equivalence is decided exactly, not sampled. Compare each link
  with the value it tests: `k` for `CMP #k`, `-k` for `CMN #k`. Over
  the register's range a compare's NZCV changes only at `v`, `v + 1`,
  `v + 2^(w-1)` and `2^(w-1)`, so any condition of the chain's flags
  is constant between consecutive boundaries, and evaluating the
  chain and a candidate at every boundary either can have, and their
  neighbours, compares them everywhere. The candidates are the values
  within two of a chain value, and zero -- an imm12 compare can only
  match with boundaries within one of the chain's -- each spelled
  `CMP` or `CMN` where the immediate fits, under the reader's own
  condition first and then the others. So the rewrite may change the
  constant, its spelling and the reader's condition: `cmp w8, #13 ;
  ccmp w8, #22, #4, ne ; ccmp w8, #29, #0, ne ; b.hs` tests x not in
  {13, 22} and x >= 29, which is `cmp w8, #29 ; b.hs`; `cmn w8, #1 ;
  ccmp w8, #1, #0, ne` is `cmp w8, #1`; a compare with zero under
  EQ/NE ahead of a branch renders as `CBZ`/`CBNZ`. A chain whose
  predicate is constant decides nothing and is left alone.
* Only the reader's condition survives, so NZCV must die unread
  after it: on the fall-through by the deferred scan, and for a branch
  at its target too, proven before the deferral opens by the scan the
  [CMPBR fold](#compare-and-branch-synthesis-feature-gated--m-cmpbr)
  uses -- the chain's flags are what a compiler might test again on
  the other side. That scan follows the direct branches at the target
  (B, and both edges of a CBZ/CBNZ/TBZ/TBNZ); what it still refuses
  costs librustc_driver 41 findings (682 with the fall-through proof
  alone, 57 before the scan followed branches). The `CBZ` fold proves
  its target the same way; the `B.VS` fold proves only the
  fall-through. The finding spans the chain and the reader, so a branch
  into any of them rejects it at the side-entry gate.
* Corpus (166.2M instructions, JIT dumps included): 652 findings
  and no other check moved -- librustc_driver 625, clang 23, uutils
  2, go 2, and none in the JIT dumps (SpiderMonkey emits no CCMP,
  and none of V8's or JavaScriptCore's chains reduces). The .NET 11
  census had counted 831 foldable chains in librustc_driver as a
  ceiling; of the rest, 40 put an instruction between the chain and
  its reader, which strict adjacency leaves out, and the others fail
  the NZCV proof on one edge or the other.
* Verified by execution (`tools/rwfuzz ccmp`, the harness described
  under the redundant zero-extension check): 300,000 random programs
  with planted chains of two to four compares -- small constants, and
  small register values often enough to land on the boundaries -- and
  `B.cond` or CSEL-family readers. Each of the 135,281 rewrites
  armlint reported (37,749 with a branch reader), applied as its
  rendering says, ran natively against the original on six random
  states with identical `x0..x7` and NZCV every time. Rewriting the
  824,766 chains armlint refused to their last compare changed the
  result 340,474 times, and builds without either NZCV proof, with
  a sparser equivalence sample, or rendering an inverted alias's
  condition uninverted fail within 3,000 programs.

## B.cond over one instruction foldable into a conditional select

* `cmp x10, x9 ; b.ge L ; mov x10, x9 ; L:` keeps x10 when it is
  already at least x9 and otherwise copies x9 into it -- a maximum,
  which `cmp x10, x9 ; csel x10, x10, x9, ge` computes with one
  instruction and no branch. This is V8 Maglev's return sequence,
  clamping the argument count to free to the formal parameter count,
  once per return (Sparkplug's twin has used CSEL since 2024).
  SpiderMonkey's wasm baseline compiler spells `select` the same way
  (`cmp ; b.lo L ; mov Rd, Rm ; L:`) and a float compare as
  `mov w0, #1 ; fcmp ; b.ge L ; mov w0, #0 ; L:`, which is
  `fcmp ; csel w0, w0, wzr, ge` and, given the preceding MOV, a CSET.
* The shape: a `B.cond` to the instruction after next (imm19 = 2) and,
  between them, one of seven instructions a select spells with Rd kept
  under the branch's condition: `mov Rd, Rm` -> `csel Rd, Rd, Rm,
  cond`; `mov Rd, #0` (MOVZ, or a MOV from ZR) -> `csel Rd, Rd, zr,
  cond`; `mov Rd, #1` -> `csinc Rd, Rd, zr, cond`; `mov Rd, #-1` (MOVN
  #0) -> `csinv Rd, Rd, zr, cond`; `add Rd, Rd, #1` -> `cinc Rd, Rd,
  !cond`; `neg Rd, Rd` -> `cneg Rd, Rd, !cond`; `mvn Rd, Rd` -> `cinv
  Rd, Rd, !cond`. The three aliases are CSINC/CSNEG/CSINV of Rd with
  itself under the inverse condition, which is how a disassembler
  prints them. Two instructions become one and a branch disappears.
* Nothing needs proving beyond the gate, with one exception: none of
  the seven writes NZCV, reads memory or can fault, so the select
  observes exactly the flags the branch read and leaves everything
  else as the pair did -- except that a W-form select writes Wd on the
  keep path too, zeroing the top half of Xd where the skipped
  instruction left it alone. So a W form folds only when that half is
  already known zero, by the per-register facts of the [redundant
  zero-extension
  check](#redundant-zero-extension-after-a-producer-that-already-zeroed-those-bits):
  a W-form write or narrow load of Xd with nothing writing it since,
  which is what precedes the wasm baseline's `mov w0, #1 ; fcmp ; b.ge
  ; mov w0, #0` and most of its `select`s; `cmp w3, w4 ; b.lo ; mov
  w2, w1` with w2 last written as x2 stays, since `csel w2, w2, w1, lo`
  would clear x2's top half on the keep path. The fuzz harness found
  this one: a build without the rule fails within 3,000 programs.
  The finding spans the branch and the instruction, so a branch onto
  the instruction from elsewhere -- a path on which it ran
  unconditionally -- rejects it at the side-entry gate. Rd = 31 never
  folds (a MOV to ZR is a no-op, an ADD #1 to SP has no select), nor
  does `mov Rd, Rd` (the no-op its own check reports), nor any other
  skipped instruction: a constant no select spells, an ADD to another
  register, a load, a flag setter. A branch over two or more
  instructions, BC.cond, and AL/NV are not the shape. A branch that is
  decided (never or always taken) is reported by that check as well;
  the select is still correct there.
* Corpus (JetStream 3 JIT dumps and four static binaries): 65,442
  findings and no other check moved -- V8 32,824 (32,283 of them
  Maglev's return clamp), SpiderMonkey 32,120 (32,117 in wasm:
  `select` and the float compares), go 368 (clamps such as
  `cmp x6, #0 ; b.gt ; mov x6, xzr`), librustc_driver 58,
  clang-24 63, uutils 9. LLVM's early if-conversion
  takes nearly all of its own; what remains in its output is mostly a
  move its heuristics left behind a predictable branch.
* Verified by execution (`tools/rwfuzz hammock`): 300,000 random programs
  with planted branches over each of the seven forms and over the
  shapes the fold refuses; every rewrite armlint reported
  (724,647, 281,957 through an alias), applied as rendered,
  ran natively against the original on six random states with
  identical `x0..x7` and NZCV every time. Applying the select to the
  303,266 hammocks it refused -- side entries -- changed the result
  114,655 times.

## B.cond + CMP + B.cond foldable into CCMP + B.cond

* `b.eq L ; cmp w8, #13 ; b.eq L` goes to L when the flags say equal
  and otherwise compares w8 with 13 and goes to L on that.
  `ccmp w8, #13, #4, ne ; b.eq L` does the same with one instruction
  and one branch fewer: the CCMP compares when the first branch would
  not have been taken (NE) and otherwise supplies Z set, so the B.EQ
  goes where the first branch went. This is the AND/OR idiom of
  conditional compare -- Raymond Chen's "The AArch64 processor, part
  16: Conditional execution" walks through it -- formed where a
  compiler or JIT emitted the two branches instead.
* The shape: a `B.cond`, directly after it a `CMP`/`CMN` that a
  `CCMP`/`CCMN` can repeat -- the immediate form unshifted with a
  comparand up to 31 and Rn not SP, or the shifted-register form with
  LSL #0; `TST` never, there being no conditional ANDS -- and directly
  after that a second `B.cond`, in one of two topologies. OR: both
  branches go to one place, and the CCMP's constant makes the second
  condition hold. AND: the first branch lands just past the second,
  skipping its compare and branch, and the constant makes the second
  condition fail, so the second branch falls through to where the
  first went. The constant is Z for EQ, C for HS, N for MI, V for VS,
  C alone for HI, N alone for LT, Z for LE, and zero for each
  complement and for GE and GT; a condition fails under the constant
  its complement holds under. BC.cond, AL/NV and a second branch to
  the next instruction (a no-op) are left alone. A chain of n compares
  folds link by link, the branch that closes one finding opening the
  next: `cmp w8, #13 ; b.eq L ; cmp w8, #22 ; b.eq L ; cmp w8, #29 ;
  b.eq L` reports twice and becomes `cmp w8, #13 ; ccmp w8, #22, #4,
  ne ; ccmp w8, #29, #4, ne ; b.eq L`.
* Only one exit sees the CCMP's constant where the first branch's own
  flags used to arrive: the shared target for OR, the fall-through for
  AND. The other exit is reached through the real compare alone, whose
  flags the CCMP reproduces exactly. So NZCV must die unread at the
  merged exit, proven by the scan at a target the [CMPBR
  fold](#compare-and-branch-synthesis-feature-gated--m-cmpbr) uses,
  which follows a B and both edges of a CBZ/CBNZ/TBZ/TBNZ; a reader at
  the other exit is no objection. The finding spans the two branches
  and the compare, so a branch onto the compare or the second branch
  rejects it at the side-entry gate. One onto the first branch is
  harmless, since the CCMP tests what the branch tested; a first
  branch that skips only the compare lands on the second branch, which
  the gate refuses as the side entry it is.
* A zero test in either slot -- `CMP`/`CMN` of #0 or ZR, `TST Rn, Rn`
  -- is left to the checks that own it rather than reported twice:
  EQ/NE and the sign conditions to the CBZ/CBNZ and TBZ/TBNZ folds,
  HI/LS after a SUBS as well, and the conditions a zero test decides
  (HS/LO, VS/VC, HI/LS after a CMN or TST) to the decided-branch
  check. GT and LE alone stay with this fold (`cmp w12, #0 ; b.gt`),
  as for the CMPBR fold.
* Corpus (JetStream 3 JIT dumps and four static binaries): 48,883
  findings and no other check moved -- SpiderMonkey 24,763 (Ion's
  Value-tag tests, `cmn w16, #10 ; b.eq ; cmn w16, #12 ; b.eq` for
  undefined-or-null, and the wasm-to-JS stubs' argument coercion), V8
  7,132 (Irregexp's line-terminator tests `cmp #10 ; b.eq ; cmp #13 ;
  b.eq` and Maglev's polymorphic map checks), librustc_driver
  8,742, clang-24 7,435, uutils 662, go 149. In
  LLVM's output these are the cross-block chains its conditional-
  compare pass declined on its trace-metrics heuristic (the in-block
  `a && b` of two setcc forms at selection); the rewrite lengthens the
  dependency chain by the compare's latency in exchange for a branch,
  and a chain that mostly exits at its first link may prefer the
  branch.
* Verified by execution (`tools/rwfuzz cbc`, the harness described
  under the redundant zero-extension check): 300,000 random programs
  with planted branch-compare-branch triples in both topologies --
  comparands at the five-bit edge and beyond, zero tests, shifted
  registers, and a reader, a writer or neither at the merged exit --
  and every rewrite armlint reported (182,747, 84,014 sharing
  a target), applied as rendered, ran natively against the original on
  six random states with identical `x0..x7` and NZCV every time.
  Applying the fold to the 280,944 triples it refused changed the
  result 86,728 times.

## MOV + CMP of a 32-bit value against 2^32-k foldable to W-form CMN

* `lsr x1, x0, #32 ; mov w8, #-1 ; cmp x1, x8 ; b.ne L` compares a
  value below 2^32 with 0xffffffff at 64 bits, where 2^32 - 1 is no
  ADD/SUB immediate, so the constant takes a register and an
  instruction. At 32 bits it is -1, and `lsr x1, x0, #32 ; cmn w1,
  #1 ; b.ne L` does the same. It is .NET's CastEquality pattern
  (`(ulong)(uint)value == uint.MaxValue`), and LLVM leaves it too:
  librustc_driver carries 1,002, nearly all the high half of a 64-bit
  pair -- a `rustc_data_structures::sharded` query-cache lookup's
  result, or one just assembled with `orr x0, x9, x8, lsl #32` --
  tested against 0xffffffff. clang has five, one inlined
  `std::optional<unsigned>` unpacking (`mov w10, w8 ; ... ; mov w8,
  #-1 ; cmp x10, x8 ; csel x8, xzr, x9, eq`) in `llvm::Attribute`'s
  `getAllocSizeArgs` and its callers.
* **The equivalence.** With both operands below 2^32, `Xn - C` is zero
  exactly when `Wn + k` wraps to zero, and borrows exactly when `Wn +
  k` does not carry out of bit 31: the X-form compare and the W-form
  one agree on Z and C. They do not agree on N and V -- the 64-bit
  difference is negative whenever `Xn < C` and never overflows, while
  the 32-bit sum's follow its bit 31 -- so every reader must test only
  Z and C: EQ, NE, HS, LO, HI, LS.
* **The shape.** A one-instruction MOVZ/MOVN or ORR-from-ZR, either
  width, writing `C = 2^32 - k` with `k` an ADD/SUB immediate (imm12,
  or imm12 LSL #12: `C >= 2^32 - 0xfff000`), and directly after it
  `CMP Xn, Xc` with the constant as the subtrahend. `Xn`'s top half
  must be known zero -- the per-register facts the [redundant
  zero-extension check](#redundant-zero-extension-after-a-producer-that-already-zeroed-those-bits)
  carries across gaps (a W write, `lsr #32`, a zero-extending load).
* **The proofs,** deferred to the instructions after the compare, and
  needed on every path out of it. The flags: a condition reader
  testing only Z and C passes, a CCMP/FCCMP under such a condition
  rewrites all four and ends the proof, a call, a return or an
  overwrite ends it too, and a B.cond, CBZ/TBZ or B must meet dead
  flags at its target, by the target scan the
  [CMPBR fold](#compare-and-branch-synthesis-feature-gated--m-cmpbr)
  uses. The constant register, which the fold deletes the MOV of: the
  register-liveness scan on the fall-through, and at each direct
  branch's target a word-level scan, `classify_word_reg_liveness`,
  exact for the data-processing classes value numbering decodes and
  for the common loads and stores (unsigned offset, unscaled,
  pre/post-index, register offset, the pairs), which ends unproven at
  anything else. An indirect branch, a call or a return with that
  proof open leaves it unproven. The finding spans the MOV and the
  CMP, so a branch into the CMP -- a path where `Xc` holds something
  else -- rejects it at the side-entry gate.
* **The word-level scan is swept.** It classifies buffer words no
  instruction decode has seen, so the exhaustive 2^32 register sweep
  now holds it to Capstone in both directions: a register Capstone
  reads must classify as a read, and one the scan calls overwritten
  must be in Capstone's write set. What that found was an oracle bug:
  Capstone 5 flags the 32-bit ADDS (immediate) as reading `Wd` and
  not writing it, 7.9M words (the X form, SUBS and Capstone 6 are
  right), now the sweep's fourth documented 5.x over-report. Both
  versions sweep with 0 violations. The Capstone-based classifier the
  other scans use inherits the 5.x flag as a missed kill, which is
  conservative.
* **Corpus, 2026-09-26** (166.2M instructions): **1,007** findings, no
  other check moved -- librustc_driver 1,002, clang 5; no measurable
  scan time. Of the 2,760 rustc MOV + CMP pairs, 1,507 compare a
  register whose top half is not known zero; of the 1,253 left, 135
  lose the flags proof at a branch target, 73 the constant's (31 of
  those scans stop at a call, 25 at a return, 17 at another branch),
  35 read the constant again -- one MOV feeding two compares, which a
  multi-use fold could take -- 7 meet a call, a return or an indirect
  branch first, and one outlasts the window. clang: 336 pairs, 45
  with the fact, of which 31 lose the constant's proof at a target
  and 7 the flags'; uutils 23, 13 with the fact, none proven (9 and
  4); go (17), libcrypto (3) and
  JavaScriptCore (70) never have the fact, and the other JIT dumps
  have no such pair. The ranking scan had expected 84 of its 1,364
  candidates to prove, having no register scan at branch targets.
* **Verified by execution** (`tools/rwfuzz cmn`): 100,000 random
  programs with planted pairs -- `k` from 1 to 40, 0x10000 (LSL #12)
  and the unencodable 4097, `Xn` from a zero-extending producer or an
  X-form ADD, a B.cond, CSET or CSEL reader under any condition, and
  the constant and the flags overwritten after or not. Each of the
  25,255 rewrites armlint reported (4,960 with a branch reader),
  applied as rendered, ran natively against the original on six
  random states with identical `x0..x7` and NZCV. Applying it to the
  195,356 pairs armlint refused changed the result 110,664 times, and
  builds without the top-half fact, the N/V reader test, the flags
  target scan, the register target scan, or the constant's reads each
  mismatch within 5,000 programs (61, 488, 5, 281, 67). The load/store
  half of the word scan cannot run that way -- an address built from
  a constant near 2^32 faults -- so a build that drops its base and
  index reads passes the fuzzer and fails the unit table and the
  sweep instead.

## MOV + CSEL of two constants foldable to CSINC/CSINV/CSNEG

* `mov x16, #5 ; mov x17, #6 ; csel x0, x16, x17, eq` instead of
  `mov x16, #5 ; csinc x0, x16, x16, eq`. `CSINC`, `CSINV` and `CSNEG`
  derive their else-branch from `Rm` (`Rm + 1`, `~Rm`, `-Rm`), so a
  select between two constants related that way needs only one of
  them: the survivor is read in both slots and the other constant's
  MOV chain goes.
  * one apart -> `csinc`
  * complements -> `csinv`
  * negations -> `csneg`
* The MOV chain directly ahead of the `CSEL` is the constant that
  goes; the known-value engine proves the value of the one that stays.
  A chain in the then slot inverts the condition, since the derived
  value moves to the else branch.
* When the chain holds the SMALLER of two constants one apart, it
  stays instead and the other constant goes
  (`mov x16, #6 ; mov x17, #5 ; csel x0, x16, x17, eq` ->
  `mov x17, #5 ; csinc x0, x17, x17, ne`). That constant must come
  from a lone `MOVZ`/`MOVN` directly ahead of the chain, so nothing
  between it and the select reads it.
* Zero, one and all-ones are left to the folds against ZR ("MOV #1 +
  CSEL foldable to CSINC/CSET" and its neighbours). `AL`/`NV` and
  `Rd = 31` are excluded as there.
* The finding defers through the forward register-liveness scan until
  the deleted constant's register is provably dead, unless the select
  itself overwrites it.
* What it saves: one MOV chain (one to four instructions) and its
  register. VIXL's `MacroAssembler::Csel` with two immediate operands
  emits this shape, each constant in a scratch register; LLVM folds it
  when it selects (`AArch64ISelLowering`'s constant-pair CSEL
  lowering).

## MOV #1 + CSEL foldable to CSINC/CSET

* `mov w8, #1 ; csel wd, w8, wn, cc` instead of
  `csinc wd, wn, wzr, !cc`. `CSINC`'s else-branch is `Rm + 1`, so a
  materialised 1 in either `CSEL` operand is reproduced by
  incrementing ZR:
  * `mov w8, #1 ; csel wd, w8, wn, cc` -> `csinc wd, wn, wzr, !cc`
    (constant in the then slot: the condition inverts, since the 1
    moves to the incrementing else branch).
  * `mov w8, #1 ; csel wd, wn, w8, cc` -> `csinc wd, wn, wzr, cc`
    (constant in the else slot: the condition carries over).
  When the surviving operand is ZR the select is a boolean
  materialisation and the rewrite is the `CSET` alias
  (`cset wd, cc` / `cset wd, !cc` -- the condition under which the
  result is 1). That shape -- a bool built through a constant
  register instead of from the flags -- is the flagship catch.
* A materialised ALL-ONES folds the same way through `CSINV`, whose
  else-branch is `~Rm` (`mov w8, #-1 ; csel wd, wn, w8, cc` ->
  `csinv wd, wn, wzr, cc`; ZR surviving operand -> the `CSETM`
  alias), reported as "MOV #-1 + CSEL foldable to CSINV/CSETM".
  All-ones is width-dependent (`0xFFFFFFFF` for a W chain), unlike
  the zero fold's width-agnostic value, so the width gate does real
  work here: a W chain holding `0xFFFFFFFF` does not fold into an X
  select.
* Only `CSEL` proper (op2 = 00) matches; `CSINC`/`CSINV`/`CSNEG` have
  different else-branches. The rewrite reads the same NZCV the `CSEL`
  did (the MOV writes no flags), so no flag-liveness scan is needed.
  Reuses the MOVZ/MOVK chain state; the chain's value must be exactly
  1 (or all-ones) and its width (W vs X) must match the select's,
  consistent with the other integer MOV-chain folds.
* `AL`/`NV` conditions are excluded (`ConditionHolds` treats both as
  always-true, so the select is a plain `MOV` and the then-slot
  inversion, `AL` <-> `NV`, would still be always-taken), as are
  `Rd = 31` (a discarded select) and a `CSEL` reading the constant in
  both slots (the same-operand identity, which the CSEL identity
  check owns).
* The rewrite deletes the MOV. A select whose destination IS the
  constant register overwrites it at the consumer itself and reports
  immediately; otherwise the finding defers through the forward
  register-liveness scan until the constant register is provably
  dead (shares the MUL check's dead-constant caveat).
* The select need not follow directly. LLVM hoists the constant above
  the compare the select reads (`mov w8, #-1 ; tst x9, #0xffffffff00000000
  ; csel w0, w9, w8, eq`, llvm-project issue 239896), so a
  one-instruction MOV survives up to 31 instructions that neither read
  nor write its register and do not transfer control -- the field
  folds' gap rule -- and the finding spans MOV through CSEL, which
  puts a branch into the gap before the side-entry gate. The CSEL
  stays where it is and reads the same flags and the same surviving
  register, so nothing else about the gap matters. A longer chain
  that reaches 1 or all-ones is not held (the MOVZ/MOVK check shortens
  it first), and a select whose other operand is the adjacent chain
  (both operands constants) is left to the adjacent and
  constant-pair folds.
* **Corpus, 2026-12-07**, adjacent and gapped together:
  librustc_driver 27 -> 162 (`MOV #1` 17 -> 135, `MOV #-1` 10 -> 27),
  Firefox's XUL 24 -> 62 (all `MOV #-1`), no other finding changed.
  The gaps run from 1 to 14 instructions; 4 is the commonest.
* What it saves: the materialising MOV (one instruction and the
  register that held the 1); the select itself neither gains nor
  loses -- `CSEL` and `CSINC` cost the same on current cores.

## MOV + variable shift foldable to immediate shift

* `mov w8, #5 ; lsl wd, wn, w8` instead of `lsl wd, wn, #5`. The
  variable shifts `LSLV`/`LSRV`/`ASRV`/`RORV` -- which assemblers
  spell `lsl`/`lsr`/`asr`/`ror` with a register amount -- each have
  an immediate-form twin (the `UBFM`/`SBFM` aliases; `EXTR` for
  `ROR`), so a materialised shift amount folds into it and the MOV
  dies.
* The register form shifts by `UInt(Rm) MOD datasize`, so the folded
  immediate is the chain's value reduced modulo 32/64: a chain of
  `#67` feeding a 64-bit shift folds to `#3`, and a MOVN chain's
  all-ones value folds to `#31`/`#63`. A residue of 0 shifts by
  nothing -- a register copy, not a shift -- and is left alone as
  degenerate.
* Reuses the MOVZ/MOVK chain state (and shares the MUL check's
  dead-constant caveat). The chain must feed the amount operand `Rm`;
  the shifted operand `Rn` must not be the constant register (the
  rewrite would still read it, so the MOV could never be deleted)
  nor ZR (shifting zero is a constant, a different idiom). `Rd = 31`
  (a discarded shift) is excluded, and the chain's width must match
  the shift's.
* The rewrite deletes the MOV; the immediate and register shift
  forms themselves cost the same on current cores. A shift whose
  destination IS the constant register overwrites it at the consumer
  and reports immediately; otherwise emission defers through the
  forward register-liveness scan until the constant register is
  provably dead.

## MOV + SUB of a shift amount foldable to NEG/MVN

* A constant less a register, read only as the amount of register
  shifts:
  * `mov w8, #32 ; sub w8, w8, w13 ; lsl w8, w9, w8` -> `neg w8, w13`
  * `mov w2, #63 ; sub w2, w2, w1 ; lsl x1, x1, x2` -> `mvn w2, w1`
* Why it holds: `LSLV`/`LSRV`/`ASRV`/`RORV` take the amount modulo the
  width. For `C` a multiple of the width, `C - n` is `-n` modulo it;
  for `C` one less than a multiple, `C - n` is `~n`. A W-form
  difference read by a 64-bit shift is fine too, since 64 divides 2^32.
  So `C` is a nonzero multiple of 32 or one less, and a 64-bit shift
  needs `C` modulo 64 to be 0 or 63: `32 - n` is `-n` only for 32-bit
  shifts.
* GCC asks for it in PR 123792 (`stdc_bit_ceil`, `63 - clz` feeding a
  shift). Clang leaves it too: Firefox's XUL has `mov w8, #0x20 ; sub
  w8, w8, w13 ; mov w9, #0x2 ; lsl w8, w9, w8`.
* The proof, after the `SUB`: every read of the difference is the
  amount (`Rm`) of a register shift, not its value, with at least one;
  then the difference is overwritten. The constant's register must be
  dead too, unless the `SUB` wrote it. Both edges of a branch count,
  and under `-m aapcs64` a call or return ends a scratch register.
  Gaps between the `MOV` and the `SUB` follow the field folds' rule
  for the constant's register.
* Corpus, 2026-12-08 (`-m aapcs64` in parentheses): Firefox XUL 1,556
  (1,562), all `NEG`. Debian 13 on the Pi 5 2,384 (2,405): 2,040
  `NEG` and 344 `MVN`, 207 in each of GCC's own `cc1`, `cc1plus`,
  `lto1` and `lto-dump`. librustc_driver 12 (25). No other count
  changed.

## MOV + FMOV/SCVTF/UCVTF foldable to FMOV immediate

* `mov w8, #0x3f800000 ; fmov s0, w8` instead of `fmov s0, #1.0`.
  Materialising a floating-point constant through a general register
  costs the extra MOV (two or more instructions for a wide double
  pattern) plus a cross-register-file transfer, which runs several
  cycles of latency on most cores; `FMOV (scalar, immediate)` produces
  the value directly on the FP side. Conversions of pinned small
  integers are the same pattern one step removed:
  `mov w8, #5 ; scvtf d0, w8` -> `fmov d0, #5.0`, and `UCVTF`
  likewise.
* `FMOV`'s imm8 expands (`VFPExpandImm`) to `+/-(16..31)/16 x 2^n`
  for `n` in `[-3, 4]` -- 256 values from a sign, a 4-bit fraction
  and a 3-bit exponent. Every integer of magnitude 1..31 is included.
  Zero is NOT expressible, so zero materialisations never match
  (idiomatic FP zeroing is `MOVI`, a separate concern). NaNs,
  infinities and denormals fail the exponent shape; extra fraction
  bits fail outright. The test is an exact bit-pattern comparison --
  no floating-point arithmetic is involved in the FMOV direction.
* Consumers: `FMOV (general)` in the GPR->FPR direction only
  (`fmov Sd, Wn` / `fmov Dd, Xn`) and the scalar integer conversions
  `SCVTF`/`UCVTF` from either GPR width. A 64-bit source also accepts
  a W-form chain -- the W write zeroed `X[63:32]`, pinning the full
  64-bit read -- while a W source requires a W chain. Half-precision
  destinations (FEAT_FP16) are not matched.
* Folding a conversion is sound only when the conversion is exact:
  `SCVTF`/`UCVTF` round per the dynamic FPCR mode, and only exactness
  makes the result mode-independent (an exact conversion also raises
  no FP exceptions, preserving FPSR). Encodability already implies
  exactness -- an imm8 value's magnitude is at most 31.5, bounding the
  integer's by 31 -- but the check verifies the round-trip explicitly
  rather than lean on that argument. The write semantics agree too:
  the transfer, the conversion and `FMOV #imm` all zero the vector
  register above the written scalar lane.
* The consumer writes only an FP register and can never kill the
  constant GPR itself, so -- like the CCMP fold -- the finding always
  defers through the forward register-liveness scan until the
  constant register is provably dead.

## FP/vector zeroing via GPR foldable to MOVI

* `fmov s0, wzr` instead of `movi d0, #0`. FMOV's immediate cannot
  encode zero, so zeroing an FP or vector register is MOVI's job --
  and routing the zero through a general register instead costs a
  cross-register-file transfer (several cycles of latency on most
  cores) that MOVI performs on the FP side, where zero idioms are
  often free at rename. Three consumer families:
  * `FMOV (general)`, GPR->FPR: `fmov s0, wzr` / `fmov d0, xzr`.
  * `SCVTF`/`UCVTF` of zero: integer zero converts to `+0.0` -- the
    all-zeros pattern -- in every FPCR rounding mode (`FixedToFP`
    returns `FPZero` for a zero input outright, raising no
    exceptions), so `scvtf d0, wzr` is exactly `movi d0, #0`.
  * `DUP (general)` broadcasting ZR: `dup v0.4s, wzr` ->
    `movi v0.4s, #0`, keeping the arrangement.
  All three zero the vector register above what they write, exactly
  as MOVI does, so the final 128-bit state is bit-identical. Scalar
  consumers render the canonical 64-bit zeroing `movi dN, #0` (the
  whole register is zero regardless of the S/D destination width).
* The ZR-source forms are one-for-one rewrites with no deleted write
  and report immediately. The same consumers fed by a MOV-chain
  register pinned to zero (`mov w8, #0 ; fmov s0, w8`) additionally
  delete the MOV, and defer through the forward register-liveness
  scan until the constant register provably dies -- width admission
  as in the FMOV-immediate fold (a 64-bit source also accepts a
  W-form chain). These consumers are deliberately not in the
  [`MOV #0` fold](#mov-0--use-foldable-to-zr)'s set: substituting WZR
  would keep the cross-file transfer that MOVI eliminates.
* Nonzero DUP broadcasts that MOVI's expanded immediate could encode
  (`mov w8, #5 ; dup v0.4s, w8` -> `movi v0.4s, #5`) are a natural
  extension, deferred for now. Half-precision (FEAT_FP16) transfers
  are not matched, consistent with the FMOV-immediate fold.

## widening extend + SCVTF/UCVTF foldable to W-form conversion

* `sxtw x8, w0 ; scvtf d0, x8` instead of `scvtf d0, w0`. The
  conversions have both W- and X-source forms, and the W-source form
  performs the widening itself -- extending first through a scratch
  register spends an instruction and a register on work the
  conversion already does. Recognised extends: `SXTW Xd, Wn` (the
  SBFM alias) and the zero-extending `MOV Wd, Wm` (any W write zeroes
  the upper half; this ORR alias is the canonical uint32 -> 64
  widening).
* Signedness maps by value, not by spelling:
  * `sxtw` + `scvtf Xn` -> `scvtf Wn` (the sign-extended value is
    the signed 32-bit value).
  * `mov w, w` + `ucvtf Xn` -> `ucvtf Wn`.
  * `mov w, w` + `scvtf Xn` -> `ucvtf Wn` -- the zero-extended
    64-bit value IS the unsigned 32-bit value, so even the signed
    wide conversion becomes the unsigned narrow one.
  * `sxtw` + `ucvtf Xn` does NOT fold: the unsigned reading of
    `sext(negative)` is a huge value, not the 32-bit one.
  Both sides convert the same mathematical value, so the identity is
  exact in every FPCR rounding mode and raises identical exceptions
  -- no exactness argument is needed. ZR operands are excluded as
  degenerate (a constant-zero extend).
* The rewrite reads the extend's own source, which the adjacent pair
  leaves unchanged -- even in-place: `sxtw x0, w0` and `mov w0, w0`
  keep the low 32 bits of their destination equal to the source.
  Deleting the extend requires its destination dead; the conversion
  writes only an FP register and never kills it, so the finding
  always defers through the forward register-liveness scan until the
  extended register provably dies.

## load + SCVTF/UCVTF via GPR foldable to FP load + convert

* `ldr w8, [x1] ; scvtf s0, w8` instead of
  `ldr s0, [x1] ; scvtf s0, s0`. An int-to-FP conversion routed
  through a general register pays a cross-register-file transfer the
  FP-side spelling avoids: the GPR-source conversions crack into a
  several-cycle GPR -> FP move plus the convert (the move rides the
  load pipes on Apple's cores and the M0 pipe on Neoverse), while
  loading straight into the FP register and converting in-SIMD is
  two independent cheap ops. Apple's CPU optimization guide
  recommends exactly this rewrite (measuring 11 -> 7 cycles on
  M-series). The instruction count is unchanged; the win is the
  transfer, plus the freed GPR.
* Exactness: the rewrite performs the identical memory access (same
  address, same size), converts the same 32/64-bit integer value
  under the same FPCR rounding with the same FPSR exceptions, and
  both spellings zero the vector register above the written lane.
* Widths must match on both sides -- only int32 -> single and
  int64 -> double have in-SIMD twins; there is no cross-width scalar
  conversion -- so mixed pairs (`scvtf d0, w8`), the byte/halfword
  loads and the sign-extending loads never fold. Half precision
  (FEAT_FP16) is not matched, consistent with the FMOV folds.
  `Rt = 31` (a discarded load) does not open.
* The rewrite stops writing the GPR entirely, so the loaded register
  must be dead afterward; the conversion writes only an FP register
  and can never kill it, so the finding always defers through the
  forward register-liveness scan.
* The load may have an immediate offset in either spelling or a
  register offset; the FP load has the same address forms at the same
  sizes, so the address carries over as written
  (`ldr x8, [x1, x2, lsl #3] ; ucvtf d0, x8` ->
  `ldr d0, [x1, x2, lsl #3] ; ucvtf d0, d0`, and `ldur` stays
  `ldur`). The writeback forms are left alone: no corpus has one
  feeding a conversion. The unscaled and register-offset loads were
  added 2026-12-03: V8 91 -> 295, SpiderMonkey wasm 1,625 -> 2,511.

## low-32 zero-extension foldable to MOV Wd, Wn

* `and x0, x1, #0xffffffff` -> `mov w0, w1`, and the bitfield spelling
  `ubfx x0, x1, #0, #32` -> `mov w0, w1`. Both compute
  `ZeroExtend(Xn[31:0], 64)`, which is exactly what a W-form register
  move already does: every W write zeroes the upper half of its X
  register. One instruction either way, nothing deleted, no flags or
  memory touched -- so like the lane-0 UMOV fold this needs no liveness
  argument.
* **What it saves is not size.** `MOV Wd, Wn` is an `ORR Wd, WZR, Wm`,
  which Neoverse cores resolve at register rename with no execution
  slot; the mask and the bitfield extract each occupy an ALU pipe.
  Neutral on cores that do not rename it away, so this is another
  "cheaper, not shorter" finding.
* Only the X form matters. The 32-bit `and w0, w1, #0xffffffff` is not
  even encodable -- the logical-immediate encoding excludes all-ones --
  and a W-form op has nothing above bit 31 left to clear.
* The width must be exactly 32 and the lsb exactly 0. A narrower mask
  is a real extraction, and the full-width spellings clear nothing:
  `ubfx xd, xn, #0, #64` is `UBFM Xd, Xn, #0, #63`, which the assembler
  renders as `lsr xd, xn, #0` and which belongs with the degenerate
  register-copy spellings, not here.
* **`Rd == Rn` is deliberately not reported**, though the rewrite is
  equally sound. It would read `-> mov w0, w0`, a shape whose obvious
  follow-on is to delete it -- and deleting it is a miscompile, since a
  W-form move of a register to itself still zeroes bits 63:32. For a
  tool whose worst failure is a false positive, advice one step away
  from a wrong edit is close enough to one. The in-place cases that
  genuinely are deletable, where an earlier instruction already cleared
  those bits, belong to
  [`redundant zero-extension`](#redundant-zero-extension-after-a-producer-that-already-zeroed-those-bits),
  which says "delete" rather than "respell". That exclusion costs 13 of
  the 56 corpus candidates and removes the whole overlap.
* Three operand traps, none of which the corpus happens to contain but
  all of which the encodings allow:
  * **AND-immediate's `Rd = 31` is SP, not ZR**, while the rewrite's
    `ORR Wd, WZR, Wm` reads `Rd = 31` as WZR. The two encodings
    disagree about register 31, so an SP destination can never fold.
    The assembler enforces this from the other side: `and xzr, x1, #imm`
    is rejected outright as an invalid operand.
  * `UBFM`'s `Rd = 31` really is ZR, so that result is discarded and
    the instruction is dead outright -- a deletion, not a respelling.
  * A ZR source turns either op into a zero materialization rather than
    a truncation; that belongs with the ZR-operand canonicalizations.
* Corpus: 40 findings of 56 candidates across 28.4M instructions (30
  librustc_driver, 6 libcrypto, 4 go). The 16 unreported are the 13
  in-place cases above and 3 ZR-source ones; dyld's 4 candidates are
  all in-place, which is why it contributes nothing.
* Overlap with the two-instruction folds that consume the same
  instruction -- the redundant zero-extension check, and the
  zero-extend + LSL fold that turns `uxtw x0, w1 ; lsl x0, x0, #2`
  into a `UBFIZ` -- is real in principle: the pair fold deletes the
  instruction outright, which beats respelling it. In practice not one
  of the 40 findings shares an offset with another check's, so no
  precedence machinery is warranted. The fixtures pin both directions.
  The [AND/extend chain](#andextend-chain-foldable-to-one) fold, added
  later, does share offsets: where the truncated value is only masked
  again (`and x8, x21, #0xffffffff ; and x8, x8,
  #0xfffffffffffffffd`) it deletes the instruction this check
  respells -- 22 sites in a Release clang 24 and 18 in librustc_driver
  1.97.1. Both reports stand; the deletion is the larger saving.

## UMOV of lane 0 foldable to FMOV

* `umov w0, v1.s[0]` -> `fmov w0, s1`, and `umov x0, v1.d[0]` ->
  `fmov x0, d1`. `Sn` and `Dn` are not separate registers: they are the
  low 32 and 64 bits of `Vn`. For lane 0 the two instructions therefore
  move identical bits into an identical destination, zero-extending the
  same way, and the rewrite needs no conditions beyond the operand
  shape -- nothing is deleted, no flags or memory are involved, and the
  source is read exactly once either way. This is the one check in the
  file with no liveness argument at all.
* **What it saves is not size.** Both encodings are one instruction.
  `FMOV` uses a cheaper port than `UMOV` on Apple cores (Apple Silicon
  CPU Optimization Guide 4.5.2), so this is an execution-resource
  finding, in the same "cheaper, not shorter" class as the pair-offset
  residue. Worth knowing before acting on a large count of them.
* **Only lane 0.** `FMOV` (general) can address just the low element,
  which is the entire restriction. The lane index lives in `imm5` above
  the size bit -- `.s[i]` encodes as `i:100`, `.d[i]` as `i:1000` -- so
  "lane 0" is exactly "no bits set above the size bit", a single mask
  test. `umov w0, v1.s[2]` has no `FMOV` spelling whatsoever.
* **The B forms never fold** at any lane: there is no `FMOV Wd, Bn`.
* The halfword arm is feature-gated (`-m fp16`), reported under its own
  name `UMOV of lane 0 foldable to FMOV (FP16)`:
  `umov w0, v1.h[0]` -> `fmov w0, h1`. Both zero-extend `Vn[15:0]` into
  `Wd`, but `FMOV Wd, Hn` is FEAT_FP16, so the fold is silent unless
  the target is known to have it. It is where the volume is: 1,780
  sites across the corpus against 484 for the always-live arms, 1,775
  of them in librustc_driver.
* `Rd = 31` is excluded. That is ZR, so the transfer is discarded and
  the instruction is dead outright; respelling a dead instruction as a
  different dead instruction is not useful advice, and the deletion
  belongs to a different check.
* **Match on the encoding, not the mnemonic.** `MOV Wd, Vn.S[index]`
  and `MOV Xd, Vn.D[index]` are the *preferred* aliases for exactly
  the two always-live forms, so both the assembler and every
  disassembler print them as `mov`; only the `.b` and `.h` forms show
  up as `umov`. Grepping disassembly for "umov" finds none of the
  unconditionally foldable sites.
* Corpus: 484 always-live sites (464 libcrypto, 20 go) plus 1,780
  FP16-gated ones. The operand condition is what makes this a check
  rather than a blanket rewrite -- there are 7,150 `UMOV`s in the
  corpus and only 484 are lane-0 S or D, 6.8%. librustc_driver's 6,465
  are almost entirely halfword extraction and `.d[1]`, the *high*
  lane; libcrypto's are the reverse.

## lane move + sign extension foldable to SMOV

* `umov w9, v0.b[3] ; sxtb w10, w9` instead of `smov w10, v0.b[3]`:
  a lane moved to a general register zero-extended, and then
  sign-extended from its own width, is the lane moved out
  sign-extended, which `SMOV` does in one instruction.
* Producers: `UMOV Wt, Vn.B[i]` / `.H[i]` / `.S[i]` (the last
  disassembles as `mov`) and `MOV Xt, Vn.D[i]`; and `FMOV Wt, Sn`
  and `FMOV Xt, Dn`, which move lane 0 of their size, so that
  `fmov w9, s0 ; sxtw x9, w9` is `smov x9, v0.s[0]` -- how a JIT
  widens an `int32` it kept in an FP register. `FMOV` of a
  register's top half (`fmov x9, v0.d[1]`) is not matched. The
  consumer is the
  next instruction: `SXTB` or `SXTH` to W or X, or `SXTW`, of the
  register the lane went to.
* The extension may be narrower than the lane. It then reads the
  lane's low bytes, and those are a lane of the smaller size in the
  same register: lane `i` of size `s` holds lanes `i << (s - e)` and
  up of size `e`, lowest first, whatever the byte order of memory.
  So `mov x9, v0.d[1] ; sxtw x9, w9` is `smov x9, v0.s[2]`. An
  extension wider than the lane (`umov w9, v0.b[3] ; sxth w10, w9`)
  finds a zero at its sign bit and copies the zero extension; it
  does not fold.
* Soundness: `SMOV` reads the same vector register the move read,
  one instruction later, and nothing sits between. The general
  register the lane went to is no longer written, so an extension in
  place reports immediately and one into another register defers
  through the forward register-liveness scan. An extension into ZR
  is not matched.
* What it saves: one instruction; `SMOV` costs what `UMOV` does.

## vector MVN + AND/ORR foldable to BIC/ORN

* `mvn v1.16b, v2.16b ; and v0.16b, v3.16b, v1.16b` instead of
  `bic v0.16b, v3.16b, v2.16b`: `BIC` is `Vn AND NOT Vm` and `ORN` is
  `Vn OR NOT Vm`, so a complement that only feeds an `AND` or an
  `ORR` moves into it. The vector twin of
  [`MVN` + `AND`/`ORR`/`EOR`](#mvn--andorreor-foldable-to-bicorneon);
  NEON has no `EON`, so an `EOR` consumer does not fold.
* The complement is exactly one of the consumer's sources, either
  one, since `AND` and `ORR` commute; the other becomes `Vn`. A
  consumer that reads the complement twice is a copy of it.
* Soundness: the `MVN` is deleted, so the rewrite finds its source
  intact where the consumer stood, even when the `MVN` was in place
  (`mvn v1.16b, v1.16b ; and v1.16b, v3.16b, v1.16b` is
  `bic v1.16b, v3.16b, v1.16b`). The consumer may be the `MVN`'s
  width or narrower: a 64-bit `AND` reads the low halves and zeroes the top,
  as the 64-bit `BIC` does. It may not be wider: a 64-bit `MVN`
  leaves zeros in the top half of its register, where a 128-bit `BIC`
  of the source would see the complement. The complement's register
  is no longer written, so a consumer that overwrites it reports
  immediately and any other defers through the FP/vector-register
  liveness scan.
* What it saves: one instruction, and the `MVN` leaves the
  dependency chain; `BIC` and `ORN` cost what `AND` and `ORR` do.

## vector shift right + ADD foldable to shift-right-accumulate

* `ushr v1.4s, v2.4s, #3 ; add v0.4s, v0.4s, v1.4s` instead of
  `usra v0.4s, v2.4s, #3`. `USRA` and `SSRA` shift each lane right
  as `USHR` and `SSHR` do and add it to the destination's lane; the
  rounding `URSHR` and `SRSHR` fold to `URSRA` and `SRSRA` the same
  way. The addition is modulo the lane size in both spellings.
* The `ADD` has the shift's lane size, reads the shifted value as
  exactly one of its sources -- either one -- and writes its other
  source: the accumulate forms work in place, so a sum sent to a
  third register does not fold. It may be narrower than the shift,
  since both then work on the low half and zero the top, but not
  wider: a 64-bit shift leaves zeros in the top half of its
  register, which a 128-bit accumulate of the source would not add.
* Soundness: the shift is deleted, so its source is intact where the
  `ADD` stood, a shift in place and a shift of the sum's own register
  included (`USRA` reads both operands before it writes). The shifted
  value's register is no longer written, and the `ADD` wrote another,
  so the finding always defers through the FP/vector-register
  liveness scan.
* The scalar `D` forms (`ushr d1, d2, #3 ; add d0, d0, d1`) are not
  matched.
* What it saves: one instruction and the temporary. Compilers select
  the accumulate forms themselves when the shifted value has one
  use; the pairs that remain are mostly those where it has more.

## vector USHLL/SSHLL + SHL foldable to one widening shift

* `uxtl v1.8h, v2.8b ; shl v1.8h, v1.8h, #3` instead of
  `ushll v1.8h, v2.8b, #3`: `UXTL` and `SXTL` are `USHLL` and `SSHLL`
  by 0, and a widening shift by `m` followed by a left shift of the
  wide lanes by `n` is a widening shift by `m + n`.
* Which instruction depends on the sum against the narrow lane's
  size. Below it, `USHLL` or `SSHLL` (the producer's) by the sum.
  At exactly that size the whole extension is shifted out of the
  wide lane, so the signed and unsigned forms give the same result
  and `SHLL`, which shifts by that size and no other, is the
  instruction: `ushll v1.8h, v2.8b, #7 ; shl v1.8h, v1.8h, #1` is
  `shll v1.8h, v2.8b, #8`. Above it the narrow lane's own top bits
  are lost, which no single instruction does, and nothing folds.
* The `SHL` is the 128-bit form on the wide lanes and reads the
  widened value. A 64-bit `SHL` would zero the top half, which a
  widening shift cannot. The upper-half producers (`USHLL2`,
  `SSHLL2`, `UXTL2`, `SXTL2`) fold to the upper-half form.
* Soundness: the widening shift is deleted, so its source is intact
  where the `SHL` stood, a widening in place included. The widened
  value's register is no longer written, so an `SHL` that overwrites
  it reports immediately and any other defers through the
  FP/vector-register liveness scan.
* What it saves: one instruction and a shift's latency.

## CSSC synthesis (feature-gated: `-m cssc`)

* Armv8.9/9.4 Common Short Sequence Compression gives single
  instructions for idioms the base ISA spells in two. These checks
  suggest instructions the target must support, so they stay silent
  unless `-m cssc` is passed:
  * `cmp x1, x2 ; csel x0, x1, x2, gt` -> `smax x0, x1, x2`
    ("CMP + CSEL foldable to MAX/MIN (CSSC)"). GE/GT pick the larger
    -- the equal case selects equal values, so both conditions work
    -- LT/LE the smaller, HS/HI and LO/LS the unsigned twins, and
    swapped CSEL operands flip the direction. Of the register
    compares only the plain shifted-register LSL #0 one with distinct
    operands opens.
  * `cmp w1, #10 ; csel w0, w1, w9, lo` -> `umin w0, w1, #10`, where
    `w9` holds 10 (the same finding name). A compiler clamps against
    a constant by comparing with the immediate and selecting a
    register it loaded the same constant into, because `CSEL` takes
    no immediate; the CSSC forms do. The compare is `CMP Rn, #k`, or
    `CMN Rn, #n` for a negative constant -- for `n` not 0 it leaves
    the flags of a compare against `-n`, the sum `x + (n - 1) + 1`
    being the sum `x + n`. The `CSEL` selects between the compared
    register and one the [known-value
    engine](#conditional-branch-decided-by-known-values) says holds
    `k` at that point (ZR holds 0), at the compare's width. `k` must
    fit the form the condition picks: -128..127 for `SMAX`/`SMIN`,
    0..255 for `UMAX`/`UMIN`. The rewrite deletes the compare only;
    the instruction that loaded the constant stays, and becomes a
    dead write if nothing else reads it.
  * `cmp x1, #0 ; cneg x0, x1, mi` -> `abs x0, x1`
    ("CMP #0 + CNEG foldable to ABS (CSSC)"). The raw match is a
    CSNEG with both sources the compared register and a condition in
    {PL, GE, GT}: the condition holds exactly for `r >= 0` (GE
    because V = 0 after a zero compare), or `r > 0` where the r = 0
    else-branch still yields -0 = 0. Source-level `cneg` conditions
    MI/LT/LE, inverted by the alias.
  * `rbit x0, x1 ; clz x0, x0` -> `ctz x0, x1`
    ("RBIT + CLZ foldable to CTZ (CSSC)"): counting leading zeros of
    a bit reversal counts trailing zeros of the original.
* Soundness: the MAX/MIN and ABS rewrites DELETE the compare and set
  no flags at all, so they defer through an NZCV-death scan on a
  dedicated shared slot -- any later flag reader (even `b.eq`)
  discards, and only a full NZCV overwrite or safe terminator
  commits. CTZ involves no flags; the reversed value must be dead,
  with the usual structural kill (the CLZ overwrites it) or forward
  register-liveness deferral, and the RBIT's source still holds its
  original value at the consumer once the RBIT is deleted (even
  in-place).
* The NEON popcount round trip folds to the GPR `CNT`:
  `fmov d0, x1 ; cnt v0.8b, v0.8b ; addv b0, v0.8b ; fmov w0, s0` ->
  `cnt x0, x1` ("NEON popcount foldable to CNT (CSSC)"). All vector
  stages must run in place on one register with strict adjacency;
  the 8B and 16B `CNT`/`ADDV` forms both match (the opening `FMOV`
  zeroed the upper half), and the closing transfer may read the S or
  D view into any GPR -- the count fits every view and both
  spellings zero above it. The rewrite never writes the vector
  register and nothing in the chain can kill it structurally, so
  emission always defers through the
  FP/vector-register liveness scan. This retires four instructions,
  two of them cross-register-file transfers. One honest limit: a
  chain that runs straight into `ret` -- the canonical standalone
  `__builtin_popcountll` emission -- stays unreported, because v0 is
  the FP return-value register and the scan stops conservatively at
  every control transfer; the realistic catch is the inlined chain
  whose vector register is reused shortly after.

## compare-and-branch synthesis (feature-gated: `-m cmpbr`)

* Armv9.6's FEAT_CMPBR -- optional from Armv9.5, mandatory from 9.6 --
  adds `CB<cc>`, which does a comparison and a conditional branch in
  one instruction and writes no flags. The compare in front of a
  conditional branch then disappears:
  * `cmp x1, x2 ; b.gt L` -> `cbgt x1, x2, L`
  * `cmp w0, #10 ; b.ls L` -> `cbls w0, #0xa, L`
  ("CMP + B.cond foldable to compare-and-branch (CMPBR)"). The check
  is silent without `-m cmpbr`: a target that does not implement
  FEAT_CMPBR finds the encoding UNDEFINED.
* The condition maps across unchanged. `CB<cc>` spells its condition
  into the mnemonic, and the ten it can express -- `EQ`/`NE`, the
  signed `GT`/`GE`/`LT`/`LE`, and the unsigned `HI`/`HS`/`LO`/`LS` --
  are exactly the ten a `CMP`'s flags define as a comparison of the
  two operands (`HS` is `C`, `GE` is `N == V`, and so on), so each
  `b.<cc>` becomes `cb<cc>` of the same operands in the same order.
  `MI`/`PL` read a sign and `VS`/`VC` an overflow that no comparison
  of values reproduces; `AL`/`NV` are not conditions. None opens.
* Only the two compare spellings `CB` mirrors open: shifted-register
  with `LSL #0` (`cmp Rn, Rm`) and immediate with `sh = 0`
  (`cmp Rn, #imm12`). A shifted or extended-register compare has no
  `CB` operand for the shift; `CMN` compares against a negated operand
  and `TST` against a mask, neither of which `CB` expresses.
  `cmp Rn, XZR` is the register spelling of `cmp Rn, #0` and reports
  as the immediate form, so no suggestion has to name a zero register.
  `Rn = 31` never opens: it is SP in the immediate form, which `CB`
  cannot encode (its `Rt = 31` is the zero register), and a degenerate
  `XZR` compare in the register one.
* Two encoding windows gate the rewrite:
  * **The comparand.** `CB<cc>` (immediate) carries an unsigned 6-bit
    field. `EQ`/`NE`/`GT`/`LT`/`HI`/`LO` encode it directly and reach
    0..63. The other four are assembler pseudo-instructions that shift
    the stored value by one: `CBGE`/`CBHS` assemble as `CBGT`/`CBHI`
    of `imm-1` and so reach 1..64, `CBLE`/`CBLS` as `CBLT`/`CBLO` of
    `imm+1` and so stop at 62.
  * **The reach.** `CB`'s `imm9` spans -1024..1020 bytes where
    `B.cond`'s `imm19` spanned +-1MB. The `CB` sits at the compare's
    address, 4 bytes ahead of the branch, so the displacement it must
    encode is `imm19 + 1` words -- the same accounting the `TBZ` fold
    makes, and conservative by one word for a forward target, which
    deleting the compare pulls 4 bytes closer.
* A zero comparand is left to the baseline folds rather than reported
  twice. [`cmp Rn, #0` + `b.eq`/`b.ne`](#compare-zero-branch-foldable-into-cbzcbnz)
  is already `CBZ`/`CBNZ` (and `b.hi`/`b.ls` reduce to those once the
  compare pins `C = 1`), and
  [`b.lt`/`b.ge`](#compare-zero-signed-branch-foldable-into-tbztbnz)
  is already `TBZ`/`TBNZ` of the sign bit -- none of which needs an
  extension. `HS` and `LO` are not folds at all after a zero compare
  (`C = 1` makes `HS` always taken and `LO` never), and `CBHS #0` is
  outside `CBHS`'s window anyway. `GT` and `LE` are what remains, and
  they are genuinely new: no baseline instruction tests `> 0` or
  `<= 0` in one word.
* **Soundness: both edges of the branch are proven, not one.** The
  rewrite deletes the compare and `CB` writes no flags at all, so the
  old NZCV must go unread whichever way the branch goes. The
  fall-through half is the usual deferred scan. The taken half is the
  part that makes this check different from every other branch fold
  here: those assume NZCV is dead at the target -- fair for a
  zero-test producer, whose flags a compiler rarely reuses -- but this
  one's producer is a general two-register compare, which is exactly
  what a compiler *does* reuse across a branch. clang's three-way
  comparator is the shape, and `/bin/ls` is full of it:

  ```asm
  cmp   x10, x11
  b.le  L         ; L below re-reads N/Z/V from THIS compare
  mov   w0, #1
  ret
  L: b.ge ...
  ```

  Folding there would leave `L` reading undefined flags. So emission
  additionally requires a forward scan *starting at the branch
  target* to reach a flag overwrite -- or a call or return, past which
  the PCS makes the flags caller-clobbered -- before any reader, under
  the same bounded window and the same conservative classification as
  the fall-through scan, except that it follows the direct branches
  that leave the flags alone: a `B` to its destination and a
  `CBZ`/`CBNZ`/`TBZ`/`TBNZ` down both edges, each straight run under
  its own window, 64 instructions and 8 pending edges in all.
  Anything short of that proof refuses: no scanned buffer, a path
  leaving it, a reader, an indirect jump, or an expired window or
  bound. On macOS 26's `/bin/ls`, before the scan followed branches,
  it refused 16 of 52 candidate pairs, leaving 36 findings in 3817
  instructions: six are the comparator shape above, where the target
  genuinely re-reads the deleted flags, and the other ten were
  conservative -- a `CBZ`/`CBNZ` or an unconditional `B` at the target
  ended the scan before it could reach a kill. Following them, macOS
  27's `/bin/ls` reports 44 pairs where it reported 36, and
  `/usr/lib/dyld` 3,747 where it reported 3,082. What survives is not
  a trickle: arm64e `/usr/lib/dyld` (macOS 26) reported 2550 pairs in
  161738 instructions, spread across all ten
  conditions (`cbne` 1366, `cbeq` 658, then the unsigned four, with
  the signed `cbgt`/`cble`/`cblt`/`cbge` the tail at 64), and every
  one of them re-assembles as a real `CB<cc>` at its own
  displacement.
* Not implemented: `CBB<cc>` and `CBH<cc>`, the byte and halfword
  compares. They pay off only by deleting an explicit
  `UXTB`/`UXTH`/`SXTB`/`SXTH` ahead of the compare -- a 3-for-1 or
  4-for-1 fold with its own liveness argument -- since on already
  narrow values `CB` itself is the same one instruction. See
  [TODO.md](TODO.md).

## three-operand SHA3 logic synthesis (feature-gated: `-m sha3`)

* FEAT_SHA3 -- optional from Armv8.2, never mandatory -- carries four
  instructions that are general bit-mixing rather than Keccak-specific.
  Two of them collapse an adjacent pair:
  * `eor v0.16b, v1.16b, v2.16b ; eor v0.16b, v0.16b, v3.16b` ->
    `eor3 v0.16b, v1.16b, v2.16b, v3.16b`
    ("EOR + EOR foldable to EOR3 (SHA3)")
  * `bic v0.16b, v2.16b, v3.16b ; eor v0.16b, v1.16b, v0.16b` ->
    `bcax v0.16b, v1.16b, v2.16b, v3.16b`
    ("BIC + EOR foldable to BCAX (SHA3)")
* Soundness is as simple as it gets in this tool. `EOR3` is
  `Vn EOR Vm EOR Va` and `BCAX` is `Vn EOR (Vm AND NOT Va)`, which is
  exactly what the pairs compute -- pure bitwise identities over the
  same 128 bits, with no lane width, rounding, exception, or flag
  behavior to preserve. Both were checked by execution as well as by
  the pseudocode: 200,000 random vector triples through each spelling,
  bit-identical.
* Only the 16B forms open and close. Neither fused instruction has an
  8B form, and an 8B pair zeroes the destination's upper half where
  the fused one would write real data. The three-same logic ops share
  one encoding class and are separated only by U (bit 29) and size
  (bits 23..22), so `AND`/`ORR`/`ORN`/`BSL`/`BIT`/`BIF` are excluded by
  pinning both.
* The consumer must read the temp in exactly **one** source slot. With
  both sources equal to it the `EOR` cancels to zero, which no
  three-operand form reproduces. The producer's own sources may be the
  temp: deleting the producer leaves them holding the value it read
  itself, so the in-place `eor Vt, Vt, Vb ; eor Vt, Vt, Vc` spelling
  -- the one compilers actually emit -- folds like any other.
* The rewrite deletes the producer, so its destination must be dead
  afterward. A consumer writing that same register kills it
  structurally and emits on the spot; a fresh destination defers
  through the vector-register liveness scan
  (`armlint_advance_pending_fp`). In practice the structural path is
  the whole population: of OpenSSL 3.6.3 libcrypto's 106 adjacent
  dependent pairs of this shape, 71 have the in-place destination and
  35 do not -- and none of the 35 commit, because that scan treats a
  written vector operand as also read unless the writer is on the
  pure-overwrite whitelist (loads and scalar FP then; four vector
  forms since, see the MOVI + vector compare fold), so a following
  vector op merely fails to prove the temp dead. False negatives only.
* **The side-entry gate is load-bearing here, not a formality.** 19 of
  those 71 pairs are suppressed because the consumer is a direct
  branch target -- in libcrypto's AES loops, two `b` instructions land
  on the second `eor`:

  ```asm
  36f8: b        0x3704
  36fc: aesd.16b v1, v17
  3700: eor.16b  v1, v1, v18
  3704: eor.16b  v1, v1, v31   ; <- branched to from 36c8 and 36f8
  ```

  A path entering at `3704` never ran the producer, so the fused
  `eor3` would mix in `v18` where the original mixes in nothing. That
  leaves 52 reported findings, every one of which re-assembles as a
  real `EOR3` and, executed against its original pair over 20,000
  random register states, computes the identical result.
* Yield is narrow and concentrated: 52 in libcrypto (560349
  instructions), 10 in `go`, 0 in `dyld`, 0 in librustc_driver. This
  is a crypto-and-hashing fold, not a general one.
* Actionability caveat, the same one `-m pauth` carries: FEAT_SHA3 is
  never mandatory, so `-m sha3` is a real assertion about the target
  rather than an architecture-version floor. A library that dispatches
  on it at runtime keeps the two-instruction path on purpose -- and
  libcrypto is exactly that library, already shipping 65 `xar`
  instructions in a FEAT_SHA3 Keccak path alongside the portable code
  these findings come from.
* Not implemented: `XAR` (`(Vn EOR Vm)` rotated right per 64-bit lane)
  and `RAX1` (`Vn EOR ROL(Vm, 1)`). Both fold three or more
  instructions rather than two, since a NEON lane rotate is itself a
  shift pair; see [TODO.md](TODO.md).

## split pointer-authentication return foldable into RETAA/RETAB (feature-gated: `-m pauth`)

* A pac-ret epilogue restores the signed return address, authenticates
  it, and returns. The authenticate-and-return steps take two
  instructions in the portable spelling; Armv8.3's combined forms do
  both in one -- same key (IA/IB), same modifier (SP), same register
  (x30):
  * `autiasp ; ret` -> `retaa`
  * `autibsp ; ret` -> `retab`
  ("AUTIASP/AUTIBSP + RET foldable to RETAA/RETAB (PAuth)"). Both
  sides are fixed words, matched raw under strict adjacency.
* The split spelling exists for portability, which is why the check is
  opt-in on a general target: AUTIASP/AUTIBSP live in the hint space
  and execute as NOPs on pre-Armv8.3 cores, so one binary hardens
  where the keys exist and still runs everywhere -- while RETAA/RETAB
  are UNDEFINED there. `-m pauth` asserts the target guarantees v8.3.
  An arm64e slice does guarantee it -- FEAT_PAuth is the ABI's whole
  premise -- so the driver arms `-m pauth` automatically there (the
  same cpusubtype gate that auto-arms the PAC audit; see the PAC
  hygiene audit section and scan_macho). A plain arm64 slice keeps the
  flag opt-in, since it may target a pre-v8.3 core. Compilers already
  emit the combined forms at a guaranteed-v8.3 baseline (arm64e,
  `-march=armv8.3-a` and up); the check surfaces the residue, which is
  real: macOS 26's arm64e `/usr/bin/ssh` carries 42 adjacent
  `autibsp ; ret` pairs alongside its 762 `retab`s -- and now reports
  them with no flag.
* Soundness fine print: the combined forms do not write the
  authenticated address back to x30, so after the return the register
  holds the still-signed value where the split form left the raw one.
  AAPCS64 makes x30 a plain temporary once the call returns -- no
  conforming caller reads it -- the register twin of the
  BL-clobbers-NZCV argument the flag-liveness scan makes. On a forged
  return address both spellings deny the hijack; only the diagnosis
  point differs: FEAT_FPAC faults the standalone AUT precisely, the
  combined form faults given FEAT_FPACCOMBINE, and cores with neither
  branch to a poisoned address in both spellings.
* The side-entry gate is load-bearing here, not a formality. A shared
  epilogue whose RET is a direct-branch target is reached by paths
  that never signed x30 (shrink-wrapped fast paths), and the folded
  RETAA/RETAB would authenticate a raw pointer there -- a fault, not
  a slowdown. In that same `/usr/bin/ssh`, 18 of the 42 pairs are
  exactly this shape (each one confirmed branch-targeted at the RET)
  and are suppressed; the 24 clean pairs are reported.
* Exclusions: `ret x17` (the combined forms are x30-only); the
  zero-modifier AUTIAZ/AUTIBZ (no combined zero-modifier return
  exists); the general-encoding `autia x30, sp` spelling (identical
  semantics, unseen in compiler output); tail calls (`autibsp ; b
  target` has no combined form, and `autiasp` + `br x30` is left to a
  future `br x30` -> `ret` canonicalization).

## PAC hygiene audit (`-a pac`; auto-armed on arm64e)

* The `-a <audit>` class is different in kind from `-m`: `-m` asserts
  what the target supports so rewrites may use it, while `-a` opts
  into informational findings that flag missing hardening rather
  than a missed fold. `-a pac` audits a binary against the full
  pointer-authentication contract that arm64e code follows. Audit
  findings are review items, a benign residue is expected, and they
  ride the regular reporting machinery (so they are counted in the
  same opportunities summary; the "(PAC audit)" suffix marks their
  kind).
* The audit arms automatically on arm64e Mach-O slices. An arm64e
  slice is one whose cpusubtype is CPU_SUBTYPE_ARM64E -- the ABI in
  which every function signs its return address and routes indirect
  calls through the authenticated branches -- so the audit's central
  assumption (the binary opted into pac-ret) is exactly true there,
  and the driver enables it with no flag. The gate is deliberately
  narrow: a plain arm64 slice never opted in, so arming it would flag
  every function's spill (the gh figures below). The detection is one
  cpusubtype test in scan_macho; an explicit `-a pac` still forces
  the audit on any slice, e.g. a plain arm64 binary hand-built with
  `-mbranch-protection=pac-ret`.
* "LR spill without PACIASP/PACIBSP (PAC audit)": pac-ret exists
  because a return address spilled to the stack is the classic ROP
  target -- sign it before it leaves the register file and a stack
  overwrite faults at authentication instead of steering the return.
  The check flags any SP-based spill of x30 (STP pre-index or signed
  offset with either data register x30; STR unsigned offset or
  pre-index) with no PACIASP/PACIBSP in the same straight-line run: a
  16-instruction window reset by any control transfer, because real
  prologues sign first and never branch between the signing and the
  save (interposed callee-saved pairs sit comfortably inside the
  window). Leaf functions never spill x30, so they need no signing
  and produce no findings. Out of scope: non-SP bases (a jmp_buf in
  setjmp is a real PAC surface but a different shape) and STP
  post-index (not a prologue store).
* "unauthenticated BR/BLR (PAC audit)": in fully signed code,
  function-pointer transfers go through BRAA(Z)/BLRAA(Z), which
  authenticate the target register before branching; each raw BR/BLR
  is a JOP hazard. The dominant benign shape is compiler switch
  dispatch, and a jump-table classifier keeps it off the worklist:
  the clang idiom `adrp xB ; add xB,xB,#off ; ldrsw xE,[xB,xI,lsl #2]
  ; adr xA,#. ; add xT,xA,xE ; br xT` computes its target as a
  PC-relative base plus a signed offset read from a statically
  addressed (read-only) table -- not a corruptible pointer -- so a BR
  to exactly that `xT` is dismissed. The match is strict-adjacency and
  deliberately narrow: for an audit the dangerous error is hiding a
  real hazard, so only this exact five-producer shape is recognized.
  What still surfaces: every BLR (a call has no jump-table form),
  linker long-branch veneers (`adr`+`br`, no table load), the compact
  `ldrb`-scaled table variant (a different idiom, left for a future
  pass), and any genuinely unclassified branch. The authenticated
  variants and RET differ in encoding and never match.
* "zero-discriminator authenticated BR/BLR (PAC audit)": the next
  rung of the same ladder. BRAAZ/BLRAAZ (and the B-key BRABZ/BLRABZ)
  authenticate their target, but against the constant-zero modifier,
  so a passing check proves only "some pointer signed with this key
  and discriminator zero" -- and that class is enormous, because the
  arm64e C ABI signs every plain function pointer IA with
  discriminator zero. An attacker who can overwrite the slot swaps in
  any other IA+0-signed pointer in the process; PAC then
  authenticates the substitute happily. This is the weakest live PAC
  form: above raw BR/BLR (which prove nothing) and below the
  diversified BRAA/BLRAA `Xn, Xm` forms, whose modifier -- typically
  the pointer's storage address, `__ptrauth`-style address diversity,
  possibly blended with a constant discriminator -- narrows the
  substitution class to pointers signed for that one slot. The
  encodings differ in the Z bit (24) and the modifier field, so the
  diversified forms never match, including the `Xm = SP` spelling;
  RETAA/RETAB are SP-diversified by construction and are a different
  encoding entirely. Findings are worklist items, not errors: IA+0 is
  the ABI floor wherever C function pointers must stay
  interchangeable across translation units, so each site is a
  candidate for a `__ptrauth`-qualified upgrade rather than a bug --
  which is exactly the audit-class framing.
* Calibration on macOS 26 (Apple's arm64e system binaries): zero
  unsigned LR spills across ls, zsh, ssh, and sshd -- Apple's signing
  is complete, and the window produces no false positives over
  thousands of signed prologues. Every raw BR in these four is the
  clang jump-table idiom (ls 1, ssh 3, sshd 3, zsh 22, bash 18 --
  each of the 47 byte-verified against the disassembly, zero
  mismatches), so the classifier empties the raw-BR worklist
  entirely; what would remain on other binaries is veneers, the
  `ldrb` variant, or real hazards. Over a binary that never opted
  into pac-ret the LR-spill flag reports every function by design --
  the assertion is simply false there (Homebrew's plain-arm64 gh:
  31109 spills and 20129 raw BLRs, Go emitting neither signing nor
  authenticated calls; its jump-table BRs use a different idiom and
  stay flagged too). That gap is exactly why the auto-arm gates on
  cpusubtype rather than firing everywhere: the four system binaries
  above are arm64e and now surface their worklists with no flag,
  while gh and the other
  Homebrew arm64 binaries stay silent unless `-a pac` is asked for
  explicitly.
* Zero-discriminator census over the same corpus (August 2026,
  independently byte-verified with a mask scan): ssh 6 braaz + 103
  blraaz, sshd 5 + 34, zsh 17 + 426, ls 1 + 1, bash 10 + 75, dyld
  23 + 146; no B-key Z form anywhere. The sampled shapes are exactly
  the ABI floor: a loaded function pointer, a CBZ NULL check, then
  `blraaz x8` (a C callback invocation), and in zsh a fully signed
  epilogue -- `autibsp` plus the auth-failure `brk` trap -- ending in
  `braaz x2`, a tail call through a C function pointer. dyld is the
  calibration for the rung above: alongside its 169 zero-discriminator
  sites it makes 571 `blraa` + 79 `braa` diversified transfers, so
  the upgrade the finding suggests is standard practice in the one
  binary whose job is authenticated dispatch. libcapstone and gh
  (plain arm64) contain none of these encodings at all.

## immediate-misfit audit (`-a imm`)

* The MOV-chain folds report a materialized constant that its consumer
  could have taken as an immediate. `-a imm` reports the complement:
  `movz x16, #0x1000000 ; cmp x0, x16`, where the value sits outside
  the consumer's immediate encoding -- not `0..0xfff` or a 4 KiB
  multiple up to `0xfff000` for `ADD/SUB/ADDS/SUBS/CMP/CMN` (nor
  sign-crossed), not a bitmask immediate for `AND/ORR/EOR/ANDS/TST`
  (the complemented constant for `BIC/ORN/EON/BICS`), outside `imm5`
  for `CCMP/CCMN`, outside the scaled `imm12` / `simm9` range for a
  register-offset `LDR/STR` indexed by the constant.
* Nothing in the code can be rewritten -- the chain is already the
  cheapest spelling of that value -- so like `-a pac` the audit is
  informational, and its review item is the constant itself. (A plain
  `ADD`/`SUB` of a constant below 2^24 is the exception: when the
  constant's register dies,
  [the two-immediate fold](#mov--addsub-foldable-to-two-immediate-addsubs)
  reports the site too, and the audit still lists the value.) When the
  value is one the code's author chose (an object-size limit, a
  sentinel's address, the bit assignment of a flags field), choosing
  it one step differently turns every site into the immediate form.
  The detail names what would have encoded: the two nearest 4 KiB
  multiples; the bitmask immediates fewest bit flips away, plus the
  mask widened with every bit above it set when that encodes (`0xdf`,
  the byte with its ASCII case bit clear, is not a bitmask immediate
  but `0xffffffdf` is, and the two agree on any operand without bits
  above the mask); the `imm5` and offset ranges (a load/store misfit
  is reported as its byte offset, with the access size). The summary
  tallies the audit by value into two "Immediate misfits by value"
  tables, each most frequent first. The first holds the constants
  within one step of an immediate form -- an add/sub magnitude up to
  `0x1000000`, so a 4 KiB multiple lies within 4 KiB of it; a bitmask
  at most two bit flips away; a `ccmp` magnitude up to 63; a
  load/store byte offset within twice the scaled range of its access
  size (or the 256 bytes below the unscaled range) -- which is the
  renumbering worklist. The second holds everything beyond reach:
  NaN-box tags, `INT64_MIN` as an enum niche, hashes, whose whole
  magnitude is the point. A real corpus is dominated by the second
  kind (on Firefox's libxul.so they fill the top 30 rows of a merged
  table), which is why the two are kept apart.
* Operand rules are the sibling folds' -- the constant in an
  immediate-capable slot, the other operand neither ZR nor the
  constant register, strict adjacency -- except that the chain and
  consumer widths may differ: a W consumer reads the low half of an X
  chain exactly, and a W chain zero-extends into an X consumer. Zero
  and all-ones constants are skipped (the `MOV #0` fold and the
  self-op identities own them). Emitted immediately, with no liveness
  proof: a live constant register amortizes the materialization
  across its consumers, but each of them still pays for the register
  operand the immediate form would not need.
* On V8's JetStream 3 JIT output (14.0M instructions, `-m v8 -a imm`)
  the table opens with the constants a renumbering would reach: the
  write barrier's read-only-space bound, a 16 MiB reservation size
  one step past `0xfff000` (92,109 sites; fixed in V8 by comparing
  against the largest encodable bound); the hole sentinel `0x2fffd`
  (12,035; pinned to a 64 KiB boundary by its unmapped payload, so
  only a split `sub`/`cmp` reaches it); `kIsNotStringMask |
  kIsNotInternalizedMask` = `0xffffffa0` (4,753; contiguous if two
  string-type bits swapped places); the Map bit-field pairs `0x12`
  and `0x9` (3,840 and 1,176; contiguous if the bits were adjacent);
  and a read-only map at `0x1c81` (3,449; its hot siblings sit under
  the 4 KiB line). The residue is the expected kind: `String::
  kMaxLength`, Unicode code points a regular expression compares
  against, and -- the whole `ldr/str offset` class, 27,680 sites --
  frame slots below `fp - 256` and compressed fields more than 255
  bytes into an object, whose tagged offsets (a multiple of 4 minus
  the heap-object tag) can never take the scaled form.
* On Firefox 155's libxul.so (28.6M instructions, 98,262 audit
  findings over 15,291 distinct constants) the within-reach table
  opens with `0x50` under `tst` (2,707 sites: `JS::shadow::Zone::
  GCState` has Sweep = 4 and Compact = 6, so the inline
  `isGCSweepingOrCompacting` test is a two-bit mask one flip from
  contiguous), `0x270f` under `cmp` (2,501: `nsAtom`'s
  `kAtomGCThreshold = 10000`, tested as `++count >= 10000` and so
  compared against 9999 -- 8193 would encode), `0x15f90` (1,000:
  glean's `PAYLOAD_ACCESS_WATERMARK = 90000 - 1`; `0x16000 - 1`
  would encode), and the byte loads at `0x10d9`..`0x10dd` (362:
  `Document` bit-field bytes just past the 4 KiB byte-load range).
  The beyond-reach table is led by `INT64_MIN` under `cmp` (11,978:
  the niche rustc gives the dataless variants of a `Vec`- or
  `String`-carrying enum that has two or more of them, one site per
  monomorphization, plus Gecko's `TimeDuration` Forever sentinel),
  the JS::Value shifted tags, and the four 32-bit words of the
  cycle-collection IIDs that every `QueryInterface` compares -- none
  of which a renumbering reaches.
* Its twin, the [constant audit](#constant-audit--a-const) below, reads
  the same consumers for the constants that do encode.

## constant audit (`-a const`)

* The immediate-misfit audit's twin: the same four consumers --
  `add`/`sub`/`adds`/`subs` with `cmp`/`cmn`, the logical ops with
  `tst`, `ccmp`/`ccmn`, a register-offset `ldr`/`str` indexed by the
  constant -- fed by an adjacent `movz`/`movn`/`movk` chain under the
  same operand rules, for the constants that DO encode: `movz w8, #0 ;
  cmp w6, w8`, where `cmp w6, #0` was available. One classifier serves
  both audits (`imm_audit_classify`); the misfit audit reports the
  sites it marks unencodable, the constant audit the rest.
* The MOV-chain folds report this shape as a 2-for-1 once the forward
  register-liveness scan proves the constant's register dead, since
  their rewrite deletes the chain. The audit reports every site with
  no proof: the consumer's immediate form is a valid rewrite with the
  chain kept, so the finding renders that form -- `-> cmp w6, #0x0`;
  `-> cmn w2, #0x1` for a negative whose magnitude encodes
  sign-crossed, and `ccmn` likewise; `-> mov w9, w10` for a plain
  `add`/`sub` of zero; `-> and w9, w10, #0xffffff00` for `bic` of
  `0xff`, the complemented mask being the one with an immediate form;
  `-> ldr x0, [x2, #0x100]` or the `ldur`/`stur` spelling when only the
  unscaled offset fits. A site the fold proves is reported under both
  names. Zero and all-ones under a logical op are identities rather
  than immediates and stay skipped, as in the misfit audit; zero under
  `add`/`sub`/`cmp` is the headline case and is reported, the table's
  hint naming the zero register and `cbz`/`cbnz`.
* Why no proof: in compiler output the deletion proof fails for reasons
  unrelated to the site -- the scan stops at a call, or the allocator
  keeps the register for a second use -- and a JIT whose register
  allocator materializes every constant input produces the shape at
  every compare, with a deoptimization call on the branch's other
  edge. The fold's count is what a peephole could delete; the audit's
  is the population an instruction-selection change reaches.
* The summary tallies the audit by (consumer class, width, constant),
  the constant as the consumer reads it (a load/store as its byte
  offset), in a third by-value table after the misfit audit's two,
  with the immediate form as its hint column; the finding carries the
  tuple on the same fields as a misfit finding plus a fit flag.
* Corpora. V8's Maglev tier over JetStream 3 (74 benchmarks, 10.9M
  instructions, `-m v8 -a const`): 15,928 sites -- 14,486 `cmp`, 1,075
  `cmn`, 228 `subs`, 50 `sub`, one `add`, 88 bitmask -- led by zero
  (3,808), one (965), and -2 and -1 under `cmn` (482 and 442). Maglev's
  compare, branch and bounds-check nodes asked the register allocator
  for both operands in registers, so every constant they compared
  against was materialized first; with the constant taken as an
  immediate in the IR (a pending V8 change, `[maglev] Take the constant
  operand of int32 compares as an immediate`), the same corpus reports
  2,534 sites, zero at 1,181. clang-24 (21.9M instructions): 4,167 sites,
  2,544 add/sub, 1,191 bitmask and 432 load/store, led by `movz x11,
  #0 ; cmp x10, x11` throughout GlobalISel's match-table executor
  (1,566 zero compares) and `movz w10, #0x1, lsl #16 ; orr w9, w9,
  w10` in `AArch64AsmBackend::getFixupKind` (675). SpiderMonkey Ion
  (16.5M): 2,635, of which 2,481 are one `tst` of a single-bit flag in
  its inline-cache stubs, the mask moved through an allocated register
  (`mov w1, #0x2 ; tst w0, w1`; `0x20000` 417, `0x8` 379, `0x20` 344).
  SpiderMonkey Baseline (35.8M): 321, small `cmp` constants. go 1.27
  (1.67M): 27, of them 26 `cmn #1`.
  dyld (169k): 13. bash (119k): none.
* Left out. A compare with the constant on the LEFT (`movz w2, #0xe0 ;
  cmp w2, w9`): `subs` has no immediate slot for Rn, so the rewrite
  swaps the operands and commutes the condition of every flag reader,
  which neither the audit nor the folds follow; in the Maglev corpus
  that was the larger half, 11,343 of 24,476 constant compares, every
  constant-index bounds check (`CheckInt32Condition(3, length)`) among
  them (see TODO.md). A constant built by the bitmask `mov` alias
  (`orr Rd, zr, #imm`) opens no chain and is not seen by either audit:
  578 of 215,190 materialized-constant consumers in that corpus. A
  consumer in a shifted- or extended-register form (`add x3, x1, x2,
  lsl #2`, `ldr w0, [x1, w2, uxtw #2]`) is outside all four classes,
  as it is for the folds.

## UNPREDICTABLE register overlap (`-a correctness`)

*Correctness audit: reported only under `-a correctness`.*

* A memory access whose behaviour the architecture does not define
  because two of its register fields name one register. Every other
  finding says the code is longer or slower than it need be; this one
  says it is suspected wrong. Four names, one per family:
  * "load with writeback into its own base (UNPREDICTABLE)": `ldr x0,
    [x0], #8`, `ldr x1, [x1, #8]!`, and the same for `ldrb`, `ldrh`,
    `ldrsb`, `ldrsh`, `ldrsw`, `ldraa`/`ldrab` with writeback, and an
    `ldp`/`ldpsw` with writeback whose base is either register loaded.
  * "store with writeback of its own base (UNPREDICTABLE)": `str x0,
    [x0, #-16]!`, `stp x1, x2, [x1, #-16]!`.
  * "load pair into one register twice (UNPREDICTABLE)": `ldp x0, x0,
    [x1]` in any addressing mode, general or vector, and `ldpsw`,
    `ldnp`, `ldxp` and `ldaxp` likewise.
  * "store-exclusive status overlaps an operand (UNPREDICTABLE)":
    `stxr w0, x0, [x1]` (the status lands on the value stored) and
    `stxr w1, x0, [x1]` (on the base), for `stlxr`, the byte and
    halfword forms and `stxp`/`stlxp` too.

  A base of SP never overlaps: register 31 is SP as a base and the
  zero register as a transfer. A store pair may name one register
  twice, and so may MTE's `stgp`.
* The architecture lets a core run these as a NOP, as UNDEFINED, or
  with an UNKNOWN value in the register or in memory, and cores do
  choose differently. Each form run on two of them (2026-12-06):

  | Form | Apple M4 | Cortex-A76 (Raspberry Pi 5) |
  |---|---|---|
  | `ldr x0, [x0], #8`, `ldr x1, [x1, #8]!` | undefined-instruction trap | loads; the writeback is dropped |
  | `ldp x1, x2, [x1], #16`, `ldp x0, x1, [x1], #16` | trap | loads both; the writeback is dropped |
  | `str x0, [x0, #-16]!`, `stp x1, x2, [x1, #-16]!` | trap | stores the old base, then writes back |
  | `ldp x0, x0, [x1]`, `ldp q0, q0, [x1]`, `ldxp x2, x2, [x1]` | trap | trap |
  | `stxr w0, x0, [x1]` | stores the old `x0`; `w0` becomes the status | the same |
  | `stxr w1, x0, [x1]` | stores through the old `x1`; `w1` becomes the status | the same |

  So code with a writeback overlap in it can pass every test on a
  Cortex-A76 and die of `SIGILL` on an Apple core.
* It is a review item with no rewrite. The fix is a different
  register, and only the code generator knows which. Assemblers refuse
  most of these, which is why a finding points at a generator that
  encodes for itself, a JIT or a `.inst`. clang's assembler does let
  three through: `ldp x1, x1, [sp], #16` (the same-register pair is
  checked only without writeback), `ldnp x1, x1, [sp]` and `ldxp x1,
  x1, [x0]`.
* The check reads the word, not the decoder's view of it. Capstone 5
  refuses the load forms above, so the linear sweep steps over them
  as data and no ordinary check could see one; `check_instructions`
  classifies the words Capstone refuses by hand, and a finding's
  disassembly is always the check's own. A reported word the decoder refused
  still counts among the bytes skipped, since nothing else linted it.
* A word is reported only where a walk reaches it from somewhere known
  to be code: offset 0 of the section or a function symbol, then by
  falling through and by following direct branches and calls. An
  unconditional branch, a return, `brk`, `udf` or a V8 constant pool
  ends a path. This is what keeps data out. The sweep also decodes the
  literal pools and jump tables in the text, and one word in 32 of the
  right class has Rt == Rn: a JIT's table of code addresses decodes as
  `stxp` after `stxp`, because the low word of each address begins
  `c82`. Without the walk the JetStream 3 and Octane dumps below gave
  1,217 findings. Requiring only that some direct branch target the
  word left 37, and the two disassembled were such tables: a
  SpiderMonkey pool guard is a branch nothing falls into, and it lands
  on the jump table behind the pool. With the walk there are none.

  The cost is that code entered only through an indirect branch is not
  checked, a switch's cases among it. The share of words the walk
  reaches, measured on 2026-12-06:

  | Corpus | Instructions | Reached | Findings |
  |---|---|---|---|
  | 3,952 ELF files from Debian 13 on a Raspberry Pi 5 (`/usr/bin`, `/usr/libexec`, `/usr/lib/aarch64-linux-gnu`) | 219.2M | 90.7% | 0 |
  | Firefox `libxul.so` | 28.6M | 91.1% | 0 |
  | `librustc_driver` (Mach-O) | 26.0M | 85.8% | 0 |
  | Xcode `clang` (Mach-O) | 14.2M | 90.9% | 0 |
  | `go` (Mach-O) | 1.6M | 95.1% | 0 |
  | SpiderMonkey, JetStream 3: Baseline | 34.1M | 94.3% | 0 |
  | SpiderMonkey, JetStream 3: Ion | 16.0M | 75.1% | 0 |
  | SpiderMonkey, JetStream 3: Wasm | 31.7M | 6.7% | 0 |
  | SpiderMonkey, JetStream 3: RegExp | 0.9M | 86.7% | 0 |
  | V8 JIT dump | 12.9M | 89.6% | 0 |

  The WebAssembly row is close to unchecked: a module is one symbol,
  and the walk gets little further than its entry. No corpus has a
  finding, and `libxul.so`, `librustc_driver`, `clang` and `go` have
  none without the walk either. So what the table shows is that these
  compilers and JITs do not emit the overlaps, and that the check is
  silent on 385M instructions of code that is right.
* Not covered: the overlaps of the memory-copy instructions (`cpy*`,
  `set*`), of `ldiapp`/`stilp`, and SVE's `movprfx` pairing rules,
  which are UNPREDICTABLE in the same sense.

## read of what a call left undefined (`-a correctness`)

*Correctness audit: reported only under `-a correctness`; the two
register findings also need `-m aapcs64`.*

* A call, and then a read of something the procedure call standard
  does not carry across it, with nothing in between having written
  it. The reader acts on whatever the callee happened to leave, which
  is the mark of a code generator that lost track of a clobber. Three
  findings:
  * "condition flags read after a call left them undefined": `bl f ;
    b.eq`, or `blr x8 ; cset w0, lt`. The readers are `b.cond`, the
    `csel` family, `ccmp`/`ccmn`, `fcsel`, `fccmp` (under any condition
    but `al`/`nv`) and `adc`/`sbc`. `mrs x0, nzcv` saves the flags
    rather than acting on them and is not one.
  * "scratch register read after an indirect call left it undefined
    (-m aapcs64)": `blr x8 ; add x0, x0, x9`, for x9-x17.
  * "upper half of a callee-saved vector register read after an
    indirect call (-m aapcs64)": `blr x8 ; str q8, [sp]`. A callee
    keeps d8-d15 and nothing above them, so the read is a store of
    q8-q15 or a full-width three-register vector operation on one.
    `fmov d0, d8` is not.
* The claim is straight-line and ends where it stops being certain: at
  any write of the thing tracked, at a branch target or a function
  symbol (another path may arrive with it set), at an unconditional
  branch or a return, and at a word that does not decode. It survives
  the fall-through of a conditional branch, so `blr x8 ; cbz x0, L ;
  b.eq M` is found. Call and reader must both be code the
  [UNPREDICTABLE check's walk](#unpredictable-register-overlap--a-correctness)
  reaches.
* The flags are claimed after every call, under no assertion: no
  convention armlint has met returns a result in NZCV. The one
  exception is found in the callee. LLVM's outliner moves a repeated
  run of instructions into a fragment its callers `bl` to, and the run
  may end in the compare whose branch stayed behind, or sit between a
  compare and its branch. So a direct call is skipped when its callee
  is straight-line code of at most 64 instructions ending in a return
  or a jump, calls inside it allowed (the outliner saves x30 around
  them). Before the rule allowed those calls, Apple's `clang` binary
  gave 3,235 findings, the one disassembled being `bl
  _OUTLINED_FUNCTION_4 ; b.eq`; with it, none. A small leaf function
  looks the same as a fragment and is skipped with them.
* The registers are claimed only under `-m aapcs64`, since a JIT and
  Go keep conventions of their own, and only after an *indirect*
  call. A compiler that sees the callee of a direct call may know
  which registers it leaves alone and keep values in them across the
  call, as GCC does under `-fipa-ra` (on at `-O2`); hand-written
  assembly does the same by agreement, as glibc's `__rawmemchr`
  returns through x15 after a `bl`. Claiming direct calls
  too gave 93,005 findings on the Debian corpus below, and an indirect
  call to a pointer is the case where neither can know. Three indirect
  calls are not that case and are exempt. Two are thread-local
  accesses, whose resolvers keep every register but x0: ELF's TLS
  descriptor sequence (`ldr xN, [x0, #lo12] ; add x0, x0, #lo12 ; blr
  xN`), and Mach-O's getter, matched as a call through a pointer
  loaded within the eight instructions before it from offset 0 of
  what x0 holds at the call (`ldr x9, [x8] ; mov x0, x8 ; blr x9`).
  That also exempts `p->fn(p)` with `fn` the first member. The third
  is arm64e's call of an imported function through its signed GOT slot
  (`ldr x16, [x17] ; blraa x16, x17`), where the callee is known after
  all: `ssh` and `bash` reach `___chkstk_darwin` that way, which keeps
  every register.
* A read has to be certain, and the access model the deadness proofs
  use errs toward one. Capstone 5 flags the destination of a 32-bit
  `adds` immediate as read and not written, and gives the register an
  atomic loads into no flag at all. The check therefore also requires
  the register in a field its instruction class reads, decoded from
  the word. Two reads are real and deliberate: Valgrind's
  client-request preamble rotates x12 through a full turn and ORs x10
  with itself on whatever they hold (five sites in Mesa's drivers
  follow a `blr`), and both are skipped.
* Measured on 2026-12-06, the registers with `-m aapcs64` where it
  applies. "Followed" is the calls the walk reached; "to a setter" is
  how many of those the scan followed to an instruction that wrote
  the flags, which is the evidence that a clean result is not a scan
  that never ran.

  | Corpus | Instructions | Calls followed | To a flag setter | Findings |
  |---|---|---|---|---|
  | 3,952 ELF files from Debian 13 on a Raspberry Pi 5, `-m aapcs64` | 219.2M | 15,118,250 | 2,253,043 | 0 |
  | `librustc_driver`, Xcode `clang`, Firefox `libxul.so`, `bash`, `ssh`, `vim`, `-m aapcs64` | 69.6M | 4,688,275 | 638,088 | 1 |
  | SpiderMonkey, JetStream 3: Baseline | 34.1M | 2,510,812 | 141,633 | 0 |
  | SpiderMonkey, JetStream 3: Ion | 16.0M | 215,881 | 47,438 | 0 |
  | SpiderMonkey, JetStream 3: Wasm | 31.7M | 56,576 | 641 | 0 |
  | SpiderMonkey, JetStream 3: RegExp | 0.9M | 14,080 | 1,279 | 0 |
  | V8 JIT dump | 12.9M | 884,087 | 95,220 | 0 |

  Of the Debian corpus's calls, 1,287,730 went to a callee short
  enough to be skipped for the flags, and 733,806 were indirect, of
  which 21,963 matched one of the exempt shapes.

  The one finding is a false positive, in `llvm::get_threadid` inside
  `librustc_driver`: the thread-local getter's address is kept in x20
  across an earlier call and reached by `blr x20`, with no load near
  it to recognize it by. Mach-O is where the register findings need
  reading with that in mind; the ELF corpus has none.

  The JIT dumps are not AAPCS64 code and were scanned without the
  assertion. An early version that claimed the registers there anyway
  gave 14,056 findings in Ion alone, two thirds of them `cmp x11, #1`
  or `ldr x9, [x12]` after a `blr`, which is why the assertion is
  required and why `-m v8` and `-m spidermonkey` refuse it.
* Not covered: v16-v31 and the SVE state, which a call also leaves
  undefined; x0-x8, where results come back; a read on a path that
  joins another; and a callee reached with `b` as a tail call.

## exclusive pair broken or mismatched (`-a correctness`)

*Correctness audit: reported only under `-a correctness`.*

* A load-exclusive (`ldxr`, `ldaxr`, `ldxp`, at any size) arms a
  monitor, and the store-exclusive that follows succeeds only if the
  monitor is still armed. The architecture promises that the loop
  makes progress only when nothing between the two touches memory or
  leaves the loop, and leaves a store-exclusive of another size or to
  another address than its load CONSTRAINED UNPREDICTABLE. Code that
  breaks the rules may work on one core and spin forever, or store
  without exclusivity, on another. Four findings, each reported at the
  store-exclusive:
  * "memory access between a load-exclusive and its store-exclusive":
    `ldxr x1, [x0] ; str x1, [sp, #8] ; add x1, x1, #1 ; stxr w2, x1,
    [x0]`. Any load, store or prefetch counts, the atomics among them.
    This is what a register allocator makes when it runs over a loop
    that was expanded before it and spills inside it, which is why
    LLVM expands compare-and-swap after register allocation at `-O0`.
  * "call between a load-exclusive and its store-exclusive": `bl`,
    `blr` or `svc` in between. The callee's return is itself an
    indirect branch, which the rules forbid.
  * "store-exclusive does not match its load-exclusive": another size
    (`ldxrb` then `stxr`, `ldxr` then `stxp`), or another address.
  * "store-exclusive with no load-exclusive before it": the store is
    the first thing after a function's entry, a call, a `clrex` or
    another store-exclusive, with no join in between. Its status
    result is then all it can be relied on for.
* The pairing is straight-line. A load-exclusive opens a region, and
  the next store-exclusive within 64 instructions closes it, unless an
  unconditional branch, a return, an undecodable word or another
  load-exclusive comes first. A conditional branch out of the region
  does not end it, since a compare-and-swap leaves that way and the
  path that stays is one the processor takes. Both instructions must
  be code the
  [UNPREDICTABLE check's walk](#unpredictable-register-overlap--a-correctness)
  reaches: a table of code addresses decodes as `stxp` after `stxp`.
* Another address is claimed only when proven. Compilers compute the
  address twice, into whatever register is free: GCC emits `add x0,
  sp, #128 ; ldaxr w0, [x0] ; cbnz w0, L ; add x2, sp, #128 ; stlxr
  w0, w1, [x2]`, and a first version that compared register numbers
  gave seven findings on the Debian corpus, all of that shape. So the
  store's base must have been set, since the load, by a 64-bit
  `add`/`sub` immediate that either takes the same source as the one
  just before the load with a different offset, or advances the
  load's own base by a nonzero amount. Anything else, a base copied
  into another register before the load among it, is taken as the
  same address.
* "No load-exclusive" is claimed only where the line from a known
  starting point to the store is unbroken: a branch target in between
  means another path may arrive with the monitor armed. The start of
  a buffer is not such a point unless a function symbol sits there.
* Not checked: system register writes, cache maintenance and other
  exception-generating instructions between the pair, which the rules
  also exclude; stores to `sp`-relative addresses moved by a change of
  `sp`; and anything reached only through a join or an indirect
  branch.
* Measured on 2026-12-07. "Pairs" is the store-exclusives the scan
  matched to an open load-exclusive and judged.

  | Corpus | Instructions | Pairs | Findings |
  |---|---|---|---|
  | 3,952 ELF files from Debian 13 on a Raspberry Pi 5 | 219.2M | 2,739 | 0 |
  | `librustc_driver`, Xcode `clang`, Firefox `libxul.so` and `XUL`, `bash`, `ssh`, `vim`, two `go` binaries | 103.9M | 2,895 | 0 |
  | SpiderMonkey (JetStream 3) and V8 JIT dumps | 95.6M | 0 | 0 |

  The JIT dumps say nothing either way: their atomics are the LSE
  instructions, and the 385 load-exclusive words in them are data the
  walk does not reach. Debian's pairs are spread over 605 files, the
  most in `rpi-connect` (228), `libatomic` (180) and the static
  `rpi-imager` (86); Homebrew's `go` holds 1,316 of the second row's.
  clang at `-O0`, `-O1` and `-O2` without LSE is clean on a file of
  C11 atomics.
* No rewrite: the fix belongs in whatever expanded the loop.


## frame not as the caller left it (`-a correctness`)

*Correctness audit: reported only under `-a correctness`; the stack
pointer and register findings also need `-m aapcs64`.*

* What a function owes its caller at a return: the stack pointer
  where it found it, the callee-saved registers as they were, and a
  return address that has been authenticated if it was signed. A path
  that skips part of the epilogue, or an epilogue that does not match
  its prologue, breaks one of them. Five findings:
  * "return with the stack pointer not restored (-m aapcs64)": `stp
    x29, x30, [sp, #-16]! ; cbz x0, L ; ldp x29, x30, [sp], #16 ; ret
    ; L: ret`, reported at the second `ret`, with how far sp is from
    its value at entry.
  * "callee-saved register not restored before return (-m aapcs64)":
    x19-x29 stored to the stack, then written, and not loaded again on
    any path to the return. The same for d8-d15, the halves of v8-v15
    a callee keeps: `stp d8, d9, [sp, #16] ; fmov d8, d0` and a return
    with no `ldp d8, d9` before it.
  * "return through a signed return address that was not
    authenticated": `paciasp` and then a plain `ret` with no `autiasp`,
    `retaa` or `xpaclri` on the way (the B-key and zero-modifier forms
    likewise). Where pointer authentication is enabled the return
    faults; on a core without it the instructions are no-ops and the
    bug is latent.
  * "return address authenticated at another stack pointer than it was
    signed at": `autiasp` or `retaa` while sp differs from what it was
    at the `paciasp`. sp is the modifier, so the authentication fails.
  * "stack pointer moved off 16-byte alignment": `sub sp, sp, #8`, or a
    load or store that writes sp back by an amount that is not a
    multiple of 16. An access through a misaligned sp faults wherever
    the alignment check is on, as it is for Linux and macOS user code.
    This one needs no path and is reported at the instruction.
* The first four come from a pass over each function before the scan.
  A function is the code from one entry (a function symbol, or an FDE
  start) to the next. From its entry the pass follows fall-through and
  the direct branches that stay inside it, and carries at each
  instruction: sp and x29 as offsets from sp at entry, or unknown;
  which of x19-x29 every path has saved and which every path has
  written since; whether x30 is signed, and sp when it was. Where
  paths join, what they disagree on becomes unknown, and unknown is
  never reported. sp is known through `add`/`sub` immediates and
  writeback, and through x29 (`mov x29, sp` ... `mov sp, x29`), so a
  dynamic allocation makes it unknown only until the frame pointer
  restores it.
* The register finding asks for a save first, and for "every path". A
  register written with no save may belong to an outlined fragment of
  a function that did save it, so that is not reported; neither is a
  write on some paths only. Any load into the register counts as its
  restore, wherever from, which is what `longjmp` and context switches
  need. A write to v8-v15 is a SIMD&FP data-processing instruction
  that names the register as its destination and that the decoder
  agrees writes it (`fcmp d0, #0.0` has 8 in those bits and
  `fcvtzs x8, d0` writes x8), or a literal load; a save is a store
  through sp or x29, or a structure store (`st1`) through any pointer,
  which is how hand-written code saves them.
* Three things stand in for what a stripped binary does not say:
  * *Calls that do not return.* The function after `bl abort` often
    has no symbol, and reads as the caller returning with its frame
    still built. Of the first version's 1,909 findings on the Debian
    corpus, 756 were the outlined code below and nearly all the rest
    this. A direct call followed by another function's entry, by
    padding or by the end of the section marks its callee as one that
    never returns, for every call of it. And at any return reached
    after a call with no part of an epilogue since (nothing moved sp,
    reloaded x29 or x30, or authenticated), nothing is reported.
  * *Outlined fragments.* LLVM's outliner moves pieces of prologues and
    epilogues into fragments that callers `bl` to (`add sp, sp, #1,
    lsl #12 ; ldp x20, x19, [sp, #32] ; ret`), and outlines again from
    what it outlined. A direct call to straight-line code of at most
    64 instructions that ends in a return takes that code's effect on
    sp and on the callee-saved registers, through up to three levels.
    A function that is itself such straight-line code is not judged.
    Those 756 findings were all in `sqv`, a Rust binary built for
    size.
  * *Fragments entered with a frame built.* A function that a branch
    from another function enters anywhere but at its start, such as
    GCC's `.cold` halves, is not judged. sp above its entry value is
    reported only when every path first went below it, and not for a
    function another one jumps to.
* The cost of those is recall: a return reached straight after a call
  is never reported, nor anything in a function with no branch.
  `mov x29, #0` in `_start` and the like need no rule of their own,
  since nothing saved x29 first.
* Not checked: x18; a tail call (`b`) made with the frame
  still built; code reached only through an indirect branch, a
  switch's cases among it; and, in an object file, any function that
  begins with a relocated instruction, where the walk stops.
* Measured on 2026-12-07, with `-m aapcs64` where the code is AAPCS64.
  "Returns" is the returns reached with sp known and judged; "signed"
  is the authentications reached with x30 signed, each one a pair the
  modifier check compared.

  | Corpus | Instructions | Functions | Returns | Signed | Findings |
  |---|---|---|---|---|---|
  | 3,952 ELF files from Debian 13 on a Raspberry Pi 5, `-m aapcs64` | 219.2M | 2,202,870 | 1,868,226 | 1,497,860 | 56 |
  | `librustc_driver`, Xcode `clang`, Firefox `libxul.so` and `XUL`, `bash`, `ssh`, `vim`, `-m aapcs64` | 100.6M | 1,143,611 | 762,979 | 6,599 | 112 |
  | SpiderMonkey, JetStream 3 (five dumps) | 82.7M | 74,598 | 512 | 0 | 0 |
  | V8 JIT dump | 12.9M | 15,268 | 6,575 | 0 | 1 |
  | Homebrew `go` | 1.7M | 16,258 | 14,535 | 0 | 0 |

  Every finding is the alignment one. The 56 in Debian are pixman's
  hand-written NEON compositing functions, which open with `sub sp,
  sp, #232` (or 88); the two Firefox builds carry the same 56. In the
  44 that use 232, nothing between that and the `mov sp, x29` that
  undoes it accesses memory through sp or calls, so nothing faults.
  V8's one is `str x0, [sp, #-8]!` in a builtin that fills stack slots
  in a loop and pushes a last single slot when the count is odd.
  SpiderMonkey keeps its own stack pointer in x28 and moves sp only to
  follow it. The JIT dumps and Go are not AAPCS64 and get the
  alignment and return-address findings only; neither signs return
  addresses.

  The stack, register and return-address findings are silent on all
  of it, so what they find is shown by the unit tests and the
  `frame_consistency` fixture, not by a corpus. For d8-d15 that
  silence covers 31,976 judged returns in the Debian corpus, and
  19,678 in the Mach-O one, of functions that saved one.
* No rewrite: the fix is in the prologue or epilogue that does not
  match.


## unwind information that does not match the code (`-a correctness`)

*Correctness audit: reported only under `-a correctness`, for a linked
ELF binary with an `.eh_frame`.*

* An unwinder that walks through a function reads its frame out of the
  call frame information: where the canonical frame address (CFA) is,
  where x30 was saved, and whether it was signed. If the table is
  wrong, the function still runs; an exception thrown through it, a
  backtrace, a profiler's stack walk or a debugger does not. Four
  findings, at a call unless said otherwise:
  * "unwind information places the frame where the code does not": the
    table's CFA, as sp or x29 plus an offset, is not sp as the entry
    found it.
  * "unwind information finds the return address where the code did
    not store it": the table has x30 at a slot other than the one the
    prologue stored it in, or still in the register.
  * "unwind information finds a callee-saved register where the code
    did not store it": the same for x19-x29, each against the slot the
    code stored it in while it still held the caller's value. An
    unwinder that gets this wrong hands the caller's frame a wrong
    register, which shows as wrong locals in a debugger and as a
    wrong value after an exception is caught.
  * "unwind information and the code disagree on whether the return
    address is signed": `DW_CFA_AARCH64_negate_ra_state` says one
    thing and the `paciasp`/`autiasp` the path ran say the other.
* The driver runs the call frame instructions of every FDE, the CIE's
  first, into rows; the library compares each row with what
  [the frame pass](#frame-not-as-the-caller-left-it--a-correctness)
  worked out for the function the FDE starts at. Kept of a row are
  its CFA (when it is a register plus an offset), its rules for
  x19-x30 and the signed state. An FDE with an instruction the reader does
  not know, or of a signal frame, gives no rows.
* Only calls are compared. A return address is what an unwinder looks
  up, and a table built for exceptions need be right nowhere else:
  LLVM without asynchronous tables describes a whole prologue at its
  end, and comparing every instruction gave 3,736 CFA findings on the
  Debian corpus, nearly all in Rust and LLVM binaries. One finding a
  function, the first call that disagrees. The exception is a rule
  given as an offset from sp (`DW_CFA_expression` with
  `DW_OP_breg31`), which is compared at every instruction: no compiler
  writes one, a hand-written directive sits after the instruction it
  describes, and the rule is wrong from the next push on whether or
  not the function ever calls.
* What is not judged:
  * A function whose table does not open with the CFA at sp. That is
    a handler entered with a frame already pushed, or a function
    whose prologue LLVM described at its first instruction because it
    scheduled a load ahead of the push.
  * A call into an outlined fragment. It may sit inside the prologue,
    before the table has caught up, and gave 602 findings in Rust's
    `sqv`.
  * A rule for x30 that is another register or an expression other
    than `DW_OP_breg31` with an offset (glibc's `_Fork` correctly has
    it in x0 across one call).
  * A return address after `xpaclri`: the register is stripped for
    `__builtin_return_address` while the saved copy stays signed, as
    the table says. Treating the strip as an authentication gave
    1,072 findings, 808 of them in libtsan's interceptors.
  * The save of x30 is its first store. x30 is a general register
    afterwards, and taking a later spill for the save gave 1,061.
  * For x19-x29, a call through a TLS descriptor (`ldr xN, [x0,
    #lo12] ; add x0, x0, #lo12 ; blr xN`): GCC treats the sequence as
    one instruction and brings the table up to date only at the next
    real call (47 findings).
  * A register whose slot the table does give in some other row of
    the function. The table then disagrees with the pass about which
    code runs when, not about the frame: the call is in an exception's
    landing pad, which the pass reaches by falling through from
    `_Unwind_Resume`, or in the other arm of a function whose saves
    GCC wrapped separately. That was 141 of the 148 findings left
    after the TLS rule, and leaves a wrong or missing directive as
    what is reported.
  * "Still in the register" for a register the function stores and
    never writes, which is true (libitm's `_ITM_beginTransaction`
    stores x19-x28 into a buffer), and a slot that is one of the two
    places the code put the caller's value (GCC sometimes stores it
    elsewhere before the save proper).
* Measured on 2026-12-07.

  | Corpus | Calls compared | With x30's slot known | With signing known | Findings |
  |---|---|---|---|---|
  | 3,952 ELF files from Debian 13 on a Raspberry Pi 5 | 13,650,580 | 12,654,959 | 12,939,780 | 13 |
  | Firefox `libxul.so` (ELF) | 1,891,098 | 1,752,813 | 1,885,725 | 1 |
  | SpiderMonkey and V8 JIT dumps | 0 | 0 | 0 | 0 |

  Seven are a bug in libgcrypt 1.11's hand-written AArch64 code,
  reported upstream on 2026-12-07. Five SM4 functions push `x29`/`x30`,
  give x30's slot as `DW_OP_breg31 +8`, an offset from sp, and then
  push `d8`-`d15` with only the CFA adjusted; from then on sp + 8
  holds a vector register, and the table has the return address 64
  bytes from where the code stored it. The SM3 transform and the
  ChaCha20-Poly1305 function do the same with successive pushes of
  x19-x28, so that every pair is described as living at sp + 0 and
  sp + 8 at once. Those two make no calls and are found by the
  every-instruction comparison of sp-relative rules alone.
  Five are the child of a `clone` in the sanitizer runtimes'
  `internal_clone` (libasan, libtsan, liblsan, libubsan, libhwasan),
  and the one in libxul has the same shape: inline assembly pops the
  child's function off its new stack and calls it, under a table that
  describes the parent. Nothing unwinds out of that frame, but the
  table is wrong there, and glibc's own `clone` marks x30 undefined at
  that point. The last is a false positive, libhwasan's hand-written
  `__hwasan_tag_mismatch_v2`, which is entered with a frame its caller
  pushed and defines its CFA above it on purpose.

  The JIT dumps carry no `.eh_frame`, so nothing is compared in them.
  Mach-O is not read: its `__unwind_info` is a different, compact
  format. An object file's `.eh_frame` is unrelocated and is skipped.
* No rewrite: the fix is in the directives, or in the generator that
  emits them.


## exclusive-monitor retry loop foldable into an LSE atomic (feature-gated: `-m lse`)

* The Armv8.0 atomic read-modify-write is a retry loop around the
  exclusive monitor; Armv8.1 FEAT_LSE does the whole thing in one
  wait-free instruction. Three shapes match, under strict adjacency
  plus exact branch targets -- the first check in the tree that
  validates a cycle:
  * `ldxr x8, [x0] ; add x9, x8, x1 ; stxr w10, x9, [x0] ;
    cbnz w10, back` -> `ldadd x1, x8, [x0]`
  * `ldxr x8, [x0] ; stxr w10, x1, [x0] ; cbnz w10, back` ->
    `swp x1, x8, [x0]`
  * `ldxr x8, [x0] ; cmp x8, x1 ; b.ne end ; stxr w10, x2, [x0] ;
    cbnz w10, back ; end:` -> `mov x8, x1 ; cas x8, x2, [x0] ;
    cmp x8, x1`
  ("LDXR/STXR loop foldable to LSE atomic (LSE)").
* The middle op picks the atomic: ADD -> LDADD, ORR -> LDSET, EOR ->
  LDEOR, BIC -> LDCLR directly; AND -> MVN + LDCLR, SUB -> NEG +
  LDADD, and ADD/SUB #imm12 -> MOV #imm + LDADD, where the pre-op's
  scratch reuses the loop's computed-value register -- dead by the
  same proof that justifies the fold (and excluded in-place, where
  the scratch would collide with the atomic's own destination, a
  CONSTRAINED UNPREDICTABLE encoding). Commutative ops accept either
  operand order; SUB and BIC need the loaded value on the left. All
  four sizes match, and the exclusive pair's ordering carries over
  exactly: LDAXR contributes the A suffix, STLXR the L.
* Equivalence rests on the architecture's own terms: both forms are
  the two official compiler mappings of the same C11 atomic RMW (GCC
  and LLVM emit the loop at `-march=armv8-a` and the single atomic
  at armv8.1+), and the LSE form is wait-free where the loop can
  livelock under contention. What the rewrite does NOT produce are
  the loop's scratches -- the computed new value and the
  store-exclusive status -- so emission defers until BOTH are
  overwritten before any read or control transfer: the tree's first
  dual-register death scan (armlint_advance_pending_lse; the swap
  and CAS shapes watch only the status, since SWP and CAS themselves
  preserve the old value).
* Real spellings, from Go: the status test is often the X-form CBNZ
  (the store-exclusive's W write zero-extends, so the wide view
  reads the same 0-or-1), and an X-form ALU between W-size
  exclusives is routine (the store keeps only the low bits, where
  add/sub and the logicals agree between widths; the wider
  destination is in the death set regardless). Both are accepted;
  the converse W-op-feeding-X-exclusives truncates and never
  matches.
* The CAS shape has its own contract. CAS compares its first operand
  against memory, stores the second on a match, and returns the old
  value in the first either way -- so the three-instruction rewrite
  re-materializes the comparand into the loaded register with a MOV,
  lets CAS deposit the old value exactly where the loop left it, and
  recomputes the flags with a trailing CMP whose operand order
  mirrors the original (Z alone is order-blind, N/C/V are not).
  Unlike the fetch-op shape, the only loop output the rewrite does
  not produce is the store-exclusive status, so the swap-style
  single-register watch covers it -- including gc's spelling where
  the status register IS the loaded register (REGTMP serves as
  both), in which case that one register's death covers the
  divergence on the success path (status 0 vs old value).
* Two CAS-only gates. First, the early exit must be `b.ne` to
  exactly the instruction after the closing CBNZ -- the tree's first
  forward branch-target validation -- so the compare-fail and
  store-success paths converge and one death scan covers both; the
  diverging shape (LLVM parks a CLREX block out of line) never
  matches. The compare-fail path also leaves the exclusive monitor
  armed where CAS does not, which well-formed code cannot observe (a
  STXR without its paired LDXR is CONSTRAINED UNPREDICTABLE).
  Second, the CMP must be the shifted-register form at exactly the
  exclusives' width, and only word/doubleword sizes match: an X
  compare over W exclusives would let the comparand's high bits veto
  a store CAS would perform, and byte/half loops compare through a
  zero-extended 32-bit CMP that byte-wide CASB/CASH cannot express.
  ZR passes where it never does elsewhere in the check: gc spells
  zero-expected CAS as `cmp w27, wzr` and CAS-to-zero stores WZR
  (698 of gh's 857 loops carry one or the other).
* Register sanity throughout: the address and operand must be
  loop-invariant, ZR participates nowhere, SP is no base, and the
  status register must be fresh (an alias of the address, value, or
  operand would clobber the next iteration -- and Rs == Rn or
  Rs == Rt is CONSTRAINED UNPREDICTABLE for STXR anyway). A branch
  into the loop interior is suppressed by the central side-entry
  gate; entry at the LDXR itself is the loop's own back edge and is
  fine.
* On the reference corpus the check is a Go-binary instrument: the
  macOS system binaries are all-LSE already (Apple's baseline is
  v8.1), while Homebrew's gh -- Go still targeting Armv8.0 --
  carries 2,255 exclusive loads. 1,398 of them sit in matching
  fetch-op skeletons, and 16 survive the death scan: inlined
  fetch-adds whose scratches provably die, each byte-verified
  (`c85ffc03 8b020063 c81bfc03 b5ffffbb` at `__text+0x139ac` is an
  in-place `ldaxr x3 ; add x3, x3, x2 ; stlxr w27, x3 ; cbnz x27`,
  with x3 overwritten two instructions after the loop and w27
  shortly after). The conservative discard of the other ~1,380 is
  the design working: Go's standalone atomic functions return the
  loop's computed value, which the single LD-atomic does not
  produce.
* The CAS side of the same census: 857 converging CAS skeletons,
  every one gc's intrinsic shape (acquire+release exclusives, REGTMP
  as both loaded and status register, the X-form CBNZ; zero
  diverging exits, zero immediate-comparand or CBNZ-as-compare
  variants). One survives the death scan, byte-verified at
  `__text+0x9b3d34`: `885ffcbb 6b1f037f 54000061 881bfca6 b5ffff9b`
  is `ldaxr w27, [x5] ; cmp w27, wzr ; b.ne +3 ; stlxr w27, w6,
  [x5] ; cbnz x27, -4` -> `mov w27, wzr ; casal w27, w6, [x5] ;
  cmp w27, wzr`, committed because gc happens to recycle REGTMP for
  an `adrp x27` page-address materialization one instruction after
  the loop's CSET. The ~856 discards are again the conservatism
  working: the CSET itself is fine (it reads the flags the trailing
  CMP reproduces), but gc then branches on the bool (inline sites)
  or returns (the out-of-line `atomic.Cas` bodies end `cset ; mov ;
  ret`) before REGTMP is rewritten -- and Go's register ABI returns
  results in R0+, so assuming caller-saved death at RET would be
  unsound there.
* Deliberately out of scope, recorded in TODO.md: diverging-exit
  CAS loops (the CLREX tail needs a second suggested branch and a
  two-path death argument), immediate-form comparands and the
  CBNZ-as-compare zero-expected shape (zero of each in gh),
  byte/half CAS via the extended-register compare (`cmp w8, w1,
  uxtb`), the compare-and-select MIN/MAX loops (`ldsmax` family),
  ST-form suggestions for unused results, and bitmask-immediate
  logic operands (the complemented constant is not always one MOV).

## MOV + cage-base ORR foldable to ADD immediate (feature-gated: `-m v8`)

```asm
movz x16, #0x11
orr  x0, x28, x16
```

folds to

```asm
add  x0, x28, #0x11
```

V8 runs with pointer compression: heap pointers are stored as 32-bit
offsets and rebuilt by merging them with a "cage base" kept in x28.
The base is 4GB-aligned, so its low 32 bits are zero and `orr` and
`add` compute the same result for any 32-bit offset -- which is why
V8 uses `orr` for the merge in the first place. When the offset is a
compile-time constant that fits an ADD immediate (12 bits, optionally
`LSL #12`), the materialize-then-merge pair collapses to one `add`.
The shape dominates V8 JIT output because every load of a read-only
root (`undefined` = cage + 0x11, `null`, `true`, `false`, the empty
string) is exactly this sequence: a JetStream 3 JIT dump carried
276,922 adjacent pairs, all with imm12-encodable offsets, and the
check reports the 95,864 of them whose scratch provably dies on the
fall-through path.

The match requires a direct 64-bit `ORR Rd, Rn, Rm` with `LSL #0`,
one operand produced by the active MOV chain, and the other operand
x28 exactly (either order); the chain's value must be at most 32 bits
and ADD-immediate-encodable. Bitmask-immediate values are excluded --
the sound MOV + ORR fold already owns them. The deleted MOV goes
through the same deferred register-liveness proof as the other MOV
folds.

Unlike the `-m` ISA gates, `v8` asserts a *runtime invariant* of
the scanned code rather than a hardware capability: nothing in the
instruction stream proves x28's alignment, so for arbitrary code the
rewrite is unsound (a set low bit in x28 makes `orr` and `add`
disagree). The check therefore stays silent unless the caller asserts
the invariant. It exists because the pattern pointed at a real V8
bug: `MacroAssembler::DecompressTagged(Register, Tagged_t)` guarded
on `IsImmAddSub(immediate)` -- the ADD encodability test -- and then
emitted `Orr`, which needs a (rarely matching) logical immediate and
so quietly materialized through a scratch register instead.

`-m v8` names the input rather than this check alone -- a V8 JIT dump,
`tools/v8dump2elf.py` output from a pointer-compressed build -- and so
also arms the constant-pool skip described under the
[LDR literal check](#ldr-literal-foldable-to-movfmov-immediate) below.
The two facts describe the same stream and neither is useful alone on
it: without the pool skip the pool words decode as instructions,
polluting both the findings and the liveness proofs this fold relies
on, and without this fold the dump's dominant pair goes unreported.
The library keeps them as separate bits (`ARMLINT_FEATURE_V8CAGE` and
`ARMLINT_FEATURE_V8POOL`, with `ARMLINT_FEATURE_V8` as their union)
for a V8 built without pointer compression, Node's default: its dumps
still carry the pools, but x28 is an ordinary allocatable register
there, so they would want the pool bit alone.

## LDR literal foldable to MOV/FMOV immediate

* `ldr w0, <literal>` where the pooled word is `0x2a` instead of
  `mov w0, #0x2a`; `ldr d0, <literal>` holding 1.5 instead of
  `fmov d0, #1.5`. GPR values fold when they are MOVZ / MOVN /
  bitmask-immediate encodable (exactly the assembler's `mov Rd, #imm`
  forms); FP values when FMOV-imm8 encodable (VFPExpandImm in
  reverse). An `LDRSW` literal materialises the SIGN-EXTENDED value,
  folding when that 64-bit value is mov-encodable
  (`ldrsw x3, <literal 0xfffffff6>` -> `mov x3, #-10`). A Q literal
  folds when the 128-bit pattern has an integer `MOVI`/`MVNI`
  spelling (AdvSimdExpandImm in reverse): both 64-bit halves equal
  -- every MOVI form replicates -- and the half byte-replicated
  (`.16b`), halfword-replicated (`.8h`, `LSL #0/8`, MOVI or MVNI),
  word-replicated (`.4s`, `LSL #0/8/16/24` or the MSL "shifting
  ones", MOVI or MVNI), or a per-byte 00/FF mask (`.2d`). The
  smallest element wins the rendering; the FP-vector immediates
  (`FMOV Vd.4s/2d, #imm8`) are not attempted. `PRFM` is not a load
  and never folds.
* The first binary-aware check: the literal is PC-relative, so the
  check reads the pooled bytes out of the scanned buffer itself. A
  target outside the buffer (an out-of-section pool) is silently
  skipped. Inline pools are hand-written-assembly and JIT territory
  -- compilers on AArch64 place constants in data sections reached
  via `ADRP` -- which is precisely where a reviewer wants the hint.
* A one-for-one rewrite: same destination register, no other register
  or flag touched, and the loaded value is reproduced exactly, so the
  finding emits immediately with no liveness proof. What it saves:
  the memory access -- load-use latency and a cache line -- plus the
  pool slot when nothing else references it.
* V8 JIT dumps: `tools/v8dump2elf.py` keeps each code object's inline
  constant pool in the section, so this check can read the pooled
  values; scan that output with `-m v8`, which recognizes V8's
  self-describing pool marker (`LDR XZR, (literal)` whose imm19
  counts the data words that follow) and steps over the pools rather
  than decoding embedded constants as instructions. Like the cage
  fold above, the skip asserts knowledge about the scanned stream,
  not an ISA capability: in arbitrary code a literal load to XZR is
  a legal discarded load followed by real instructions, so it stays
  off by default and arms together with the cage fold under the one
  flag.
* SpiderMonkey JIT dumps (`tools/smdump2elf.py`): the engine's hook
  dumps each code object when it is linked, but Ion patches its
  inline-cache pointers afterwards, over all-ones placeholders loaded
  from the pool (`movWithPatch` / `pushArgWithPatch` of
  `ImmWord(-1)`). Under `-m spidermonkey` a 64-bit all-ones literal
  is left alone: the value in the dump is not the value the code runs
  with. On a JetStream 3 Ion dump that is every finding of this check
  (83,561), all of them `mov x16, #-1` suggestions for pointers.

## ADR + single use of its target foldable to the direct form

* `adr x8, L ; ldr x8, [x8]` instead of `ldr x8, L`: the consumer
  has a direct PC-relative form of its own, so the address never
  needs to exist in a register. The load form covers every
  literal-capable width -- `LDR` W/X, `LDRSW`, and SIMD&FP S/D/Q
  (byte/halfword loads have no literal form) -- at zero offset, and
  performs the identical access. `adr x16, L ; br x16` folds to
  `b L`, dropping an indirect branch (BTB/indirect-predictor
  pressure and mispredict risk) for a fully static one.
* Encodability, load form: the literal's word-scaled imm19 anchors
  at the LOAD's PC, one instruction after the ADR's, so the target
  must be 4-byte aligned (ADR can name any byte) and the re-anchored
  displacement must still fit +/-1MB -- it can fall off the low edge
  when the ADR named exactly -1MB. Branch form: `B` reaches
  +/-128MB, strictly covering ADR's +/-1MB, so no range check at
  all. The target may lie outside the scanned buffer; the fold never
  reads the pointed-to data, so unlike the literal-constant check no
  buffer is required.
* Deadness: the rewrite deletes the ADR. A load destination that IS
  the address register kills it structurally; other load
  destinations (all FP ones included) defer through the forward
  register-liveness scan. `BR` never writes the address register and
  the linear scan cannot follow the branch, so v1 folds only
  x16/x17 (IP0/IP1): the ABI reserves them as veneer scratch, and
  code at the target is not entitled to receive values in them
  across exactly this shape -- the general-register case would need
  liveness at the TARGET, future work. `BLR` is excluded outright (a
  callee legitimately receives registers, x8 -- the indirect-result
  pointer -- in particular). ADRP does not open (page arithmetic);
  ADR to XZR is a dead write.
* Composes with the literal-constant fold: once the load is
  rewritten to `ldr x8, L`, that check may further fold it to a
  `mov`/`movi` when the pooled value is immediate-encodable.

## FMUL + FNEG foldable to FNMUL

* `fmul d0, d1, d2 ; fneg d0, d0` instead of `fnmul d0, d1, d2`.
  `FNMUL`'s pseudocode is `FPMul` followed by `FPNeg` of the
  ALREADY-ROUNDED product -- negation is a pure sign flip, applied
  after rounding and raising nothing -- which is exactly what the
  two-instruction spelling computes. The fold is therefore bit-exact
  in every FPCR rounding mode with identical FPSR exceptions, NaNs
  included: both spellings apply the same `FPNeg` to the same `FPMul`
  result. All three scalar writes zero the vector register above the
  written lane, so the final 128-bit state is identical too.
* The unsound sibling is deliberately not matched: negating an
  *operand* before the multiply (`fneg d1, d1 ; fmul d0, d1, d2`)
  computes `round(-(a*b))`, which differs from `FNMUL`'s
  `-(round(a*b))` under the directed rounding modes (`FPCR.RMode` =
  RP or RM) -- the two agree only under round-to-nearest, and armlint
  cannot know the dynamic mode.
* Soundness: the `FNEG` must read the `FMUL`'s destination (`Rn` = the
  product register). An in-place `fneg dd, dd` overwrites the product
  on the spot -- the same structural argument as the integer producer
  folds -- and reports immediately; a fresh destination defers through
  the FP/vector-register liveness scan until the product register
  provably dies. The scan watches all six views (B/H/S/D/Q/V) of the
  register and treats written vector operands as read-modify-writes
  unless their class provably overwrites in full -- scalar FP ops, FP
  loads, the vector immediate moves, `DUP`, `SSHLL`/`USHLL`, and the
  vector `AND`/`BIC`/`ORR`/`ORN`/`EOR`, `ADD`/`SUB`,
  `SHL`/`SSHR`/`USHR`, `NOT`, `ABS`/`NEG` and `FABS`/`FNEG` -- so
  lane inserts, accumulators and friends can never wrongly
  commit a finding. It follows a direct branch as the
  general-register scan does: the register must be dead at the
  target, after which an unconditional branch settles the proof and a
  conditional one leaves the fall-through to go on. The walk from the
  target has only the words, so it is stricter than the scan: a word
  on the list above reads its real sources and overwrites its
  destination, any other SIMD&FP word reads the register if one of
  its register-sized fields holds that number, and `TBL`/`TBX`, the
  structure loads (`LD1`..`LD4`), SVE, SME, system instructions,
  calls and returns end the path unproven. Two findings can wait on
  two registers at once, as two wait in the general-register scan;
  a third takes the place of the one that has waited longest. An
  operand Capstone leaves without an access flag counts as read:
  Capstone 5 gives UMOV's B and H forms (`umov w5, v7.h[0]`) none on
  either operand, and `tools/rwfuzz fp` ran the fold past such a read
  of the product. No aliasing exclusions are needed:
  the rewrite reads the multiply's own sources at its position, and
  even in-place multiplies read before writing in both spellings.
* Single and double precision fold; half precision (FEAT_FP16) is
  not matched, consistent with the FMOV folds.
* What it saves: one instruction, and the dependent `FNEG` leaves
  the critical path -- `FNMUL` costs the same as `FMUL` on current
  cores, so the negation is free.

## FSUB + FABS foldable to FABD

* `fsub d0, d1, d2 ; fabs d0, d0` instead of `fabd d0, d1, d2`, the
  scalar absolute difference. `FABD`'s pseudocode is `FPSub` followed
  by `FPAbs` of its result, the two operations the pair performs, in
  the same order: the subtraction rounds and raises its exceptions
  once in both spellings, and the absolute value clears the sign of
  the same result, a NaN's included. All three instructions write the
  whole vector register, zero above the lane.
* Soundness: the `FABS` must read the `FSUB`'s destination, at the
  same precision. An `FABS` in place overwrites the difference and
  reports immediately; one into another register defers through the
  FP/vector-register liveness scan until the difference's register
  provably dies, as for
  [`FMUL` + `FNEG`](#fmul--fneg-foldable-to-fnmul). The rewrite reads
  the subtraction's own sources where the subtraction read them, so
  a difference written over one of them needs no exclusion.
* Single and double precision fold; half precision (FEAT_FP16) is not
  matched.
* What it saves: one instruction, and the `FABS` leaves the
  dependency chain. Compilers already select `FABD` for
  `fabs(a - b)`; the pairs that remain come from JITs, whose
  absolute-value and subtraction nodes are emitted one by one.

## MOV #0 + use foldable to ZR

* `mov xd, #0 ; <use xd>` instead of `<use xzr>`. Seven consumer
  families:
  * An integer **store** (B/H/W/X) with `Rt == mov_rd`, in either
    spelling -> `st(u)r <wzr/xzr>, [...]`. Saves the MOV when
    Rt-only.
  * An integer **`STP`** (W or X) with either data register, or both,
    `== mov_rd`, at a signed offset or with either writeback -> the
    same `stp` with ZR in those slots. GCC's PR 109436 asks for it: a
    128-bit constant whose high half is zero is `mov x2, #0xfffff ;
    mov x3, #0 ; stp x2, x3, [x0]`. The base must not be `mov_rd`, as
    for the store. Corpus, 2026-12-08: librustc_driver 27 (91 with
    `-m aapcs64`), Debian 13 on the Pi 5 65 (79), Firefox XUL 1. Most
    of XUL's 223 adjacent pairs have a branch into the `STP` -- a
    shared tail whose other path stores another value -- which the
    side-entry gate refuses.
  * `ADD/SUB/ADDS/SUBS` (shifted-register, LSL #0) with Rn or Rm
    == mov_rd -> the same op with that operand as ZR. `CMP`/`CMN`
    aliases are rendered when Rd == ZR + S-variant.
  * `AND/ORR/EOR/ANDS` (shifted-register, LSL #0, N = 0) with Rn
    or Rm == mov_rd -> the same op with the operand as ZR. `TST`
    alias when Rd == ZR + ANDS.
  * `CSEL/CSINC/CSINV/CSNEG` with Rn or Rm == mov_rd -> the same
    select with that slot as ZR (legal in either slot for all
    four). Both slots zero is left to the
    [CSEL identity](#csel-same-operand-identity-csel-rd-rn-rn-cond),
    a strictly better rewrite.
  * Register-form `CCMP/CCMN` with Rn == mov_rd -> `ccmp ZR, Rm,
    #nzcv, cond`. Only the left operand: an Rm-slot zero already
    folds to the `#0` immediate form via the
    [CCMP fold](#mov--ccmpccmn-foldable-to-immediate-form), which
    deletes the register read outright.
  * `ADC/ADCS/SBC/SBCS` with Rn or Rm, or both, == mov_rd -> the same
    op with ZR in those slots. They have no immediate form, so adding
    or subtracting only the carry needs a zero operand.
* A consumer that writes mov_rd kills the zero itself, and is reported
  without waiting for a later overwrite: `mov x0, #0 ; adcs x0, x1,
  x0` is what VIXL's `Adcs(x0, x1, 0)` emits, the destination borrowed
  as the scratch. It holds for the ADD/SUB, logical, select and
  ADC/SBC families; the forward scan starts after the consumer, and
  would see only the reads of its result.
* The consumer's instruction count does not change, but the MOV
  becomes dead (assuming no other read of `xd`). Further
  simplification of forms like `ADD Rd, Rn, XZR -> MOV Rd, Rn` or
  `SUB Rd, XZR, Rm -> NEG Rd, Rm` is left to the reader.
* The Rn (base) slot of STR is intentionally excluded: register 31
  in addressing means SP, not ZR, so replacing the base would
  silently change semantics.
* Both spellings of the store are decoded. The unsigned-offset form
  scales its imm12 by the transfer size and cannot go negative; the
  unscaled `STUR` form carries a signed byte count. Nothing about this
  rewrite turns on which one the assembler picked -- only the data
  register changes, and the address is copied through untouched -- so
  reading one and not the other was a blind spot, the same class of
  error as the LDUR blindness in the
  [pair coalescer](#adjacent-ldrstr-foldable-into-ldpstp). The
  unscaled decoder covers loads as well, and only stores are taken: a
  load into `mov_rd` overwrites the zero rather than reading it, so
  there is no ZR to substitute.
* Corpus: **525** findings across 28.4M instructions. The store arm
  accounts for 195 of them -- 184 in the unsigned-offset spelling and
  **11** in the unscaled one, all 11 in librustc_driver. Both realize
  at about the same rate off their candidate pools (184 of 3,235 and
  11 of 225, 5.7% against 4.9%), which is the point: what was missing
  was the *spelling*, not a different deadness story, and what still
  gates both is the forward liveness scan proving the zero register
  dead. (These figures are post-`insn_writes_no_gpr`. This check was
  the largest victim of the compare-is-not-a-kill bug, losing 310 of
  835 -- 285 of them in the SUB arm, where `mov x0, #0 ; sub x3, x0,
  x2` is routinely followed by a compare of `x0`.) The dominant unscaled shape is LLVM clearing trailing bytes
  off a frame pointer, where the negative displacement leaves the
  assembler no choice:

  ```
  movz w14, #0
  sturb w14, [x12, #-3]   ->  sturb wzr, [x12, #-3]
  ```

  In librustc_driver the same unrolled clear emits `sturb` at -3, -2
  and -1 and then `strb` at 0 -- so the check had been reporting the
  last of four and passing over the other three.
* Two store addressing forms remain unread, the writeback and
  register-offset ones, where the ZR substitution would also be sound
  (only Rt changes, so the base update and the index are irrelevant
  to it). Measured rather than assumed: **5** and **10** candidate
  sites corpus-wide, which at the realization rate above is about one
  finding. Recorded in [TODO.md](TODO.md) and not implemented.
* Side entries dominate this check's false positives on optimized
  code -- by selection: were the pair straight-line, the compiler
  would have used ZR directly, so the findings that survive skew
  toward the shared-return shape, `mov x8, #0` on one arm joining a
  common `mov x0, x8 ; ret` tail whose other predecessors arrive
  with a live, non-zero register (every one of the 67 findings on
  /bin/bash and 38 on /bin/zsh was this). The central emission gate
  (`armlint_finding_has_side_entry`) drops a finding whose use slot
  is a direct-branch target.
* A copy of the zero (`mov xm, xd`, an `ORR` from ZR) has a fallback for
  when the forward scan finds the zero still live: only the copy is
  rewritten, to `mov xm, xzr`, and the MOV stays ("MOV of live zero
  constant foldable to MOV from ZR"). That is check_cheap_const_copy's
  rewrite for zero: it saves nothing, but removes the copy's dependency
  on the MOV. It is ART's parallel-move shape, where the resolver
  copies a zero it has just materialized for another argument:

  ```
  mov w1, #0
  mov x22, x1     ->  mov x22, xzr
  bl  ...
  ```

  On ART's Android 17 output for 71 F-Droid apps, the core boot image
  and two other apps (367M instructions) it reports 458,846 sites, all
  X-form copies.

## MOV #-1 + ADC/SBC foldable to SBC/ADC of ZR

* `mov x16, #-1 ; adc x0, x1, x16` -> `sbc x0, x1, xzr`, and `mov x16,
  #-1 ; sbc x0, x1, x16` -> `adc x0, x1, xzr`. SBC is ADC of the
  complement: both are `AddWithCarry(Rn, Rm or NOT(Rm), C)`, so an
  all-ones operand under one is a zero operand under the other, which
  the zero register supplies. The adder sees the same three inputs,
  so the result and all four flags of `ADCS`/`SBCS` are unchanged.
  It is the borrow and carry idiom of multi-word arithmetic with a
  sign-extended -1 as the upper word.
* `ADC` is commutative and takes the constant in either slot; `SBC`
  complements only Rm, so `sbc x0, x16, x1` does not fold. Both slots
  holding the constant would leave the rewrite still reading it and
  is skipped. The constant must be all ones at the consumer's width:
  `mov w16, #-1` leaves `0xffffffff` in x16 and serves a W consumer
  only.
* The MOV is deleted, so its register must be dead afterward, by the
  [zero fold's](#mov-0--use-foldable-to-zr) rule: at once when the
  consumer writes it, otherwise after the forward scan.
* VIXL's `Adc(x0, x1, -1)` emits `mov x0, #-1 ; adc x0, x1, x0`.
* **Verification.** The all-ones cases of `test_mov_zero_to_xzr` and
  `fixtures/mov_ones_carry.s`.

## MOV + register-offset LDR/STR foldable to immediate offset

* `mov x8, #256 ; ldr x0, [x1, x8]` instead of `ldr x0, [x1, #256]`.
  A MOV chain materialises a constant whose only use is the index
  register of a register-offset load or store; the access already has
  an immediate-offset form, so the constant folds into it and the MOV
  dies. The index's scale carries into the byte offset:
  `mov x8, #4 ; ldr x0, [x1, x8, lsl #3]` -> `ldr x0, [x1, #32]`.
* The rewrite is the scaled unsigned-offset form when the byte offset
  is non-negative, a multiple of the access size, and at most
  4095 x size; otherwise the unscaled `LDUR`/`STUR` form when it lies
  in `[-256, 255]`: `mov x8, #3 ; ldr x0, [x1, x8]` ->
  `ldur x0, [x1, #3]`, and an X-form MOVN chain reaches the negative
  side, `mov x8, #-8 ; ldr x0, [x1, x8]` -> `ldur x0, [x1, #-8]`.
  Constants outside every form are not flagged.
* Consumers: the integer register-offset family -- the zero- and
  sign-extending loads (`LDRB`/`LDRH`/`LDR`, `LDRSB`/`LDRSH`/`LDRSW`;
  `PRFM` is excluded, its Rt being a prefetch operation) and the
  `STRB`/`STRH`/`STR` stores -- and the SIMD&FP `LDR`/`STR` of a
  B, H, S, D or Q register, whose scaled offset reaches 4095 x 16 for
  a Q. An FP register is never the constant register, so those
  findings always wait on the liveness scan. FP accesses added
  2026-12-03: SpiderMonkey wasm 1,157 -> 1,729, Firefox 24 -> 42. The
  index is read as the access's option reads it: all 64 bits for
  `LSL`/`UXTX` and `SXTX` (a W-form chain zeroed `X[63:32]`), the low
  word zero-extended for `UXTW` and sign-extended for `SXTW`, so
  `mov w8, #-8 ; ldr x0, [x1, w8, sxtw]` -> `ldur x0, [x1, #-8]`
  while the same word under `UXTW` is 4 GB less 8 and stays. The
  extending options were added 2026-12-03 (librustc_driver 370 ->
  377; the other corpora none), here and in the split and shared
  folds below.
* Soundness and the dead-constant question: the fold's saving is the
  deleted MOV, so unlike the strength-reduction folds (whose consumer
  rewrite pays for itself), the finding is deferred through the same
  forward register-liveness scan as the
  [`MOV #0` fold](#mov-0--use-foldable-to-zr) and emitted only once
  the constant register is provably dead -- overwritten before any
  read or control transfer. A load whose destination IS the constant
  register kills it at the consumer itself and reports immediately.
  The base register must not be the constant (the rewrite would still
  read it), nor may a store's data register be. `Rn = 31` means SP in
  both the register-offset and immediate-offset forms, so SP-based
  accesses fold soundly.
* What it saves: one instruction -- the materialising MOV -- and the
  register that held the index. The access itself neither gains nor
  loses: the register-offset and immediate-offset forms cost the same
  on current cores.

## MOV chain + register-offset LDR/STR foldable to ADD + immediate offset

* The shape above when the byte offset is beyond one immediate but a
  chain of two or more links built it: a shifted ADD immediate on the
  base plus a scaled (or unscaled) access offset, three instructions
  to two:

  ```
  mov  w9, #0xa3e8          ; rustc: a field of the global context at
  movk w9, #7, lsl #16      ; 0x7a3e8, beyond the 32 KiB the scaled
  ldr  x8, [x8, x9]         ; offset reaches
                            ->  add x9, x8, #0x7a, lsl #12
                                ldr x8, [x9, #0x3e8]
  ```

  The constant register carries the address, so nothing new is
  written and the proof is the sibling's: the register dead after the
  access, or the load writing it. The low 12 bits must be a multiple
  of the access size, or at most 255 for the unscaled form; the high
  part at most 0xfff. Past 16 MB the high part stays 0xfff and the
  scaled offset holds the rest, up to 4095 times the access size
  (`0x1000ffe` under an LDRH is `add #0xfff, lsl #12` and `#0x1ffe`).
  Where no shifted immediate leaves an offset the access encodes, an
  unshifted one of at most 0xfff takes the part its size does not
  divide and the scaled offset the rest: `0x103f1` under a 128-bit
  LDR is `add #0xff1` and `#0xf400`. A chain of two links is past
  0x10000, which only that size's scaled offset still reaches.
  One immediate's reach is the sibling's, a
  bitmask or over-long chain the MOVZ/MOVK chain check's.
* LLVM 23 emits the two-instruction form for a load but still the
  three-instruction one for a store at the same offset.
* **Corpus, 2026-10-04:** librustc_driver (26.0M instructions)
  **1,750**, nearly all the one field (a raw scan counts 2,878 such
  accesses; the rest keep the constant register live, mostly into a
  call); Firefox XUL (30.3M) **3**.
* **What the two conditions are worth to a compiler.** A chain of one
  link is left alone -- an ADD and the access are two instructions as
  well -- and so is a constant register that is read again. V8's
  TurboFan was taught this split at instruction selection in November
  2026, where neither is visible in the output yet. Splitting every
  constant index removed 93,720 instructions from JetStream 3's wasm
  code but grew 110 functions: a one-MOVZ index that several accesses
  had shared in a register became an ADD at each. Keeping to indexes
  of two or more links left 58 functions growing, by up to 35
  instructions, where a longer chain had been shared; the saving was
  92,308 instructions, 0.69%.
* A low part the access size does not divide, too large for the
  unscaled form but within 256 below the next multiple of 4096, rounds
  the ADD up and reaches back: `0x10ffd` under an 8-byte load is
  `add #0x11, lsl #12` and `ldur #-0x3` (added 2026-12-03: V8 5,325 ->
  5,667, SpiderMonkey wasm 83,178 -> 83,413).
* SIMD&FP accesses split the same way (added 2026-12-03:
  SpiderMonkey wasm 82,161 -> 83,178, V8 +11, librustc_driver +5).
* **Negative offsets** split the same way through a SUB, reported as
  "MOV chain + register-offset LDR/STR foldable to SUB + immediate
  offset":

  ```
  mov  x16, #0xffffffffffff1000   ; VIXL: Ldr(x0, MemOperand(x1,
  movk x16, #0xff00, lsl #16      ; -0xfff000))
  ldr  x0, [x1, x16]
                            ->  sub x16, x1, #0xfff, lsl #12
                                ldr x0, [x16]
  ```

  The SUB goes past the address and the access reaches back up with a
  scaled offset (`-0x10008` is `sub #0x11, lsl #12` and `#0xff8`), or,
  where the access size does not divide that remainder, stops short of
  it and reaches down with an unscaled one of at most 256 bytes.
  Found by linting VIXL's MacroAssembler output (runtimes/vixl work
  item 9). **Corpus, 2026-12-03:** librustc_driver **15** (a table
  indexed from its end in LLVM's X86 MC layer), clang **1**, Firefox
  and the JIT corpora none.
* **Verification.** `test_mov_reg_offset_split` (13 word-level cases),
  `test_mov_offset_split_sub_pair` (13 for the SUB arm),
  `test_mov_reg_offset_fp` (FP/SIMD accesses, both folds),
  `test_mov_reg_offset_split_up` (rounding up),
  `test_mov_reg_offset_ext` (extending index options),
  `test_offsets_past_16mb` (5 past 16 MB),
  `test_mov_reg_offset_plain_split` (3, the unshifted ADD) and
  `fixtures/mov_reg_offset_split.s`; `tools/rwfuzz` mem shape 22 runs
  both arms against offsets of up to 16 MB either way, and none past
  it. **VIXL, 2026-12-03:** 1,668 and 1,346 in 15,328 generated
  MacroAssembler loads and stores (runtimes/vixl 980736c5), 164 of
  the ADDs past 16 MB and 8 unshifted.

## MOV chain + register-offset accesses foldable to one ADD/SUB + immediate offsets

* The split above refuses a chain whose register is read again. Often
  the second reader is another access to the same place -- a far field
  read, changed and written back:

  ```
  movz x11, #0xc5bc         ; V8, a wasm memory cell
  movk x11, #0xc, lsl #16
  ldr  w12, [x10, x11]
  ...
  str  w12, [x10, x11]
                            ->  add x11, x10, #0xcc, lsl #12
                                ldr w12, [x11, #0x5bc]
                                ...
                                str w12, [x11, #0x5bc]
  ```

  One ADD or SUB replaces the chain (two links or more, so at least
  one instruction is saved) and each access takes an immediate offset
  from the register. The first access fixes the shifted immediate, by
  the split's rules; each later one must reach its own offset from
  there, scaled or unscaled.
* The group grows while the code is straight-line, nothing else reads
  or writes the constant register, and the base is not written. A load
  into the base is taken (it reads the base first) and ends the group;
  a store of the constant register keeps the chain. After each access
  past the first the finding so far waits on the register's death in
  the forward liveness scan; the next access ends that wait and starts
  the longer one. A load into the register itself reports at once.
* The finding spans the chain through the last access, so a branch
  into it -- reaching a rewritten access with another index -- fails
  the side-entry gate.
* It moves the ADD in front of every access, as the split does for
  one. The V8 measurement under the split's entry found splitting
  shared constants at each access grows code; this rewrite keeps one
  ADD for the group and so only shrinks it.
* **Corpus, 2026-12-03:** V8 **144**, librustc_driver **10**, clang
  **5**; SpiderMonkey (which builds the constant anew for each access)
  and Firefox none.
* **Verification.** `test_mov_reg_offset_shared` (16 word-level
  cases), `fixtures/mov_reg_offset_shared.s`, and `tools/rwfuzz` mem
  shape 22, which now and then gives the chain more accesses, with
  the base or another register changed between them.

## MOV chain + LDR/STR at the address foldable to a shorter chain + immediate offset

* An absolute address built whole by a chain of two or more links and
  then dereferenced through its own register, with a zero-register
  index or an immediate offset:

  ```
  mov  x17, #0x28               ; JavaScriptCore: a field of the VM
  movk x17, #0x1c40, lsl #16    ; the code was compiled for
  movk x17, #0x1, lsl #32
  ldr  x0, [x17, xzr]
                            ->  movz x17, #0x1c40, lsl #16
                                movk x17, #0x1, lsl #32
                                ldr  x0, [x17, #0x28]
  ```

  The access has an immediate offset of its own, so the address's low
  bits can ride there, and the chain that builds the rest is shorter
  whenever those bits were a halfword to themselves. The address read
  or written is the same one.
* The low part is the first of three that shortens the chain: what the
  scaled offset reaches (4095 times the access size) when the size
  divides it, the low twelve bits under the same rule, or the low
  eight bits, which the unscaled form takes at any alignment. The
  rest is costed by the plan the
  [MOVZ/MOVK check](#suboptimal-movzmovk-sequence) uses and must take
  fewer instructions than the chain has; where it fits 32 bits the
  rewrite is the W-form MOV, which zero-extends. An access that
  already has an immediate offset folds it into the address first, so
  `[x17, #8]` after a chain ending in `0x20` is `[x17, #0x28]`.
* The register holds the address less the offset afterwards, so it
  must be dead after the access, by the
  [register-offset fold's](#mov--register-offset-ldrstr-foldable-to-immediate-offset)
  rule: at once when a load writes it, otherwise after the forward
  scan. A store of the register itself, a pair, and a pre- or
  post-indexed access are skipped, as is a chain the MOVZ/MOVK check
  already reports.
* A compiler with a constant pool or `adrp` reaches such an address
  another way; this is the shape of a JIT that has neither. In
  JavaScriptCore the macro assembler's load and store of an absolute
  address use the register-offset form with XZR as the index.
* **Corpus, 2026-12-11:** the code JavaScriptCore's JITs generate for
  JetStream 3 (53.2M instructions) **263,616**: DFG 111,080, Baseline
  74,891, FTL 43,851, inline caches 14,809. Every one deletes one
  instruction. A raw count of the shape there is 363,532; the rest
  read the register again, which a later access at a nearby address
  does through an immediate offset from it.
* **Verification.** `test_mov_abs_access_fold` and
  `fixtures/mov_abs_access_fold.s`.

## MOV + ADD + LDP/STP foldable to ADD/SUB + immediate-offset LDP/STP

* A pair has no register-offset form, so an offset beyond its signed
  seven bits is added to the base first. VIXL's MacroAssembler builds
  the constant in a scratch register and adds the base into the same
  register:

  ```
  mov  x16, #0x8            ; Ldp(x0, x1, MemOperand(x2, 0x10008))
  movk x16, #0x1, lsl #16
  add  x16, x2, x16
  ldp  x0, x1, [x16]
                            ->  add x16, x2, #0x10, lsl #12
                                ldp x0, x1, [x16, #0x8]
  ```

  Four instructions to two; a one-instruction constant such as
  `#0x8008` is three to two. The total offset (the pair's own
  included) is rounded to a multiple of 4096 either way, kept in a
  shifted ADD or SUB immediate, and the remainder becomes the pair's
  offset: a multiple of its scale within -64..63 scales.
* VIXL shifts an offset's low zero bits out of the constant, where
  that leaves one a single MOV builds, and back in at the ADD (the
  extended form, UXTX, for an SP base). The offset is the constant
  times the shift, and folds the same way:

  ```
  mov  x16, #0x2001         ; Ldp(x0, x1, MemOperand(x2, 0x10008))
  add  x16, x2, x16, lsl #3
  ldp  x0, x1, [x16]
                            ->  add x16, x2, #0x10, lsl #12
                                ldp x0, x1, [x16, #0x8]
  ```

  This is what VIXL emits for that call; the unshifted ADD is what it
  emits where the shifted constant still needs two instructions, or
  the offset is odd.
* Where no multiple of 4096 leaves an offset the access encodes, an
  unshifted immediate may: the ADD or SUB takes the part the access
  cannot, and the access the multiple of its size nearest zero.
  That is a pair's offset its size does not divide, just past 4096:

  ```
  mov  x16, #0x1001         ; Ldp(w0, w1, MemOperand(x2, 0x1001))
  add  x16, x2, x16
  ldp  w0, w1, [x16]
                            ->  add x16, x2, #0xffd
                                ldp w0, w1, [x16, #0x4]
  ```

  It reaches 0xfff plus the pair's 63 scales, or a single access's
  scaled offset.
* Past 16 MB no one ADD or SUB immediate reaches, and a chain of two
  or more links is worth two of them: the largest shifted immediate,
  an unshifted one, and the pair's offset as above. Four instructions
  to three, and as with "MOV + ADD/SUB foldable to two immediate
  ADD/SUBs" the base passes two dependent ADDs, which the finding
  notes:

  ```
  mov  x16, #0x8            ; Ldp(x0, x1, MemOperand(sp, 0x1000008))
  movk x16, #0x100, lsl #16
  add  x16, sp, x16
  ldp  x0, x1, [x16]
                            ->  add x16, sp, #0xfff, lsl #12
                                add x16, x16, #0xff8
                                ldp x0, x1, [x16, #0x10]
  ```

  It reaches 0xfff000 plus 0xfff plus the pair's 63 scales. A single
  access through the sum needs no second ADD there: its scaled offset
  holds the rest.
* Matched: a chain of at most three links; a 64-bit ADD in either
  operand order, a SUB of the constant, or the extended-register ADD
  an SP base takes; the constant shifted left at the ADD or SUB (LSL,
  or UXTX #0..4), the offset within 16 MB after the shift; the ADD
  writing the constant's register; an
  LDP/STP/LDPSW of general or FP/vector registers through it, signed
  offset, no writeback.
* Soundness: the register holds a different address after the
  rewrite, so it must be dead after the pair (the forward liveness
  scan) or be one of the registers the pair loads. A store of that
  register stores the address and is refused.
* A constant one ADD/SUB immediate encodes is left to "MOV + ADD/SUB
  foldable to immediate form", whose rewrite is as short. Where two
  would be needed, "MOV + ADD/SUB foldable to two immediate ADD/SUBs"
  stands aside for this fold and is reported instead only if the
  register's death is not proven, so a sequence is counted once.
* **A single load or store through the sum** folds the same way,
  reported as "MOV + ADD + LDR/STR foldable to ADD/SUB +
  immediate-offset LDR/STR":

  ```
  mov  x16, #0x8
  movk x16, #0x1, lsl #16
  add  x16, x1, x16
  ldr  x0, [x16]
                            ->  add x16, x1, #0x10, lsl #12
                                ldr x0, [x16, #0x8]
  ```

  Either immediate spelling of the access is read, integer or
  FP/SIMD. The remainder is a scaled offset where the access size
  divides it, else an unscaled one within -256..255, rounding the
  shifted part up when that is what fits (`0x1fffd` is
  `add #0x20, lsl #12` and `ldur #-0x3`). "ADD + LDR/STR foldable to
  register-offset LDR/STR" would rewrite the same ADD and access and
  keep the chain; it leaves the sequence to this fold. librustc_driver
  5, clang 8, the other corpora none (2026-12-03).
* **Corpus, 2026-12-03:** none in V8, SpiderMonkey, Firefox,
  librustc_driver or clang; none of them assembles through VIXL's
  pair macro. The shape is VIXL's (ART, and the generated
  MacroAssembler calls the work item was found with).
* **VIXL, 2026-12-03:** 1,052 in 15,328 generated MacroAssembler loads
  and stores (runtimes/vixl 980736c5; 4,342 of them pairs VIXL
  expands), 311 through a shifted ADD -- every such pair a shorter
  sequence exists for -- 124 with an unshifted immediate and 128 past
  16 MB. 36 of the 1,052 have a constant VIXL builds with an ORR of a
  bitmask immediate. None in ART's boot.oat.
* **Verification.** `test_mov_offset_split_sub_pair` (32 pair cases and
  3 for the two-ADD downgrade), `test_mov_add_single_split` (18 and
  3), `test_mov_chain_orr_start` (5, across the chain's consumers),
  `test_offsets_past_16mb` (3 pairs past 16 MB),
  `fixtures/mov_add_pair_split.s`, and
  `tools/rwfuzz` mem shape 22, which generates neither the shifted
  ADD nor the ORR.

## MUL + ADD/SUB foldable to MADD/MSUB

* `mul xt, xa, xb ; add xd, xt, xc` -> `madd xd, xa, xb, xc`.
  Standard array-indexing pattern (`base + i*stride`). Same for the
  commuted ADD (`add xd, xc, xt`) and for SUB with Rm=xt
  (`sub xd, xc, xt -> msub xd, xa, xb, xc`).
* `sub xd, xt, xc` is NOT folded: MSUB computes `Ra - Rn*Rm`, not
  `Rn*Rm - Ra`. There is no AArch64 instruction matching the
  latter form in one op.
* `mul xt, xa, xb ; neg xt, xt` (the `sub xt, xzr, xt` form, so the
  accumulator is XZR) folds to `mneg xt, xa, xb` -- the `MSUB`-with-ZR
  alias -- and is reported separately as "MUL + NEG foldable to MNEG".
* Soundness: the rewrite deletes the MUL, so the product register
  must be dead afterward -- an ADD/SUB that overwrites it (`Rd == Rt`)
  reports immediately, and one writing a fresh register defers
  through the forward register-liveness scan (`Rd = 31`, a dead
  write, is excluded). The accumulator operand must not equal Rt
  (otherwise the ADD reads the MUL's result twice while the MADD
  rewrite reads pre-MUL values, diverging), and an ADD whose
  accumulator is XZR is a multiply + register copy, not an
  accumulate -- a ZR-accumulator MADD would just respell the MUL.
* S-variants (ADDS/SUBS) skipped: MADD/MSUB have no flag-setting
  form. Widths must match (both W or both X).
* Fuse win (a "producer into consumer" fold, see the shift fold):
  `MADD`/`MSUB` has the same latency as the bare multiply, so the fold
  removes the dependent `ADD`/`SUB` essentially for free, plus one
  instruction.

## SXTW/UXTW + MUL foldable to SMULL/UMULL

* A 64-bit multiply whose operands are both 32-bit values extended to 64
  bits is the widening multiply, which extends its `W` operands itself:
  * `sxtw x0, w1 ; sxtw x1, w2 ; mul x0, x0, x1` -> the second `sxtw`
    goes and the `mul` becomes `smull x0, w0, w2`
  * `mov x0, #0xc ; sxtw x2, w2 ; mul x0, x2, x0` -> `smull x0, w2, w0`
  * `ldr w3, [x4] ; mov w5, w6 ; madd x7, x3, x5, x8` ->
    `umaddl x7, w3, w6, x8`
  This is Java's `(long) a * (long) b` and `(long) a * C` as ART compiles
  it.
* The rewrite of the multiply alone is one-for-one, so the check reports
  only where it can also delete an extension: an `SXTW` (signed forms)
  or `UXTW`/`MOV Wd, Wn` (unsigned) whose result the multiply reads as
  an operand, not as the accumulator. The multiply then reads the
  extension's source. Its other operand must already be a 32-bit value
  of the same kind, which the [known-value engine](#conditional-branch-decided-by-known-values)
  proves from the range of its `X` view -- a sign-extending load or
  SBFM, a W-form write, a constant that fits. `MUL`, `MADD`, `MSUB` and
  `MNEG` map to `SMULL`/`UMULL`, `SMADDL`, `SMSUBL` and `SMNEGL` and
  their unsigned twins.
* Between the extension and the multiply, the field folds' gap rule:
  nothing reads or writes the extension's result, nothing writes its
  source, and control stays, up to 15 instructions. The extension's
  result must be dead after the multiply: structurally when the multiply
  overwrites it, otherwise through the forward register-liveness scan.
  The finding spans extension through multiply for the side-entry gate.
* On ART's Android 17 output (core boot image and two apps, 21.6M
  instructions) the check reports 83 sites (80 `smull`, 2 `smaddl`, 1
  `smsubl`), one extension each. The engine's new signed ranges also add
  18 findings to three of its other users: 13 `AND`/`UBFX` no-ops (a
  `uxth` of an `ldrsb` byte already proven non-negative) and 5 decided
  branches.

## SMULL/UMULL + ADD/SUB foldable to SMADDL/UMADDL

* The widening (32x32 -> 64) analogue of the MUL+ADD check.
  `smull xt, wa, wb ; add xt, xt, xc` -> `smaddl xt, wa, wb, xc`.
  Same for the commuted ADD (`add xt, xc, xt`) and for SUB with
  Rm=xt (`sub xt, xc, xt -> smsubl xt, wa, wb, xc`). The `UMULL`
  forms fold to `UMADDL` / `UMSUBL`. `SMULL`/`UMULL` are the
  `Ra == XZR` aliases of `SMADDL`/`UMADDL`.
* Width asymmetry vs. the MUL+ADD check: the 32x32 product is
  64-bit, so the consumer ADD/SUB **must** be X-form. A W-form
  consumer would operate on only the low 32 bits and is rejected.
  In the rewrite the multiply operands stay W-form (`wa`, `wb`)
  while the destination and accumulator are X-form.
* `sub xt, xt, xc` is NOT folded: `SMSUBL` computes `Xa - Wn*Wm`,
  not `Wn*Wm - Xa` -- the same asymmetry that blocks `sub xd, xt, xc`
  in the MUL+ADD check.
* `smull xt, wa, wb ; neg xt, xt` folds to `smnegl xt, wa, wb` (and the
  `UMULL` form to `umnegl`) -- the long `MSUB`-with-ZR alias -- reported
  as "SMULL/UMULL + NEG foldable to SMNEGL/UMNEGL".
* Soundness (identical to MUL+ADD): the rewrite deletes the multiply,
  so the 64-bit product must be dead afterward -- an ADD/SUB that
  overwrites Xt reports immediately, one writing a fresh register
  defers through the forward register-liveness scan (`Rd = 31`
  excluded), the accumulator operand must not equal Xt, and an
  XZR-accumulator ADD (a multiply + register copy) is rejected.
  Signedness must match the producer (`SMULL` pairs only with
  `SMADDL`/`SMSUBL`, `UMULL` only with `UMADDL`/`UMSUBL`). S-variants
  (ADDS/SUBS) are skipped (no flag-setting long MAC); `SMULL`/`UMULL`
  writing to ZR is excluded.
* Fuse win: same as `MUL + ADD -> MADD` above -- `SMADDL`/`UMADDL` has
  the latency of the widening multiply, so the dependent add is removed
  essentially for free, plus one instruction.

## NEG + ADD/SUB foldable to SUB/ADD

* `neg xt, xs ; add xd, xc, xt` -> `sub xd, xc, xs`. The ADD is
  commutative, so `neg xt, xs ; add xd, xt, xc` folds the same
  way. The SUB consumer mirrors:
  `neg xt, xs ; sub xd, xc, xt` -> `add xd, xc, xs`.
* `sub xd, xt, xc` is NOT foldable: computes `-xs - xc`, which
  has no single-instruction AArch64 form.
* A `CSEL` consumer folds too, because `CSNEG`'s else-branch is a
  negation (`Rd = cond ? Rn : -Rm`):
  * `neg xt, xs ; csel xd, xn, xt, cc` -> `csneg xd, xn, xs, cc`
    (negation in the else slot; the condition carries over).
  * `neg xt, xs ; csel xd, xt, xm, cc` -> `csneg xd, xm, xs, !cc`
    (negation in the then slot; the rewrite swaps the operands and
    inverts the condition).
  Only `CSEL` proper (op2 = 00) matches -- `CSINC`/`CSINV`/`CSNEG`
  have different else-branches. The rewrite reads the same NZCV the
  `CSEL` did (a `NEG` writes no flags), so no flag-liveness scan is
  needed, and it reads `xs`, which the adjacent pair leaves unchanged
  even for the in-place `neg xt, xt`. `AL`/`NV` conditions are
  excluded: `ConditionHolds` treats both as always-true, so such a
  select is a plain `MOV` and the then-slot inversion (`AL` <-> `NV`)
  would still be always-taken. A `CSEL` reading `xt` in both slots is
  the same-operand identity, which the CSEL identity check owns.
  Unlike the `ADD`/`SUB` consumers, the surviving operand may be
  `XZR` (`csneg xd, xzr, xs, cc` -- `cond ? 0 : -xs` -- has no
  shorter form). Reported as "NEG + CSEL foldable to CSNEG"; the
  shape appears when codegen materialises a negation and then
  selects between the original and negated value (`abs`/`nabs`-style
  branchless idioms).
* Soundness: the rewrite deletes the NEG, so its destination must be
  dead afterward -- a consumer that overwrites it (`Rd == Rt`)
  reports immediately, and one writing a fresh register defers
  through the forward register-liveness scan (`Rd = 31` -- a dead
  write, or a discarded select -- is excluded). The ADD/SUB
  accumulator operand must not equal Rt -- otherwise both ADD/SUB
  sources are `-xs`, computing `-2*xs` or `0` instead of the
  additive identity the fold assumes -- nor XZR, whose shapes are
  double negations (a copy of the negation, or the negation of it),
  not accumulates.
* S-variants (ADDS/SUBS, NEGS) are skipped: flag definitions
  differ between the original and the rewrite. Widths must match
  (both W or both X). NEG of XZR (computes 0) is excluded.
* Fuse win (see the shift fold): the negate is absorbed into the
  consumer's sign -- one fewer instruction, the `NEG` off the critical
  path.

## MVN + AND/ORR/EOR foldable to BIC/ORN/EON

* The logical-op counterpart of the NEG fold. `mvn wt, ws` (bitwise
  NOT) feeding a logical op collapses into that op's built-in
  negated-operand form:
  * `mvn wt, ws ; and  wd, wn, wt` -> `bic  wd, wn, ws`
  * `mvn wt, ws ; orr  wd, wn, wt` -> `orn  wd, wn, ws`
  * `mvn wt, ws ; eor  wd, wn, wt` -> `eon  wd, wn, ws`
  * `mvn wt, ws ; ands wd, wn, wt` -> `bics wd, wn, ws`
* All four consumers are commutative, so the `mvn` result may sit in
  the consumer's Rn or Rm slot; the fold puts the other operand in Rn
  and `ws` in the negated Rm slot. (`ANDS` -> `BICS` is sound because
  both set N/Z from the same result with C = V = 0.)
* Soundness (mirrors the NEG fold): the rewrite deletes the `mvn`, so
  its destination must be dead afterward -- a consumer that
  overwrites it (`Rd == wt`) reports immediately, and one writing a
  fresh register defers through the forward register-liveness scan
  (`Rd = 31` -- a dead write, or the `TST` alias for `ANDS` -- is
  excluded). The independent operand must not also be `wt` -- the
  `mvn wt, ws ; and wt, wt, wt` degenerate is a self-op, reported by
  the self-op check instead -- nor XZR (`orr wd, wzr, wt` is the
  `MOV` alias, whose fold is `MVN` itself; the `AND`/`EOR` forms are
  constants). The shifted `MVN` form is not handled
  (the consumer would shift the complemented value, not `ws`). `MVN`
  to ZR, and `MVN` of ZR (the all-ones `mov wd, #-1` idiom), are
  excluded.
* A `CSEL` consumer folds to `CSINV`, whose else-branch is a
  complement (`Rd = cond ? Rn : ~Rm`) -- the exact mirror of the
  [`NEG` + `CSEL` -> `CSNEG`](#neg--addsub-foldable-to-subadd)
  fold: the else slot carries the condition over
  (`mvn wt, ws ; csel wd, wn, wt, cc` -> `csinv wd, wn, ws, cc`),
  the then slot swaps operands and inverts it. AL/NV, `Rd = 31`,
  both-slots (check_csel_self's shape) and width mismatches are
  excluded; the destination overwriting `wt` reports immediately,
  a fresh destination defers through the register-liveness scan.
* Fuse win (see the shift fold): the `MVN` is absorbed into the
  consumer's negated-operand form -- one fewer instruction, the `MVN`
  off the critical path.

## ADD + LDR foldable to register-offset LDR

* `add xt, xn, xm{, lsl #s} ; ldr xt, [xt]` ->
  `ldr xt, [xn, xm{, lsl #s}]`. Saves the ADD by letting the LDR
  do the address arithmetic via its register-offset addressing
  mode.
* Shift constraint: AArch64's LDR (register) accepts only LSL #0
  or LSL #log2(access\_size) -- 0 or 1 for LDRH, 0 or 2 for LDR W,
  0 or 3 for LDR X. The check filters to those amounts.
* Soundness: the rewrite deletes the ADD, so its destination must be
  dead afterward. A load whose `Rt` equals the ADD's Rd proves that
  structurally -- the write to Wt/Xt destroys the pre-LDR address
  value -- and reports immediately.
* The sign-extending loads (`LDRSB`/`LDRSH`, Wt or Xt; `LDRSW`) fold
  identically: they too overwrite the full X register named by `Rt`
  (a W-form write zeros the upper half) and have register-offset
  forms with the same shift rule. `PRFM`, which shares the encoding
  family, is excluded -- its `Rt` field is a prefetch operation, not
  a destination, so the address register stays live.
* Stores and fresh-destination loads fold too, through the deferred
  tier: `add xt, xn, xm ; str x0, [xt]` -> `str x0, [xn, xm]` (same
  for `STRB`/`STRH`, reported as "ADD + STR foldable to
  register-offset STR"), and `add xt, xn, xm ; ldr xq, [xt]` with
  `xq != xt`. Neither consumer overwrites `xt`, so emission defers
  through the forward register-liveness scan and reports only once a
  later instruction overwrites `xt` before any read or control
  transfer. A store whose data register is `xt` never folds -- the
  rewritten store would read the deleted sum.
* Rn = XZR in the ADD is excluded because Rn = 31 in the LDR's
  register-offset form means SP, a semantic mismatch. Rm = XZR
  (degenerate ADD) is skipped for cleanliness.
* An extended-register ADD folds the same way where its extend is one
  a register offset has: `add x9, x9, w10, uxtw #3 ; ldr x9, [x9]` ->
  `ldr x9, [x9, w10, uxtw #3]`, and likewise `sxtw`. `UXTX` and `SXTX`
  take the whole register, as LSL does, and are how an ADD with an SP
  base is spelled: `add x9, sp, x1, lsl #3 ; ldr x9, [x9]` ->
  `ldr x9, [sp, x1, lsl #3]` (Rn = 31 is SP in both instructions
  here). The byte and halfword extends have no addressing form. The
  shift rule is unchanged: none, or the access's own scale.
  librustc_driver has 20 of these (2026-12-01), all loads. LLVM
  leaves far more such pairs than that, and nearly all of the rest
  are right to stay: the address is used again, or a branch lands on
  the load from a path that computed the address another way.

## SXTW + register-offset LDR foldable into the load

* The extend analogue of the check above: where that absorbs an `ADD`
  into the load's register offset, this absorbs a sign-extend into the
  offset's *extend* modifier. The canonical 32-bit-signed-index idiom:
  * `sxtw x0, w1 ; ldr x0, [x3, x0]` -> `ldr x0, [x3, w1, sxtw]`
  * `sxtw x0, w1 ; ldr x0, [x3, x0, lsl #3]`
    -> `ldr x0, [x3, w1, sxtw #3]`
  All four zero-extending sizes (LDRB/LDRH/LDR W/LDR X), the
  sign-extending loads (`LDRSB`/`LDRSH`, Wt or Xt; `LDRSW`), and the
  `STRB`/`STRH`/`STR` stores are handled, and the scale bit carries
  over. So are the FP/SIMD registers, `b` through `q`, whose loads
  never kill the index and so always take the deferred tier below.
* Why it helps: one fewer instruction, and the sign-extend leaves the
  critical path -- the load's address-generation unit does it for free
  rather than a separate dependent op feeding the load. (Same profile
  as the LSL/extend folds; this is the load-addressing form of it.)
* Soundness (mirrors the `ADD + LDR` register-offset check): the
  consumer must use the LSL/UXTX index option (a full 64-bit register
  offset, identical to the `SXTW` result) with `Rm == Xt`. The rewrite
  deletes the `SXTW`, so `Xt` must be dead afterward: a load with
  `Rt == Xt` proves that structurally and reports immediately; a store
  (reported as "SXTW + register-offset STR foldable into the store"),
  or a load into a different register, defers through the forward
  register-liveness scan until `Xt` is provably overwritten before any
  read or control transfer. A store whose data register is `Xt` never
  folds (the rewritten store would read the deleted extend's result),
  and `PRFM` is excluded (its `Rt` is a prefetch operation rather than
  a destination). The base `Rn` must NOT be `Xt`: with the `SXTW`
  folded away the base would read its pre-`SXTW` value, changing the
  address. `SXTW` into ZR is excluded.
* The consumer's index option may also be `SXTX`, which reads the
  same 64 bits as LSL/UXTX.
* The zero-extending and shifting producers are the two checks below;
  all three share one implementation (`check_index_ldr_fold`).

## zero-extend + register-offset LDR foldable into the load

* The unsigned twin of the check above. A 32-bit zero-extend is a
  W-register `MOV`, or the `UBFX` some JITs spell it as, and the
  access's `uxtw` option does the same:
  * `mov w11, w11 ; ldrb w11, [x8, x11]` -> `ldrb w11, [x8, w11, uxtw]`
  * `ubfx x0, x0, #0, #32 ; ldr x1, [x21, x0]`
    -> `ldr x1, [x21, w0, uxtw]`
  * `mov w9, w1 ; str d0, [sp, x9, lsl #3]`
    -> `str d0, [sp, w1, uxtw #3]`
  Stores are reported as "zero-extend + register-offset STR foldable
  into the store".
* Soundness is the SXTW check's, word for word: a full-register index
  option with `Rm == Xt`, the base not `Xt`, a store not writing `Xt`,
  PRFM excluded, and `Xt` dead afterwards -- at once for an integer
  load into it, through the forward liveness scan otherwise. The
  extend may be in place (`mov w11, w11`): with it gone the access
  reads the same low word, and the unextended top half is in a
  register already shown dead. `mov w9, wzr` is a zero rather than
  an index and is left to the constant checks.
* **Where it comes from.** A 32-bit index that the compiler extends
  as its own step. SpiderMonkey's wasm code clears the top of a
  32-bit result before using it against the heap base in `x21`,
  most often straight after a call returns; V8 extends an index in
  place before a byte or word load. clang and rustc select `uxtw`
  themselves.
* **Corpus, 2026-12-01.** SpiderMonkey's wasm code for JetStream 3
  (32.5M instructions): **1,800**, 1,789 loads and 11 stores. The
  code V8 ran for JetStream 3 on a Cortex-A76 (12.9M): **547**, 536
  and 11. SpiderMonkey's Ion and Baseline JavaScript code: none.
  librustc_driver 7, clang 2, Firefox's libxul 2.
* **Verification.** `test_index_ldr_fold_kinds`,
  `fixtures/index_ldr_fold.s`, and `tools/rwfuzz`'s mem shape 19,
  whose word indexes carry bits above the word and, one time in three,
  have bit 31 set against a base 2^31 below the buffer, so an access
  that extended with the wrong sign would leave it.

## index shift + register-offset LDR foldable into the load

* The same fold for an index that was scaled rather than extended.
  A register offset scales by the access size, so a shift by exactly
  that much, feeding an unscaled access, moves into it:
  * `lsl x9, x1, #3 ; ldr x9, [x2, x9]` -> `ldr x9, [x2, x1, lsl #3]`
  * `ubfiz x9, x1, #1, #32 ; ldrsh x9, [x2, x9]`
    -> `ldrsh x9, [x2, w1, uxtw #1]`
  * `sbfiz x9, x1, #2, #32 ; str w3, [x2, x9]`
    -> `str w3, [x2, w1, sxtw #2]`
  A `UBFIZ` or `SBFIZ` of a word both extends and scales, and so
  does the access. Stores are reported as "index shift +
  register-offset STR foldable into the store".
* This is the two-instruction form of the
  [index shift + ADD](#index-shift--add--register-offset-ldrstr-foldable-to-scaled-register-offset)
  check, without the offset in between, and it shares that check's
  conditions: the shift is the access's scale (1 to 4, so never a
  byte access), the access does not scale again, and a 32-bit `lsl w,
  w, #k` is left alone because it wraps at 32 bits where the
  access's scaling does not. Here the shift may be in place, since
  nothing is rewritten around it.
* **Corpus, 2026-12-01.** Small everywhere: librustc_driver 5, clang
  4, none in the V8 and SpiderMonkey code or in libxul. Compilers
  select the scaled form whenever the shifted index has one use;
  rustc's 137 adjacent `lsl` + access pairs nearly all reuse the
  shifted index for a second access, which keeps the shift.
* **Verification.** As for the zero-extend check; mem shape 19 draws
  a shift other than the access's scale one time in eight, which the
  check must refuse.

## index shift shared by register-offset accesses foldable into each

* The [index shift](#index-shift--register-offset-ldr-foldable-into-the-load)
  and index extend folds, for a result that two or more accesses read.
  Each access takes the producer's source as its own scaled or extended
  index, and the producer goes:

  ```
  lsl x2, x2, #2
  ldr w3, [x0, x2]       ->  ldr w3, [x0, x2, lsl #2]
  ldr w4, [x1, x2]       ->  ldr w4, [x1, x2, lsl #2]

  lsl x1, x1, #3         ; GCC's cc1: one element read,
  ldr x2, [x24, x1]      ->  ldr x2, [x24, x1, lsl #3]
  ...                    ; changed,
  str x0, [x24, x1]      ->  str x0, [x24, x1, lsl #3]

  ubfiz x0, x0, #3, #32
  str x20, [x6, x0]      ->  str x20, [x6, w0, uxtw #3]
  str xzr, [x1, x0]      ->  str xzr, [x1, w0, uxtw #3]
  ```

  GCC 14 keeps the shift once it has a second use, which GCC PR 114510
  reports as a regression from GCC 13. The producers are the single-use
  folds' five: `lsl`, `ubfiz #k, #32` and `sbfiz #k, #32`, reported
  under this name, and `sxtw` and the zero-extends (`mov wd, ws`,
  `ubfx xd, xs, #0, #32`), reported as "index extend shared by
  register-offset accesses foldable into each".
* Constraints checked:
  * Every read of the result, until it is overwritten, is a
    register-offset access that folds as the single one does: the
    index read whole (`lsl`/`uxtx` or `sxtx`), a shift's access
    unscaled and of the shift's size, the result neither the base nor
    a stored register. An integer load into the result ends its life
    and counts as an access. Any other read ends the match, on either
    edge of a branch; under `-m aapcs64` a call or return ends a
    scratch register.
  * The producer's source still holds its value at each access: a
    write to it, when the producer wrote another register, refuses
    any later access.
  * An index scaled by 2 or by 16 is not taken. `lsl #1` and `lsl #4`
    in an address cost an extra cycle on many cores; the producer pays
    for the shift once, and the rewrite would pay at every access.
    LLVM declines the same fold under its `addr-lsl-slow-14` tuning,
    and with those scales allowed librustc_driver had 58 findings, 57
    of them `lsl #4` under a Q-register load and store.
  * At most seven accesses, an edit each. A branch into the window
    drops the finding, as for every multi-instruction rewrite.
* Corpus, 2026-12-08 (`-m aapcs64` in parentheses): Debian 13 on the
  Pi 5 7,835 shifts (7,960) and 225 extends (236); libgallium 568,
  libz3 434, GCC's cc1, cc1plus, lto1 and lto-dump about 345 each. By
  producer: `lsl` 5,780, `sbfiz` 1,038, `ubfiz` 1,017, `sxtw` 131,
  zero-extends 94. 7,207 have two accesses, 594 three, 259 four or
  more. librustc_driver: 1 and 1 (5 and 5). Firefox XUL: 0 and 3. No
  other count changed.
* **Verification.** `test_shared_index` (13 word-level cases),
  `fixtures/shared_index.s`, and rwfuzz's mem shape 26: an index
  extended or shifted once and read by two to four accesses, now and
  then one of another size, a shifted index scaled again, the index
  stored or read otherwise, or the source overwritten between two
  accesses. 100,000 programs under each name: 1,464 and 2,853 rewrites
  executed, 0 mismatches. Removing the source-overwritten test, the
  stored-index test, the other-read test or the unscaled-access test
  gives mismatches; removing the size test gives a rewrite that does
  not assemble.

## shift + AND + register-offset access foldable to UBFX + scaled index

* A field shifted down and masked to a multiple of an access's size,
  then used as the access's unscaled index, is the field extracted and
  scaled by the access:
  * `lsr x9, x24, #3 ; and x9, x9, #0x1ffc ; ldr w10, [x8, x9]` ->
    `ubfx x9, x24, #5, #11 ; ldr w10, [x8, x9, lsl #2]`
  * `asr x0, x0, #54 ; add x1, x1, x2 ; and x0, x0, #504 ; ldr x0, [x1,
    x0]` -> `ubfx x0, x0, #57, #6 ; ldr x0, [x1, x0, lsl #3]` (GCC PR
    124625).
* Why it holds: `(x >> N) & (C << s)` with `C` a run of `w` ones is
  `((x >> (N + s)) & C) << s`, which is the UBFX of `w` bits from
  `N + s`, scaled by `s` -- what `lsl #s` does for an access of `2^s`
  bytes. It needs `N + s + w <= 64`: the run must lie within the
  source's bits, which for an ASR is also where the copies of its sign
  start, so ASR and LSR fold alike. `s` is 1 to 4, a halfword to a Q
  register; a byte access has no scaling and a mask from bit 0 is the
  [`LSR + AND` fold](#shift-and-mask-bitfield-extraction-foldable-into-ubfx)'s.
* The shift goes; the AND becomes the UBFX; the access, in any size,
  integer or FP, load or store, gains `lsl #s`. Only the X-form shift
  and AND and the `[Xn, Xm]` access are matched.
* Constraints checked:
  * The index changes value, so it must not be the base or a stored
    register, nothing between the AND and the access may touch it,
    and it must be dead after the access unless an integer load
    overwrites it. An FP load's data register is a V register whatever
    its number, which rwfuzz caught the first version confusing.
  * Once the shift is gone its register holds the source's old value,
    so when the AND wrote another register nothing may read it from
    the AND on, and it must die (or the access overwrite it).
  * Gaps between the shift and the AND follow the field folds' rule.
    The liveness proofs follow both edges of a branch, and under `-m
    aapcs64` a call or return ends a scratch register.
* Corpus, 2026-12-08 (`-m aapcs64` in parentheses): librustc_driver
  408 (613); Firefox XUL 98 (104); Debian 13 on the Pi 5 532 (572),
  libLLVM 271, libclang-cpp 112 and libclang 82 of them. No other count
  changed.

## index shift + ADD + register-offset LDR/STR foldable to scaled register offset

* An element of an array that sits behind a header. The index is
  scaled into a temporary, the header's size is added to it, and the
  sum is used as a plain register offset; moving the offset to the
  base lets the access scale, and extend, the index itself:

  ```
  ubfiz x22, x15, #3, #32      ; V8's TurboFan: a double out of a
  add   x22, x22, #0x7         ; FixedDoubleArray, 8 bytes of header
  ldr   d1, [x23, x22]         ; less the pointer's tag
                               ->  add x22, x23, #0x7
                                   ldr d1, [x22, w15, uxtw #3]
  ```

  A UBFIZ of a word becomes `uxtw #k`, an SBFIZ `sxtw #k`, and an LSL
  of a full register `lsl #k`. The ADD may be a SUB, and either may
  carry `lsl #12`. Integer loads and stores of two bytes and up, the
  sign-extending loads, and the FP/SIMD registers through `q` (which
  scales by 16) all fold; a byte access has no scale to fold into.
* Why it helps: one fewer instruction, and the index reaches the
  address without passing a shift and an add first. The ADD that
  remains reads the base, which in a loop over one array is ready long
  before the index is.
* Soundness. The address is the same sum modulo 2^64: `base + ((index
  << k) + offset)` against `(base + offset) + (index << k)`, with the
  word extended the way the bitfield insert extended it. The shift
  must be exactly the access's scale, the ADD or SUB an immediate one
  in place and without flags, and the access an unscaled LSL/UXTX
  offset of the temporary, the three adjacent. What changes is the
  temporary, which ends holding `base + offset`: it must be dead
  afterwards. An integer load into it proves that and reports at
  once; everything else defers through the forward register-liveness
  scan. The index is not shifted in place (the rewrite's ADD would
  overwrite it before the access read it), the base is not the
  temporary, and a store does not write the temporary. A 32-bit `lsl
  w, w, #k` is left alone, since it wraps at 32 bits where the
  access's scaling does not, and so is PRFM.
* **Where it comes from.** arm64 has no `[base, index, lsl #k, #offset]`
  form, so a compiler must put the offset on one side. V8 lowers an
  element access to base plus one computed index before instruction
  selection, with the header offset already folded into the index,
  and its selector then sees an ADD where it looks for a shift. clang
  adds the offset to the base: its own binary (LLVM 24) and bash have
  no finding.
* **Corpus, 2026-11-29.** The code V8 ran for JetStream 3 on a
  Cortex-A76 (the 15,268 sampled code objects of a perf jitdump,
  12.9M instructions, `-m v8`): **7,584** findings, in TurboFan's
  JavaScript and wasm code and in the builtins. Weighed by the
  profile with `tools/weigh_findings.py` they hold 1,110 of 522,976
  samples, 0.21%, at 286 sites, the fourth check by samples. No other
  check's count moved.
* **Verification.** `test_index_offset_fold` (17 word-level cases),
  `fixtures/index_offset_fold.s`, and `tools/rwfuzz`'s mem shape 18,
  which builds the three instructions over each shift kind, with
  word indexes that carry high bits and signed ones that are
  negative, and runs the rewrite against the original.

## load + sign-extend foldable to LDRSB/LDRSH/LDRSW

* A zero-extending load immediately re-extended with the sign is the
  sign-extending load:
  * `ldrb w3, [x1] ; sxtb w3, w3` -> `ldrsb w3, [x1]`
  * `ldrb w3, [x1] ; sxtb x3, w3` -> `ldrsb x3, [x1]` (the X-form
    consumer widens to 64 bits, so the fold is the `Xt` form)
  * `ldrh w4, [x1, #2] ; sxth w4, w4` -> `ldrsh w4, [x1, #2]`
  * `ldr w2, [sp, #4] ; sxtw x2, w2` -> `ldrsw x2, [sp, #4]`
* Fuse win (see the shift fold): one fewer instruction, and the
  extension moves off the critical path into the load's own writeback
  -- the dependent `SXT` no longer executes as a separate ALU op.
* Soundness (structural): the `SXT` reads and overwrites the load's
  `Rt`, so the zero-extended intermediate is provably dead, and the
  rewrite performs the identical memory access -- same address, same
  size -- with only the extension behaviour changed to match what the
  pair computed.
* The W-form sign-extending loads (`LDRSB`/`LDRSH Wt`) are a second
  producer family: re-widened to 64 bits by an X-form consumer, the
  pair is exactly the X-form load.
  * `ldrsb w8, [x9] ; sxtb x8, w8` -> `ldrsb x8, [x9]`
  * `ldrsb w8, [x9] ; sxtw x8, w8` -> `ldrsb x8, [x9]`
  * `ldrsh w8, [x9, #2] ; sxth x8, w8` -> `ldrsh x8, [x9, #2]`
  Here the threshold need only be AT OR ABOVE the access width:
  every bit from the width up is a copy of the loaded sign, so
  `SXTB`, `SXTH` and `SXTW` all reproduce what the X-form load
  computes. The W-form consumer is excluded -- after a W-form
  sign-extending load it changes nothing, which is the
  redundant-sext check's finding, not a fold.
* For the zero-extending producers, the consumer's sign threshold
  must equal the load's access width.
  Below it (`ldr w2, [x1] ; sxtb w2, w2`) the `LDRS` rewrite would
  shrink the memory access, which is not architecturally identical
  (alignment, permissions and watchpoints are checked per byte
  accessed) -- the same exclusion applies to below-width thresholds
  after a sign-extending load (`ldrsh w8, [x9] ; sxtb x8, w8`),
  where bit 7 of the halfword is data, not its sign. Above it
  (`ldrb w3, [x1] ; sxth w3, w3`) the consumer sign-extends from a
  bit the load provably zeroed -- a no-op worth removing, but not
  this rewrite. An X-form load never folds: LDR Xt is already
  full-width, and the X-form sign-extending loads are already
  extended through bit 63 (their re-extensions are the
  redundant-sext check's no-ops).
* The load may have an immediate offset in either spelling or a
  register offset; the sign-extending loads have the same address
  forms, so the address carries over as written and an unscaled load
  takes the unscaled mnemonic (`ldur w8, [x9, #-4] ; sxtw x8, w8` ->
  `ldursw x8, [x9, #-0x4]`; `ldrh w8, [x9, x10, lsl #1] ; sxth x8,
  w8` -> `ldrsh x8, [x9, x10, lsl #1]`). The pre-/post-indexed forms
  have `LDRS` equivalents too and are left alone: no corpus has one
  feeding a sign-extend. The unscaled and register-offset loads were
  added 2026-12-03: V8 +119, SpiderMonkey wasm 2,551 -> 2,644, clang
  33 -> 37, Ion 93 -> 95.

## load + field extract foldable to narrower load

* A stack slot is loaded whole and the next instruction keeps one
  byte, halfword or word of it. The narrower load reads those bytes
  directly:
  * `ldr w0, [sp, #136] ; and w0, w0, #0xff` -> `ldrb w0, [sp, #136]`
  * `ldr w19, [sp, #24] ; lsr w19, w19, #16` -> `ldrh w19, [sp, #26]`
  * `ldr x8, [sp] ; ubfx x3, x8, #32, #16` -> `ldrh w3, [sp, #4]`
  * `ldr w8, [sp] ; asr w8, w8, #24` -> `ldrsb w8, [sp, #3]`
  * `ldr x8, [sp, #8] ; asr x8, x8, #32` -> `ldrsw x8, [sp, #12]`
  Data is little-endian, so the field at bit `lsb` starts `lsb / 8`
  bytes into the slot.
* Producers: `LDR Wt`, `LDR Xt` and `LDRH Wt` from SP plus an
  immediate, in the unsigned-offset or the unscaled (`LDUR`)
  spelling. Extracts: `AND` with a low mask, `UBFX`/`SBFX` and their
  aliases (`LSR`, `ASR`, `UXTB`/`UXTH`, `SXTB`/`SXTH`/`SXTW`), and
  `MOV Wd, Wt`.
* The field must be 8, 16 or 32 bits wide, start on a byte boundary
  and be narrower than the load. An unsigned field that runs past the
  loaded bits ends at them, because the load zero-extended:
  `lsr w19, w19, #16` keeps 16 bits, and so does `lsr x8, x8, #16`
  of a `W` load. A signed field that runs past them is refused: `asr
  x8, x8, #24` of a `W` load copies bit 63, a zero the load supplied,
  which no narrow load reproduces. A zero-extending result names a
  `W` register; a sign-extending one extends as far as the extract
  did.
* The new offset takes the unsigned-offset form when it is a multiple
  of the new size and in range, and `LDURB`/`LDURH`/`LDUR` when it
  fits a signed 9 bits (`ubfx w8, w8, #8, #16` of `[sp, #8]` is
  `ldurh w8, [sp, #9]`); otherwise nothing is reported.
* Soundness. The wide load is deleted, so its register must be dead
  afterwards: an extract in place proves that and reports at once,
  one into another register defers through the forward
  register-liveness scan.
* **Why only the stack.** A narrower access is not the same access.
  It reads a subset of the wide one's bytes, so it cannot fault where
  the wide one did not; but it can pass where the wide one would
  fault, and that fault may be the point. A wasm load of four bytes
  that straddles the end of the heap must trap, and a JIT relies on
  the guard page to make it; the
  [load + sign-extend](#load--sign-extend-foldable-to-ldrsbldrshldrsw)
  check refuses to shrink an access for the same reason. A
  function's own frame has no such edge, and it is where the
  population is. Loads through `x29` are left out as well: it is a
  frame pointer only by convention.
* **Where it comes from.** SpiderMonkey's wasm baseline compiler
  keeps its value stack in the frame, reloads a slot as the type it
  was stored as, and narrows it afterwards. rustc and clang leave a
  few hundred, mostly reloads of spilled values.
* **Corpus, 2026-12-02.** SpiderMonkey's wasm code for JetStream 3
  (32.5M instructions): **27,135**. librustc_driver 683, the code V8
  ran for JetStream 3 387, clang 349, Firefox's libxul 260; none in
  SpiderMonkey's Ion and Baseline JavaScript code. No other check's
  count moves.
  Without the stack restriction the same build reported 28,732 in
  the wasm code (1,597 more, through general bases), 1,172 in V8's
  (668 of them through `x29`) and 859 in Ion's (550 through `x29`).
* **Verification.** `test_load_narrow`, `fixtures/load_narrow.s`, and
  `tools/rwfuzz`'s mem shape 20, which stores two registers to a
  frame of its own and extracts fields the check must take and ones
  it must refuse (off a byte boundary, an odd width, a sign from
  above the loaded bits).

## register copy + CBZ/TBZ foldable to a branch on the source

* A register is copied and the copy's only use is the zero or bit
  test in the next instruction. The branch can test the source:
  * `mov w1, w3 ; cbnz w1, L` -> `cbnz w3, L`
  * `mov x9, x3 ; tbnz x9, #40, L` -> `tbnz x3, #40, L`
* The copy is `MOV Wt, Ws` or `MOV Xt, Xs` between two different
  registers, neither ZR. A `W` copy cleared the top half, so an
  `X`-form `CBZ`/`CBNZ` of it is a `W`-form test of the source
  (`mov w9, w3 ; cbz x9, L` -> `cbz w3, L`), and a `TBZ`/`TBNZ` folds
  only for a bit below 32: a higher bit of the copy is a constant
  zero, a decided branch and another check's finding.
* Soundness. The copy is deleted, so it must be dead on both edges of
  the branch. The target is proved first, by the walk the forward
  scan uses when it meets a branch; then the finding defers through
  the forward register-liveness scan for the fall-through.
* **Where it comes from.** A register allocator that gives a value a
  second home for a test and then abandons it, or a lowering that
  materializes an operand into a fixed scratch register before every
  compare-and-branch. A copy that is still wanted on either edge
  stays, and most are: of the adjacent pairs in SpiderMonkey's Ion
  code two in three are read again at the target.
* **Corpus, 2026-12-02.** SpiderMonkey's Ion code for JetStream 3:
  **2,140**. Its wasm code 644, clang 38, librustc_driver 22, the
  code V8 ran for JetStream 3 17, Firefox's libxul 13. In the wasm
  code the new deferred findings displace 252 of other checks' from
  the single deferral slot (MOV chain + register-offset 128, LDR +
  MOV 84, MOV #0 39), so the net there is 392; nothing else moves in
  Ion.
* **Verification.** `test_copy_branch_fold`,
  `fixtures/copy_use_fold.s`, and `tools/rwfuzz`'s arith shape 40,
  whose copies are read past the branch about half the time.
* A store of the copy folds the same way, reported as "register copy
  + STR foldable to a store of the source":
  * `mov w3, w0 ; str w3, [sp, #108]` -> `str w0, [sp, #108]`
  * `mov x9, x0 ; strb w9, [x1, x2]` -> `strb w0, [x1, x2]`
  `STRB`/`STRH`/`STR` by unsigned, unscaled or register offset,
  without writeback and with the copy not in the address. A `W` copy
  feeds only stores of 32 bits or fewer: an `X` store of it writes
  the zeros the copy put in the top half. The copy must be dead
  afterwards, by the forward scan.
* An integer `STP` of the copy folds too, reported as "register copy
  + STP foldable to a store of the source": `mov x4, x2 ; stp x4, x5,
  [x0]` -> `stp x2, x5, [x0]` (GCC PR 115984). Either data slot or
  both, at a signed offset or with writeback, the copy not the base,
  and a `W` copy only into a `W` pair. Under writeback the source must
  not be the base either: a data register equal to the base is
  UNPREDICTABLE there (`mov x9, x1 ; stp x9, x3, [x1, #16]!` stays).
  Corpus, 2026-12-08: Debian 13 on the Pi 5 279 (296 with `-m
  aapcs64`), librustc_driver 1 (16), Firefox XUL 0; verified by
  `test_copy_store_fold` and rwfuzz's mem shape 21, which now stores
  the copy with an `STP` one time in four.
* The pair itself is far commoner than its findings -- SpiderMonkey's
  wasm code has 148,060 -- because a baseline compiler stores a value
  to its frame slot and keeps using the register, so the copy almost
  never dies. While one finding could await a register's death at a
  time, deferring every pair cost that corpus 1,343 findings of other
  checks to gain 234, and the arm deferred only into a free slot.
  Two wait now (see the corpus note below) and the arm defers like
  any other.
* **Corpus, 2026-12-02**, the store arm: the code V8 ran for
  JetStream 3 **515**, SpiderMonkey's wasm code 146 and Ion code 51,
  librustc_driver 17, clang 10, Firefox's libxul 1. No other check's
  count moves. With the second deferral slot, later that day: V8
  568, the wasm code 328, clang 13.
  Verified by `test_copy_store_fold` and `tools/rwfuzz`'s mem shape
  21.
* **Two deferral slots, 2026-12-02.** Every fold that deletes the
  producer of a temporary waits for that register's death in
  `defer_dead_mov`. It held one finding, so a fold opening while
  another's proof ran ended that proof; it holds two, each scanned
  on its own register (`armlint_advance_pending_mz` and
  `armlint_advance_pending_mz2`, one registry entry a slot because a
  check function yields one finding a call). A deferral on a register
  that already has a finding waiting replaces it: the two rewrite one
  sequence, as the BFI synthesis and the shift fold of its last two
  instructions do. With both slots taken the one that has waited
  longest gives way. Gained, with no count falling on any corpus:
  SpiderMonkey's wasm code 1,285, the code V8 ran for JetStream 3
  463, librustc_driver 154, clang 35, SpiderMonkey's Ion code 18,
  Firefox's libxul 6. Evictions fall from 3,067 to 129 in the wasm
  code; four slots would add 8 findings there and 34 in V8, eight no
  more than four. Verified by `test_deferral_slots`, the
  `deferral_slots` fixture and `tools/rwfuzz`'s arith shape 41.

## LDR + FMOV foldable to FP load

* A word or doubleword loaded into a general register and moved
  straight to an FP register can be loaded there:
  * `ldr x0, [sp, #80] ; fmov d0, x0` -> `ldr d0, [sp, #80]`
  * `ldr w8, [x1, x2] ; fmov s1, w8` -> `ldr s1, [x1, x2]`
  * `ldur x9, [x1, #-8] ; fmov d3, x9` -> `ldur d3, [x1, #-8]`
* The load is `LDR Wt` or `LDR Xt` by unsigned, unscaled or register
  offset, without writeback; the `FMOV` is `Sd, Wn` after a word and
  `Dd, Xn` after a doubleword. The load keeps its addressing mode --
  the FP register forms encode the same offsets for the same size --
  and reads the same bytes at the same address, so nothing about the
  access changes. Both the `FMOV` and the FP load clear the rest of
  the vector register.
* Soundness. The general register is no longer written, so it must be
  dead afterwards; the `FMOV` overwrites no general register, so that
  is always the forward register-liveness scan's to show.
* Why it helps: one instruction fewer, and the value skips the
  general-to-FP transfer, which costs several cycles on most cores.
* **Where it comes from.** A compiler that reloads a spilled FP value
  through the integer path. SpiderMonkey's wasm baseline does it for
  frame slots.
* **Corpus, 2026-12-02.** SpiderMonkey's wasm code for JetStream 3:
  **551**. The code V8 ran for JetStream 3 19, librustc_driver 11,
  Firefox's libxul 9, clang none. No other check's count moves.
* **Verification.** `test_ldr_fmov_fold`, `fixtures/ldr_fmov_fold.s`,
  and `tools/rwfuzz`'s fp shape 10.

## FMOV + STR foldable to FP store

* The store-side twin of the check above: an FP register's value is
  moved to a general register and stored by the next instruction.
  The FP register can be stored directly:
  * `fmov x0, d0 ; str x0, [sp, #72]` -> `str d0, [sp, #72]`
  * `fmov x0, d0 ; str w0, [x1]` -> `str s0, [x1]`
  * `mov w0, v0.s[0] ; str w0, [sp, #108]` -> `str s0, [sp, #108]`
  * `fmov w9, s2 ; strh w9, [x1, x2]` -> `str h2, [x1, x2]`
* Producers: `FMOV Wt, Sn`, `FMOV Xt, Dn`, and lane 0 moved out
  (`UMOV Wt, Vn.B[0]` / `.H[0]` / `.S[0]`, `MOV Xt, Vn.D[0]`). Each
  leaves the FP register's low 8, 16, 32 or 64 bits in the general
  register. The store is `STRB`, `STRH` or `STR` by unsigned, unscaled
  or register offset, without writeback, the general register not in
  its address, and of no more bits than were moved; it then writes
  the FP register's low bytes, which `STR Bn`/`Hn`/`Sn`/`Dn` of that
  size writes at the same address with the same offset encoding. A
  wider store (`fmov w9, s0 ; str x9, ...`) writes zeros the FP
  register does not hold, and a lane other than 0 is not the
  register's low bytes; neither folds.
* Soundness. The general register is no longer written, so it must be
  dead afterwards, by the forward register-liveness scan.
* Why it helps: one instruction fewer and the FP-to-general transfer
  off the store's data path, which matters when the slot is reloaded
  soon after.
* **Corpus, 2026-12-02.** SpiderMonkey's wasm code for JetStream 3:
  **632**. Its Ion code 30, Firefox's libxul 14, librustc_driver 5,
  clang 1, and none in the code V8 ran for JetStream 3. In the wasm
  code 29 findings of other checks are displaced from the deferral
  slot, 27 of them shift folds.
* **Verification.** `test_fmov_str_fold`, `fixtures/fmov_str_fold.s`,
  and `tools/rwfuzz`'s fp shape 11.

## LDR + MOV of the loaded value foldable into the load

* An integer load whose value a register copy moves elsewhere, the
  loaded register dead afterwards, can load into the copy's destination
  directly:
  * `ldr w0, [sp, #0x2c] ; mov x22, x0` -> `ldr w22, [sp, #0x2c]`
  * `ldr x2, [x25, #0xd0] ; mov x1, x2` -> `ldr x1, [x25, #0xd0]`
  * `ldrsh w4, [x24, #6] ; mov w24, w4` -> `ldrsh w24, [x24, #6]`
  It is what a register allocator leaves when it reloads a spilled
  value into a temporary and a parallel move then copies it home.
* Producers: `LDR`/`LDRB`/`LDRH`/`LDRSB`/`LDRSH`/`LDRSW` by unsigned or
  unscaled immediate or by register offset, with no writeback.
  Prefetches, the unprivileged `LDTR*` forms and the LSE atomics that
  share the register-offset class are excluded.
* Width: an `X` copy of any of them is the load's own value, since a
  load writing `Wt` zeroes the top half the copy carries, so the load
  keeps its form. A `W` copy is accepted only of a load that writes
  `Wt`; narrowing an `X` load would be a different access.
* Up to two instructions may sit between, nine in ten of the sites in
  ART's output. They may neither read nor write the loaded register
  (the copy must see the load's value) nor the copy's destination (the
  rewrite moves that write to the load), and transfer no control. The
  load stays where it is, so its address registers are unconstrained,
  and a destination that is one of them is fine: a load reads its
  address before writing `Rt`. One load is tracked at a time, so a load
  inside the gap replaces it: a false negative, never a wrong finding.
* The rewrite leaves the loaded register holding whatever it held
  before, so the finding defers until the forward register-liveness
  scan proves it dead. It spans load through copy, so the side-entry
  gate refuses a branch, or an `ADR`-taken return point, into the
  window. That matters for ART: its Baker read barrier
  (`adr x30, L ; cbnz x20, thunk ; ldr w0, [x0, #0xd8] ; L: mov x1, x0`)
  returns from a thunk specific to the load's destination register to
  `L`, so renaming that register there would break the barrier.
* On ART's Android 17 output (core boot image and two apps, 21.6M
  instructions) the check reports 1,140 sites, one instruction each. A
  shape census with no side-entry gate put the population near 3,700;
  the gate removes the read-barrier loads and the copies that are
  branch targets. "AND/extend chain foldable to one" loses 6 findings
  to the shared deferral slot (TODO.md's multi-slot deferral).

## ADD + LDR foldable to immediate-offset LDR

* `add xt, xn, #a ; ldr xt, [xt, #b]` -> `ldr xt, [xn, #(a+b)]`,
  with `b == 0` the most common case. The immediate-form
  complement of the register-offset fold: same deadness
  soundness argument, but the ADD's constant offset (plus the
  access's, if any) moves into the unsigned immediate slot.
  The sign-extending loads (`LDRSB`/`LDRSH`, Wt or Xt; `LDRSW`)
  fold the same way -- they too overwrite the full X register named
  by `Rt` and have unsigned-offset forms; `PRFM` is excluded (its
  `Rt` is a prefetch operation, so the address register stays
  live).
* Stores and fresh-destination loads fold through the deferred tier
  (mirroring the register-offset check): `add xt, xn, #a ;
  str x0, [xt, #b]` -> `str x0, [xn, #(a+b)]` (same for
  `STRB`/`STRH`, reported as "ADD + STR foldable to immediate-offset
  STR"), and `add xt, xn, #a ; ldr xq, [xt]` with `xq != xt`.
  Neither consumer overwrites `xt`, so emission defers through the
  forward register-liveness scan and reports only once `xt` is
  provably overwritten before any read or control transfer. A store
  whose data register is `xt` never folds (the rewritten store would
  read the deleted sum). The canonical stack-spill-through-a-temp --
  `add x8, sp, #32 ; str x0, [x8]` -> `str x0, [sp, #0x20]` -- is
  the flagship store shape.
* Both register files are matched. An access's data register has no
  bearing on its address arithmetic, so the SIMD&FP forms fold on the
  same terms as the integer ones, with the log2 transfer size coming
  from the encoding -- 16 bytes for a `Q`, 8 for a `D` -- and setting
  the grid the combined offset must land on. Two things do turn on the
  register file, and both cut the same way: a SIMD&FP data register can
  never alias the integer base, so it is neither the
  read-the-deleted-sum case that blocks a store fold nor the
  load-into-its-own-base that proves the sum dead on the spot. Every
  SIMD&FP site defers to the forward liveness scan; there is no
  structural tier there at all.
* Both spellings of the access are decoded. AArch64 gives every
  base-plus-offset access two encodings -- the unsigned-offset form,
  whose `imm12` is scaled by the transfer size and cannot go negative,
  and the unscaled `LDUR`/`STUR` form, whose `imm9` is a signed byte
  count -- and an assembler picks per instruction. Which one it picked
  says nothing about whether the sum folds, so both decode to a signed
  byte displacement and mix freely.
* Encoding constraint: the combined byte offset must encode in one
  spelling or the other -- non-negative, on the access-size grid and
  under `4095 * size` for the scaled form, or within `-256..255` for
  the unscaled one. Neither property can be inferred from the ADD's
  immediate the way it could when every input was scaled, because an
  unscaled input carries no alignment guarantee; the sum itself is
  tested. That also admits sums the old test refused: a misaligned ADD
  immediate under a *scaled* access lands outside `imm12` but inside
  `imm9`, so `add x3, x1, #4 ; ldr x3, [x3]` folds to
  `ldur x3, [x1, #4]`. The output spelling is chosen from the sum
  alone. The ADD's `sh=1` form (`imm12 << 12`) is supported.
  The `-256` floor is unreachable from this producer -- ADD-immediate
  is non-negative and `imm9` bottoms out at `-256`, so the sum never
  goes below it -- but the guard states the encoding's range rather
  than this caller's reach.
* Rn = SP (Rn = 31 in ADD-imm) is intentionally flagged: ADD-imm
  and LDR-uimm both encode 31 as SP, so the canonical stack-
  relative load pattern (`add xt, sp, #imm ; ldr xt, [xt]`) folds
  correctly. That includes `imm == 0` -- the MOV-from-SP alias:
  `mov xt, sp ; ldr xt, [xt]` -> `ldr xt, [sp]` (rendered with the
  `mov` spelling). `imm == 0` with a GPR source stays excluded;
  that is the redundant ADD `check_add_sub_zero` owns. Rd = SP in
  the ADD is excluded -- folding would discard the observable SP
  update.
* SUB-immediate is not folded. The reason used to be that the LDR
  unsigned-offset form has no negative-immediate encoding; with the
  unscaled spelling understood that is no longer true, and the only
  remaining reason is that the pending slot opens on ADD-immediate
  alone. A SUB producer whose sum lands in `imm9` would fold; it is
  simply not looked for.
* Side entries: a memory op that is itself the target of a direct
  branch (B/BL, B.cond/BC.cond, CBZ/CBNZ, TBZ/TBNZ) never closes a
  fold. The entering path skips the ADD -- the list-walk idiom
  `p = p->next` re-enters at the load with the base holding a node
  pointer, not the ADD's sum -- so the merged instruction would apply
  the immediate on a path that never added it. The gate reads the
  branch-target map that armlint_state_set_buffer builds once per
  section from the raw words; without a buffer it is off (bufferless
  callers keep the old behavior). The map deliberately
  under-approximates: indirect branches (BR, jump tables) and
  cross-section entries are invisible, so a residual false positive
  is possible where such an entry lands exactly on a flagged memory
  op. A branch onto the ADD itself does not suppress the fold --
  that entry executes the whole pair. Data words that decode as
  branches can only add spurious targets, i.e. suppress a finding,
  never unsuppress one. The same rule is enforced centrally for
  every multi-instruction finding at emission
  (`armlint_finding_has_side_entry`: no instruction of the rewritten
  window after the first may be a branch target); this check gates
  at close anyway so a doomed pairing never occupies the shared
  deferral slot.
* Corpus: 7,394 findings across 28.4M instructions (6,304
  librustc_driver, 903 bash, 77 dyld, 58 libcrypto, 51 ssh, 1 go).
  Two coverage fixes account for 1,956 of those: teaching the check
  the unscaled spelling added 126, and teaching it the SIMD&FP
  register class added 1,830. The second cost 18 pair findings it did
  not intend to: the newly-matched SIMD&FP accesses open deferrals of
  their own, and `defer_dead_mov`'s single slot silently drops an
  earlier one when a second arrives, so a pending ADD + LDP finding
  waiting on its kill can now be evicted by an FP access two
  instructions later. Net +1,812, and the eviction is the tracked
  multi-slot item in [TODO.md](TODO.md) rather than anything specific
  to this check. The unscaled figure is
  far below what the candidate population suggests -- 23,503 adjacent
  ADD + LDUR/STUR pairs exist in the corpus, 9,124 of them with a sum
  that encodes -- and the gap is structural, not a further blind spot.
  The immediate tier is a load into its own base (`add x3, x1, #16 ;
  ldr x3, [x3]`), which proves the sum dead on the spot; everything
  else defers to the forward liveness scan, which usually refuses. That
  tier is **21.3%** of the encodable scaled population and **1.4%** of
  the unscaled one, because the two spellings sit in different idioms:
  a scaled offset is the compute-an-address-and-dereference-it shape,
  while the unscaled one appears on field accesses off a long-lived
  base that the ADD does not consume (the next instruction is another
  access off the same base at 10.2% of unscaled sites against 4.4% of
  scaled ones). The remaining ~8,000 are visible to the check and
  refused on soundness, which is a different backlog entry from being
  unable to see them. One specific reason accounts for much of it --
  the base having a second consumer, which forces the deferred scan to
  refuse -- and that is what the multi-use fold below now claims,
  3,188 sites drawn from this backlog and from the scaled, SIMD&FP and
  pair populations alongside it.
* Strict adjacency is the other boundary, and it is a boundary between
  the two checks rather than a condition on the rewrite. The pending
  slot clears on any instruction that is not the consumer, so a base
  whose sole use sits even one instruction further on is invisible
  here; the multi-use fold's window reaches it and reports it under
  that name, 616 more sites.

## ADD + LDP/STP foldable to immediate-offset LDP/STP

* `add xt, xn, #a ; ldp xq, xr, [xt, #b]` ->
  `ldp xq, xr, [xn, #(a+b)]`, and the store twin
  (`ADD + STP foldable to immediate-offset STP`). The pair arm of the
  single-access fold above, sharing its pending-ADD state, its
  side-entry gate and its liveness scan; what differs is the slot the
  combined offset has to fit.
* Why it is not just the single-access rule with a wider register
  list: the pair forms have **no unsigned-offset encoding**. Their
  `imm7` is SIGNED and pre-scaled by the per-register transfer size,
  so the combined offset may land on either side of the new base. The
  shape that dominates real code is an ADD forward and a negative
  `imm7` back, cancelling to a bare base --
  `add x19, x26, #0xb8 ; ldp x21, x20, [x19, #-0xb8]` ->
  `ldp x21, x20, [x26]`. The single-access fold reaches a negative sum
  only through the unscaled `LDUR`/`STUR` spelling, whose `imm9` stops
  at `-256`; a pair's `imm7` is pre-scaled, so it reaches `-512` for X
  and `-1024` for Q. Beyond that the pair form is simply a different
  slot, not a wider one.
* Encoding constraint: `imm7` is already a multiple of the transfer
  size, so the combined offset's alignment is decided solely by the
  ADD's byte immediate, and the SCALED total must fit signed 7 bits
  (`-64 .. 63`, i.e. -512..504 bytes for an X pair, -1024..1008 for a
  Q pair). The `sh=1` ADD form is accepted; a total that overflows the
  slot keeps its own ADD, as before. The negative end cannot be
  undershot: source `imm7` bottoms out at -64 and the ADD's immediate
  is non-negative, so the only way to reach exactly -64 scaled is the
  zero-immediate MOV-from-SP alias.
* Both integer and SIMD&FP pairs fold, plus `LDPSW` (whose transfer is
  4 bytes per register even though it writes X destinations, so it
  scales by 4). The writeback spellings are not matched here -- those
  belong to the pre-/post-index checks.
* Deadness tiers, as for the single-access fold. An integer pair LOAD
  whose destination list covers the ADD's `Rd` overwrites the address
  register on the spot, proving the sum dead with no scan; every other
  pair -- stores, fresh-destination loads, and all SIMD&FP pairs --
  defers through the forward register-liveness scan. In the mining
  corpus the structural tier is tiny (27 sites of 8,775 candidates):
  essentially the whole population is deferred, which is why this
  check could not have been written before that scan existed.
* A pair STORE whose data registers include the ADD's `Rd` never
  folds -- the rewritten store would read the deleted sum. The test is
  for integer pairs only: SIMD&FP data registers live in the other
  register file and can never alias the integer base, so
  `stp q8, q9, [x8]` off `add x8, ...` folds despite the shared
  register number. `Rt = 31` in a pair is ZR, never SP, and the ADD's
  `Rd` is never 31, so no zero-register case slips through the alias
  test.
* Naming the new base among a pair LOAD's destinations is safe: the
  no-writeback form reads the base once before writing either
  destination (the `t == n` restriction applies to the pre- and
  post-indexed forms, not this one), and compilers emit that shape
  freely -- 32,078 sites across the mining corpus.
* Actionability limit: in an UNLINKED object an ADD immediate may be a
  relocation field (`R_AARCH64_ADD_ABS_LO12_NC`, Mach-O `PAGEOFF12`),
  and no relocation type targets a pair's `imm7`, so the fold would
  not be expressible even though it is sound. armlint masks every
  word a relocation patches in an object, so that ADD is never read
  there; on linked binaries -- what the corpus figures below measure
  -- the immediate is final and the concern does not arise.
* Corpus: 8,775 candidate sites fold 2-for-1 across 28.4M instructions
  (5,467 librustc_driver, 3,270 go), of which armlint reports 2,864
  after the liveness scan -- 2,811 in librustc_driver, a 51% realized
  rate matching the ADD/SUB chain check's. Go realizes far less (50 of
  3,270): gc's fixed `x27` scratch stays live across the pair, so the
  scan correctly refuses. A further 17,565 sites have a combined
  offset too large for `imm7`; those split into two singles rather
  than one pair and are tracked in [TODO.md](TODO.md) as a
  latency-only, size-neutral rewrite.

## ADD foldable into every access it feeds

* `add xt, xn, #a ; <access> [xt, #b] ; <access> [xt, #c] ; ...` ->
  the accesses rebased on `xn` at `a+b`, `a+c`, ... and the ADD
  deleted. The other half of the single-access fold's population: that
  check folds an ADD into the one access next to it and gives up as
  soon as the base is read again -- correctly, since the ADD would
  have to survive for the second consumer and the rewrite would save
  nothing. But when *every* consumer in the base's live range can be
  rebased, all of them are, and the ADD goes away. Three instructions
  become two, the same saving, off a shape the adjacency rule cannot
  see:

  ```
  add  x8, x0, #0x120
  ldur w1, [x8, #-4]     ->  ldur w1, [x0, #0x11c]
  ldr  w2, [x8, #4]      ->  ldr  w2, [x0, #0x124]
  ```

* A **sole** use reports here too, provided it is not the instruction
  directly after the ADD. One use pays exactly as well as many -- the
  ADD goes either way, so the saving is one instruction -- and the
  only question is whose finding it is. That one position is the whole
  of `check_add_ldr_imm_offset`'s reach: it clears its pending slot on
  anything that is not the consumer. So the two split by position and
  stay disjoint by construction, not by arrangement -- at one use this
  check refuses the adjacent site, and at two or more the other one's
  deferred liveness scan sees the base read again and discards.
* The split is by position, not by outcome, which leaves a narrow
  false negative. An adjacent sole use that `check_add_ldr_imm_offset`
  opens a deferral for and then loses -- to an evicted slot or an
  expired window -- is refused here too rather than picked up as a
  second chance. Reporting a site twice is the worse failure.
* The gapped sole use is also what makes the side-entry span below
  earn its keep. With two or more uses the instructions between them
  are almost always uses themselves; with one use across a gap the
  finding covers instructions it does not mention, and a branch into
  that gap rejects it.
* Rebasable means an access whose displacement is a plain immediate:
  the integer and SIMD&FP single accesses in both the unsigned-offset
  and the unscaled spelling, and the signed-offset pairs. Covering all
  of them matters more here than for a single-access fold, because one
  unrecognized use fails the whole site -- the SIMD&FP and pair forms
  are not an extension of this check but a precondition for it, since
  the dominant real shape is a block of `q`-register spills. The
  writeback (pre- and post-index) and register-offset forms are absent
  by design: a writeback also updates the base, so deleting the ADD
  would drop an observable update, and a register-offset address is
  not a constant the ADD's immediate can join.
* The range test is per-use and per-form. A single access takes
  whichever of its two spellings fits, since the assembler picks
  between them; the pair forms have no unsigned-offset spelling at
  all, so there the sum must be on the transfer-size grid and fit
  signed 7 bits once scaled.
* Proving *every* use is what this needs a forward scan for, where the
  other folds need only adjacency. The scan runs to whichever comes
  first: the base overwritten (the fold is safe, every use is behind
  us), any other read of it (a use that does not fold, so the ADD must
  stay), a control transfer, or the window expiring. The window counts
  only instructions that are neither uses nor the kill, so a long run
  of consecutive accesses never exhausts it -- the corpus has a
  20-use site.
* The ADD's **source** is watched too, which no adjacency-based fold
  has to do. Every rewritten access reads `xn` at its own offset
  instead of at the ADD, so anything that writes `xn` in between
  invalidates the rebase. When the source is SP the register-liveness
  scan cannot help: `arm64_gpr_num` maps SP (like the zero register)
  to -1, so `insn_reg_access` never reports it, and the encodings that
  can name SP as a destination are matched directly instead -- ADD/SUB
  immediate and extended-register with `Rd = 31` and `S = 0`, and the
  writeback addressing forms with `Rn = 31`. A dynamic stack
  allocation between the base copy and its uses would otherwise be
  silently dropped.
* Side entries: `insn_count` spans the ADD through the **last use**,
  not the rendered lines, and the central gate
  (`armlint_finding_has_side_entry`) then covers exactly that range.
  That is not conservatism -- a branch landing anywhere between the
  ADD and the last use reaches a rewritten access on a path that never
  added the immediate, so the address would differ. A branch past the
  last use is harmless, and the span ends there.
* One tracked ADD at a time. A second arriving while one is live
  replaces it, so interleaved bases report only the inner one. Like
  `defer_dead_mov`'s bounded slots this is false-negative-only, and it
  costs little in practice: the measured yield landed within 0.1% of
  the estimate made without the restriction.
* Corpus: 3,804 findings across 28.4M instructions (2,935
  librustc_driver, 708 go, 70 dyld, 68 bash, 16 libcrypto, 7 ssh).
  Uses per site: 1 at 616 sites, 2 at 2,174, 3 at 664, 4 at 170, 5 at
  65, 6 at 64, and a tail to 20. By what produces the base, **2,644**
  of the multi-use sites are stack frames (`add xt, sp, #a`), 468 are
  global addresses off an ADRP, and 76 are plain pointer arithmetic.
* The sole-use population inverts that. Of its 616 sites **318** are
  ADRP globals, 213 stack frames and 85 pointer arithmetic -- the one
  shape where a base is computed for exactly one access is a global's
  page offset, and the tail of the LLVM frame shape is the part where
  the virtual base register ended up feeding a single slot. They also
  sit close: **553 of the 616 are gapped by exactly one instruction**,
  and in 412 of those the gap is itself a load or store. That is a
  scheduler covering the address's latency with independent work, and
  it is the entire reason `check_add_ldr_imm_offset` cannot see them:

  ```
  add x8, sp, #0x1d0
  movi v0.2d, #0             <- the value the store needs
  stp  q0, q0, [x8, #0x10]   ->  stp q0, q0, [sp, #0x1e0]
  ```

  By what the use is: 270 integer single accesses, 224 SIMD&FP pairs,
  118 SIMD&FP singles, 4 integer pairs.
* The stack-frame majority is a single LLVM shape. `LocalStackSlotAllocation`
  inserts a virtual base register when a frame index's *estimated*
  offset looks out of addressing range, and the estimate is made
  before the frame layout is final; when the real offset turns out to
  fit, the base register stays. The tell is that the ADD's immediate
  is usually off the transfer-size grid, which is what forced the
  accesses into the unscaled spelling in the first place -- rebasing
  puts them all back on it:

  ```
  add  x8, sp, #0x2a8
  stur q0, [x8, #0x68]   ->  str q0, [sp, #0x310]
  stur q0, [x8, #0x78]   ->  str q0, [sp, #0x320]
  ... eight more, then x8 is overwritten
  ```

  Not a toolchain-forced shape: nothing about the ISA or the object
  format requires the scratch base, and the rewrite is a pure
  deletion.

## LDR/STR (or LDP/STP) + ADD/SUB foldable to post-indexed form

* `ldr xt, [xn] ; add xn, xn, #imm` -> `ldr xt, [xn], #imm`, and the
  negative-direction `ldr xt, [xn] ; sub xn, xn, #imm` ->
  `ldr xt, [xn], #-imm`. Same for STR, all four integer access sizes
  (B/H/W/X), and every SIMD&FP size (B/H/S/D/Q) -- an FP Rt never
  aliases the integer base, so the Rt == Rn writeback restriction
  is integer-only. The post-indexed encoding already expresses "load/store
  from `[xn]` and then bump `xn` by ±imm", so the rewrite is a literal
  source-to-encoding fold with no semantic change.
* The sign-extending loads fold too: `LDRSB`/`LDRSH` into a W or an X
  register, and `LDRSW`, each of which has a post-indexed form
  (`ldrsw x2, [x3] ; add x3, x3, #4` -> `ldrsw x2, [x3], #4`). `PRFM`,
  which takes `LDRSW`'s opc at size 11, loads nothing and has none.
  Until 2026-09-26 the check decoded only the zero-extending loads,
  which hid its largest population. SpiderMonkey's irregexp pops its
  backtrack stack with exactly that pair (`SMRegExpMacroAssembler::Pop`):
  18,266 times in the JetStream 3 dump and 800 times under Octane. go
  adds 113, every one gc's nil check -- `ldrsb x27, [x0]`, a byte load
  into the assembler's scratch register that faults on a nil pointer --
  followed by a field's address, `add x0, x0, #8`; the post-indexed
  load faults at the same PC. No other check's count moved.
* Pairs fold the same way: `ldp xt, xu, [xn] ; add xn, xn, #imm` ->
  `ldp xt, xu, [xn], #imm`, covering the integer W/X pairs, `LDPSW`,
  and the SIMD&FP S/D/Q pairs. The flagship shape is the canonical
  frame epilogue, `ldp x29, x30, [sp] ; add sp, sp, #imm` ->
  `ldp x29, x30, [sp], #imm` -- exactly what compilers emit, so its
  unfused spelling is a reliable tell of naive codegen (baseline JIT
  tiers, hand-written assembly).
* What you actually save: 4 bytes per fold and one fetch/decode
  slot. The backend cost is typically unchanged -- most modern OoO
  cores (Apple M-series, Cortex-A76+, Neoverse N1+) crack the
  post-indexed load into two micro-ops (load and base-register
  writeback), the same backend work as the original two
  instructions. Critical-path latency is unchanged. The wins are in
  code size, I-cache footprint, and front-end bandwidth (helpful
  on decode-bound inner loops); don't expect a measurable cycle
  drop on backend-bound code. The same accounting holds for the
  pair forms: a writeback LDP cracks into about the same total
  micro-op count as the separate LDP + ADD on current big cores, so
  the pair fold is likewise a size and front-end win rather than a
  cycle win -- mainstream compilers emit the folded form for every
  frame prologue/epilogue.
* Encoding constraint: single post-index uses a 9-bit signed byte
  immediate (-256..255). An `ADD`-imm self-update with imm in 1..255
  folds to a positive writeback; a `SUB`-imm self-update with imm in
  1..256 folds to a negative one (-256 is the signed-9-bit minimum,
  so the negative side reaches one further than the positive). Pair
  post-index instead uses a scaled signed 7-bit immediate: the
  ADD/SUB amount must be a multiple of the per-register transfer
  size (4 for W/S/`LDPSW`, 8 for X/D, 16 for Q) with quotient 1..63
  for `ADD` or 1..64 for `SUB` (so X pairs reach +504/-512 bytes and
  Q pairs +1008/-1024). The `sh=1` form (imm >= 4096) is out of
  every slot's range. The access's offset must be 0 -- a non-zero
  offset combined with a base bump matches the pre-indexed pattern,
  not post-index.
* Soundness: the ADD/SUB must be a self-update (`Rd == Rn ==` the
  access's `Rn`), since post-index can only update its own base
  register. Rt == Rn writeback is UNPREDICTABLE for loads and
  CONSTRAINED UNPREDICTABLE for stores -- for pairs that applies to
  either data register -- so those cases are rejected, except
  when Rn == 31, where Rn means SP and Rt means XZR (distinct
  registers, no conflict). A load pair with Rt == Rt2 is CONSTRAINED
  UNPREDICTABLE even without writeback and is never folded; a store
  pair with a repeated source is well-defined, so
  `stp xzr, xzr, [sp] ; add sp, sp, #imm` (the common 16-byte zero
  store plus bump) is flagged. `str xzr, [sp] ; add sp, sp, #imm` and
  `ldr xt, [sp] ; add sp, sp, #imm` are both flagged as the
  canonical stack-frame teardown patterns.
* `ADDS`/`SUBS` (flag-setting) are excluded because post-index has no
  flag-setting form. Distinct from `check_add_ldr_imm_offset`,
  which catches the reversed sequence (ADD then LDR) and folds
  into the unsigned-offset form rather than post-index.

## ADD/SUB + LDR/STR (or LDP/STP) foldable to pre-indexed form

* `add xn, xn, #imm ; ldr xt, [xn]` -> `ldr xt, [xn, #imm]!`, and the
  negative-direction `sub xn, xn, #imm ; ldr xt, [xn]` ->
  `ldr xt, [xn, #-imm]!`. Same for STR, all four integer access sizes
  (B/H/W/X), and every SIMD&FP size (B/H/S/D/Q) -- an FP Rt never
  aliases the integer base, so the Rt == Rn writeback restriction
  is integer-only. The pre-indexed encoding already expresses "bump `xn` by
  ±imm and then load/store from the new `xn`", which is exactly what
  the source sequence does.
* The sign-extending loads (`LDRSB`/`LDRSH` into W or X, `LDRSW`) fold
  on the same terms: `add x9, x9, #1 ; ldrsb x12, [x9]` ->
  `ldrsb x12, [x9, #1]!`. clang-24 has 4, each a string pointer
  advanced by a byte and then read (`StringLiteralParser` and the HLSL
  root-signature lexer).
* Pairs fold the same way: `sub sp, sp, #imm ; stp x29, x30, [sp]`
  -> `stp x29, x30, [sp, #-imm]!` is THE canonical frame prologue,
  and the fold covers the integer W/X pairs, `LDPSW`, and the
  SIMD&FP S/D/Q pairs.
* Same code-size and decode-slot win as the post-index check. The
  backend cost is also unchanged: most modern OoO cores crack
  pre-indexed loads into two micro-ops (address update and load),
  the same dependency chain as ADD followed by LDR; the pair forms
  carry the same accounting (see the post-index notes).
* Encoding constraint: same slots as post-index. Singles use the
  9-bit signed byte immediate -- an `ADD` self-update with imm in
  1..255 folds to a positive writeback, a `SUB` self-update with imm
  in 1..256 to a negative one. Pairs use the scaled signed 7-bit
  immediate: a multiple of the 4/8/16-byte transfer size with
  quotient 1..63 (`ADD`) or 1..64 (`SUB`). The pending ADD/SUB is
  admitted up to the largest pair writeback (1008/1024 bytes) and
  the consumer's actual slot is re-checked when the access arrives,
  so `add xn, xn, #304 ; ldp ...` folds while the same bump with a
  single `ldr` correctly does not. The access's offset must be 0 --
  a non-zero offset combined with a base bump has no single
  pre-index expression that preserves both the access address and
  the final base register value.
* Soundness: the ADD/SUB must be a self-update (`Rd == Rn ==` the
  access's `Rn`). Rt == Rn writeback is rejected (UNPREDICTABLE /
  CONSTRAINED UNPREDICTABLE) -- for pairs, either data register --
  except when Rn == 31 (Rn means SP, Rt means XZR; distinct
  registers). A load pair with Rt == Rt2 is CONSTRAINED
  UNPREDICTABLE on its own and is never folded; a store pair with a
  repeated source (`stp xzr, xzr`) is well-defined and folds.
* Cross-check interaction with `check_add_ldr_imm_offset`: when
  Rt == Rn == ADD's Rd, that earlier check fires instead and folds
  to the unsigned-offset form (no writeback) -- but only for `ADD`,
  since the unsigned-offset form has no negative immediate, so a
  `SUB` with Rt == Rn yields no finding at all. When Rt != Rn but
  rn == ADD's Rd, both can fire: this check reports the pre-indexed
  form immediately, and the immediate-offset fold additionally
  reports once its forward scan proves the updated base dead -- the
  writeback is pointless for a dead base, so its no-writeback rewrite
  is strictly better there. The two findings offer alternative
  outcomes, like the CMP-drop/CBZ-fold overlap.
* Side entries: a memory op that is itself the target of a direct
  branch never closes a fold. The rotated-loop idiom -- `while
  (isspace(*p)) p++` compiles to an entry branch that lands on the
  load, past the increment -- is exactly this shape, and the
  pre-indexed rewrite would bump the base on the entering path too.
  Unlike the immediate-offset fold, no liveness argument catches
  this (the rewrite keeps the base live on purpose), so the gate is
  the only defense. It shares the branch-target map described in the
  immediate-offset section (built by armlint_state_set_buffer; off
  without a buffer; blind to indirect branches), and the central
  emission gate covers it as well. A branch onto the ADD/SUB itself
  does not suppress the fold.
* The `ADD` half of a linker-materialized address pair never opens
  the pattern: `ADD Rd, Rd, #imm` immediately preceded by `ADR`/`ADRP`
  with the same `Rd` is the page-relative addressing pair
  (`adrp xn, page ; add xn, xn, #pageoff`), and `#pageoff` is a
  relocation field (ELF `R_AARCH64_ADD_ABS_LO12_NC`, Mach-O
  `ARM64_RELOC_PAGEOFF12`, Go's `R_ADDRARM64`). Relocation types
  exist only for the single load/store scaled imm12 slot (the
  `R_AARCH64_LDST{8,16,32,64}_ABS_LO12_NC` family) -- none targets
  the pre-indexed imm9 or the pair imm7 field -- so no compiler or
  assembler can emit the suggested rewrite; changing the pair
  requires re-linking, not a code rewrite, the same reasoning as the
  ADD/SUB #0 check's ADRP+ADD suppression. This is why toolchains
  that fold `#pageoff` into single loads (Go emits
  `adrp ; ldr xt, [xn, #lo12]` for every aligned global load) still
  emit `adrp ; add ; ldp` for pair loads of 16-byte globals -- the
  three-instruction form is already optimal under the available
  relocations, and flagging it (209 LDP + 12 STP + 1 STR sites in
  go1.26.4's `go` binary, every one an ADRP pair) would demand the
  impossible. `SUB` self-updates are unaffected (no relocation uses
  `SUB`), an intervening instruction between the ADR/ADRP and the
  ADD re-enables the fold (strict adjacency, matching the relocation
  span), and the tracking is private to this check:
  `check_add_sub_zero` owns the shared `adr_recent` flag and has
  already cleared it (the ADD is not an ADR) by the time this check
  runs. `check_add_ldr_imm_offset` deliberately keeps flagging
  ADRP-paired singles: its unsigned-offset rewrite *is* expressible
  with the LDST relocations, so those findings mark real toolchain
  gaps (typically missing alignment metadata on the symbol).

## Appendix: folds rejected for soundness

Patterns that look like they should fold and deliberately do not.
Each entry is a near-miss of an implemented check; the check's own
section describes the sound sibling, this appendix consolidates the
counter-arguments so a reviewer wondering "why doesn't armlint flag
this?" has one place to look.

### Floating-point rounding

* **`fmul` + `fadd`/`fsub` -> `fmadd`/`fmsub`/`fnmadd`/`fnmsub`
  (contraction).** The fused ops round ONCE: `fmadd` computes
  `round(a*b + c)` with the infinitely precise product feeding the
  add. The two-instruction sequence rounds twice --
  `round(round(a*b) + c)` -- and the results differ in the last ulp
  for well-chosen inputs. Compilers only contract under
  `-ffp-contract=fast` (or `#pragma STDC FP_CONTRACT ON`), an
  explicit license to change results that a binary-level linter
  cannot assume. This is the canonical member of the family and the
  reason the [`FMUL` + `FNEG` fold](#fmul--fneg-foldable-to-fnmul)
  spells out why IT is exact: `FNMUL` negates the already-rounded
  product, adding no rounding step.
* **`fneg` of an operand + `fmul` -> `fnmul`.** Negating an operand
  first computes `round(-(a*b))`; `FNMUL` computes `-(round(a*b))`.
  Under round-to-nearest these agree (rounding is symmetric), but
  under the directed modes (`FPCR.RMode` = toward +inf or -inf) they
  differ, and armlint cannot know the dynamic rounding mode. Only
  the result-negating order folds -- see
  [`FMUL` + `FNEG`](#fmul--fneg-foldable-to-fnmul), whose fixture
  pins this sibling as a negative.

### Floating-point value semantics

* **`fcmp` + `fcsel` -> `fmax`/`fmin`.** `FMAX`/`FMIN` have their
  own NaN and signed-zero semantics: a quiet-NaN operand propagates
  (the result is NaN), and `fmax(+0.0, -0.0)` is `+0.0`. The
  compare-and-select computes something else on exactly those
  inputs: `fcmp` with a NaN sets the unordered flags, so
  `fcsel ..., gt` takes the ELSE operand (yielding the NaN's
  partner, not the NaN), and +/-0.0 compare EQUAL, so the select
  picks whichever slot the condition maps to, not canonical +0.0.
  The integer twin has no such trap, which is why
  [`CMP` + `CSEL` -> `SMAX`/`SMIN` (CSSC)](#cssc-synthesis-feature-gated--m-cssc)
  folds and the FP shape never will. (`FMAXNM`/`FMINNM` change the
  NaN rule but not the +/-0.0 one; no variant matches the select.)

### Integer arithmetic

* **`SDIV`-based power-of-two remainder -> `AND`.** For unsigned
  values, `dividend - (dividend / 2^N) * 2^N` is a low-bits mask
  because `UDIV` truncates and truncation IS flooring there. `SDIV`
  truncates toward zero: for a negative dividend the flooring `AND`
  and the truncating remainder disagree (C's `%` yields -1 for
  -1 % 4; the mask yields 3). Only the unsigned idiom folds -- see
  [remainder by power of two](#remainder-by-power-of-two-foldable-to-and).
* **`sub` + swapped `cmp` -> `subs`.** Subtraction does not
  commute: `cmp x2, x1` computes `x2 - x1`, whose NZCV bear no fixed
  relation to `subs x0, x1, x2`. Only the identical-operand compare
  folds for the SUB family; the swap is sound solely for
  [`ADD` + `CMN`](#sub--cmp-of-identical-operands-foldable-to-subs),
  where both spellings compute the identical 65-bit sum.
* **`ADD` + swapped `CMN` with a shifted operand.** The swap
  argument needs plain registers: `Rn + (Rm << s)` is not
  `Rm + (Rn << s)`, so only the LSL #0 shifted-register form swaps.
  The immediate form has no second register and the extended form
  extends Rm only -- neither has a swapped spelling at all.
* **`csinc`/`csinv`/`csneg` with equal operands as an "identity".**
  Only [`CSEL Rd, Rn, Rn`](#csel-same-operand-identity-csel-rd-rn-rn-cond)
  selects the same value on both branches. The rest of the family
  computes `Rn+1`, `~Rn` or `-Rn` on the else path, so the equal-
  operand forms are conditional increment/invert/negate (the CINC /
  CINV / CNEG aliases), not copies.

### Flag-agreement discipline

* **Blessing "harmless" flag readers after a flag-CHANGING
  rewrite.** Whether a later `b.eq` can survive a fold depends on
  which flags the rewrite preserves, not on the reader looking
  benign. The [zero-CMP -> S-variant fold](#addsubandbic--zero-cmp-foldable-to-s-variant)
  keeps N and Z bit-identical but changes C and V (`cmp #0` pins
  C = 1, V = 0), so its scan admits EQ/NE readers and rejects
  everything else; the [CSSC folds](#cssc-synthesis-feature-gated--m-cssc)
  delete the compare outright and set NO flags, so their scan
  rejects every reader, `b.eq` included. Same machinery, different
  flag-agreement proofs -- neither is transferable to the other.

### Architectural rules

* **`LDP` with `Rt1 == Rt2`.** CONSTRAINED UNPREDICTABLE, so
  adjacent same-register LOADS never
  [coalesce](#adjacent-ldrstr-foldable-into-ldpstp); adjacent
  same-register stores do (`STP Rt, Rt` is well-defined -- it simply
  stores the value twice).
* **The `STR` base slot as ZR.** In addressing, register 31 means
  SP, not the zero register: rewriting a base to "ZR" would silently
  re-address the store. The [MOV #0 fold](#mov-0--use-foldable-to-zr)
  substitutes only data slots (`Rt`, ALU operands, select operands),
  never a base.
* **`adr` + `blr` -> `bl`.** A callee legitimately receives values
  in registers -- x8 in particular is the indirect-result (sret)
  pointer -- so the address register cannot be assumed dead at a
  call target the way x16/x17 can across a
  [veneer-shaped `br`](#adr--single-use-of-its-target-foldable-to-the-direct-form).
* **Cross-width load + convert.** `ldr w8 ; scvtf d0, w8`
  (int32 -> double) has no FP-side twin: there is no in-SIMD
  cross-width scalar conversion, so only the width-matched pairs
  fold in the [load + convert check](#load--scvtfucvtf-via-gpr-foldable-to-fp-load--convert).
