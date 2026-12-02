# armlint

armlint examines AArch64 machine code to find suboptimal instruction
sequences. For example, building the constant `0x66666666` as

```asm
movz w0, #0x6666
movk w0, #0x6666, lsl #16
```

is two instructions where one would do, because `0x66666666` is encodable
as an AArch64 logical (bitmask) immediate:

```asm
mov w0, #0x66666666     ; orr w0, wzr, #0x66666666
```

armlint helps compiler writers and assembly authors generate tighter
code, and documents corners of the A64 instruction set.

## Design and limitations

armlint is a peephole analyzer. It decodes each 32-bit A64 instruction
directly from the binary and matches it by mask and value, resolving
aliases (for example `MUL` is `MADD` with a zero accumulator) so that
both spellings of a pattern are caught. It then looks for a short window
of adjacent instructions that a shorter or cheaper encoding can replace.

The overriding rule is soundness: armlint emits a finding only when the
rewrite provably preserves the architectural result. For a tool that
suggests code changes, a false positive is the worst failure, so it errs
toward false negatives -- a missed opportunity is cheaper than a wrong
one. Each check documents the exact conditions under which its rewrite is
equivalent; the constraints below are the ones they share, and
[analyses.md's appendix](analyses.md#appendix-folds-rejected-for-soundness)
collects the near-miss folds that are deliberately never matched (FP
contraction, `fcsel` -> `fmax`, the SDIV remainder, and friends) with
the argument against each.

* **Strict adjacency for matching; bounded lookahead for proof.** The
  instructions of a matched pattern must be consecutive -- an
  unrelated instruction between a producer and its consumer
  suppresses the finding -- and armlint does not reorder code or
  match through intervening instructions. Emission, though, is not
  confined to the pattern window: as the following bullets describe,
  many findings are held back while a bounded forward scan (16
  instructions) walks the fall-through path past the consumer to
  prove a register or the flags dead, so an instruction well after
  the pair can also suppress a finding. The scan only gates emission
  -- it never widens a match, so every reported rewrite still
  replaces only the adjacent instructions shown.
* **Liveness is proved structurally, or by a bounded forward scan.** A
  producer-into-consumer fold fires when the consumer overwrites the
  producer's destination register, proving the intermediate value is
  dead. Folds whose saving is a deleted write with no such overwrite
  defer instead: a bounded forward scan of the fall-through path must
  see the register overwritten before any read or control transfer.
  This is how the address folds admit stores and loads into a fresh
  register -- `add x8, sp, #32 ; str x0, [x8]` folds to
  `str x0, [sp, #0x20]` only once `x8` provably dies -- and how the
  producer folds (shift, funnel, extend, `MUL`/`SMULL`, `NEG`, `MVN`)
  admit consumers that write a register other than the producer's:
  `lsl w8, w1, #3 ; add w9, w2, w8` folds to
  `add w9, w2, w1, lsl #3` under the same proof.
  The single-bit and CSET branch folds additionally prove the folded
  branch's taken edge, by walking from its target or by its landing
  inside that proven-clean span -- a general-purpose register, unlike
  NZCV, is routinely live into a branch target, so no block-locality
  assumption is made for it.
* **MOV-chain folds verify the constant dies.** Folds that absorb a
  materialized constant -- `MUL`/`MNEG`/`UDIV` by a constant, `MOV` +
  `ADD`/`AND`/`ORR`/`EOR`/`CCMP`/`FMOV`, `MOV #0`, the register-offset
  and MOVI-zeroing folds -- report only once the consumer's own
  overwrite or the forward scan proves the constant register dead. The
  consumer rewrite itself stays valid regardless.
* **Flag liveness uses a bounded forward scan.** The branch- and
  flag-folding checks drop a `CMP`/`TST` only after a bounded scan of the
  fall-through path confirms that no later instruction reads N/C/V before
  they are overwritten. Every NZCV reader is recognized -- the integer
  conditionals (`B.cond`, `CSEL`/`CSINC`/..., `CCMP`/`CCMN`, `ADC`/`SBC`)
  and the floating-point ones (`FCSEL`, `FCCMP`/`FCCMPE`) -- and any
  branch off the path whose destination the scan cannot see -- an
  unconditional `B`, or a conditional `CBZ`/`CBNZ`/`TBZ`/`TBNZ` (which do
  not themselves touch NZCV but whose taken target may still observe it)
  -- ends it conservatively. The scan does not follow the folded
  branch's own taken edge, so most of these folds assume N/C/V is dead
  at every branch target. That holds for most compiled code, where the
  flags are defined within a basic block, but not for hand-written
  assembly that deliberately keeps a flag live into a branch target --
  including the stubs a JIT inlines into its output. The folds that
  meet such code prove the taken edge with a second scan starting at
  the target: the compare-and-branch fold (`-m cmpbr`), whose producer
  is a general two-register compare that clang's three-way comparator
  really does read again at the branch target; the `CCMP` chain and
  `CMP`-to-`CMN` folds; the two-branch `CCMP` fold, whose merged exit
  is where the first branch's flags used to land; and the zero-compare
  `CBZ`/`CBNZ` and sign-bit `TBZ`/`TBNZ` folds, since HotSpot's lock
  fast paths return their result to the branch target in the flags. Unlike the fall-through
  scan, the one at the target follows a `B` to its destination and a
  `CBZ`/`CBNZ`/`TBZ`/`TBNZ` down both edges, within fixed bounds.
* **An object's relocated words are not read.** In a relocatable
  object -- an ELF `.o` or kernel module, a Mach-O `MH_OBJECT` -- a
  relocated field is zero or a bare addend until the link: `add x0,
  x0, :lo12:sym` reads as an ADD of `#0`, two ADRPs of different
  symbols as one page 0, a call as a branch to itself. Every word a
  relocation patches is masked as a word outside the function symbols
  is -- skipped, counted, and a barrier no window crosses -- and a
  summary line says how many went:

  ```
  3288 relocated words excluded (13152 of the bytes skipped above): their fields are placeholders until the link
  ```

  In the twelve kernel modules of Fedora 45 and Ubuntu 26.10 the
  placeholders made about three quarters of the 65,094 findings
  (40,884 of them `ADD/SUB #0`, 6,427 ADRPs "already holding" their
  page). The census (`-i`) still counts those words, whose opcodes are
  real.

Findings are *opportunities*, not guaranteed speedups: some -- the pre-
and post-indexed addressing folds -- are code-size and front-end wins
that are backend-neutral. Each check's notes say what its rewrite
actually saves.

## Implemented analyses

Each row links to its full description -- mechanics, soundness, and what
the rewrite saves -- in [analyses.md](analyses.md). Candidate checks
not yet implemented live in [TODO.md](TODO.md).

| Pattern | Rewrite |
| --- | --- |
| [`movz`/`movn` + `movk` (over-long constant)](analyses.md#suboptimal-movzmovk-sequence) | what LLVM's `expandMOVImm` builds it with: bitmask-immediate `mov`, minimal `movz`/`movn` + `movk` chain, `orr` + `movk`, two bitmask immediates, or `movn` + `eor`/`eon` |
| [`lsl`/`lsr`/`asr`/`ror` + `add`/`sub`/`and`/`orr`/`eor`/`cmp`/`cmn`/`tst`](analyses.md#shift-foldable-into-shifted-register-form) | `add Rd, Rn, Rm, <shift> #n` / `cmp Rn, Rm, <shift> #n` |
| [`lsl`/`lsr` + shifted `orr`/`eor`/`add` (funnel/rotate)](analyses.md#funnel-shift-foldable-into-extr-or-ror) | `extr Rd, Rhi, Rlo, #lsb` (or `ror` when both halves match) |
| [`sxtw`/`uxtb`/`sxtb`/`mov w, w` + `add`/`sub`/`cmp`/`cmn`](analyses.md#extend-foldable-into-shiftedextended-register-form) | `add Rd, Rn, Wm, sxtw` / `cmp Rn, Wm, uxtw` |
| [`sxtw`/`sxtb`/`uxth` + `orr`/`eor`/`and` whose `lsl` shifts the extension out](analyses.md#extension-discarded-by-logical-op-shift) | the op reads the source, the extension deleted |
| [`cmp`/`cmn`/`tst` zero-test + `b.eq`/`b.ne` (`b.hi`/`b.ls` after `cmp`)](analyses.md#compare-zero-branch-foldable-into-cbzcbnz) | `cbz`/`cbnz` |
| [`cmp`/`cmn`/`tst` zero-test + `b.lt`/`b.ge`/`b.mi`/`b.pl`](analyses.md#compare-zero-signed-branch-foldable-into-tbztbnz) | `tbnz`/`tbz Rn, #(msb)` |
| [`tst #(1<<k)` + `b.eq`/`b.ne`](analyses.md#tst-single-bit--beqne-foldable-into-tbztbnz) | `tbz`/`tbnz Rn, #k` |
| [`tst #(1<<k)` + `cset`/`csetm`](analyses.md#tst-single-bit--csetcsetm-foldable-into-ubfxsbfx) | `ubfx`/`sbfx Rd, Rn, #k, #1` |
| [single-bit `and`/`ubfx`/`lsr #31` + `cbz`/`cbnz`](analyses.md#single-bit-test--cbzcbnz-foldable-into-tbztbnz) | `tbz`/`tbnz Rs, #k` |
| [`neg` + `cbz`/`cbnz` of the result](analyses.md#neg--cbzcbnz-foldable-to-cbzcbnz-of-the-source) | `cbz`/`cbnz` of the source |
| [`cset` + `cbz`/`cbnz`](analyses.md#cset--cbzcbnz-foldable-into-bcond) | `b.<cond>` / `b.<inverse cond>` |
| [`cset` + `eor #1`](analyses.md#cset--cbzcbnz-foldable-into-bcond) | `cset <inverse cond>` |
| [`cset` + `neg`](analyses.md#cset--cbzcbnz-foldable-into-bcond) | `csetm` |
| [`b.cond` over one `mov`/`mov #0`/`#1`/`#-1`/`add #1`/`neg`/`mvn`](analyses.md#bcond-over-one-instruction-foldable-into-a-conditional-select) | `csel`/`csinc`/`csinv Rd, Rd, Rm\|zr, cond`, or `cinc`/`cneg`/`cinv Rd, Rd, <inverse cond>` |
| [`br x30`](analyses.md#br-x30-foldable-to-ret) | `ret` (engages the return-address predictor) |
| [branch to the next instruction](analyses.md#branch-to-the-next-instruction-is-a-no-op) | delete (both outcomes fall through; `bl` excluded) |
| [`lsl` + `lsr`/`asr`](analyses.md#bitfield-op-via-two-shifts-foldable-into-ubfxsbfx-or-ubfizsbfiz) | `ubfx`/`sbfx`/`ubfiz`/`sbfiz` |
| [`lsr`/`asr` + `and #mask`](analyses.md#shift-and-mask-bitfield-extraction-foldable-into-ubfx) | `ubfx` |
| [`and #mask` + `lsr`](analyses.md#mask-and-shift-bitfield-extraction-foldable-into-ubfx) | `ubfx` |
| [`and #mask`/`uxtb`/`uxth`/`uxtw`/`mov`/`sxtb`/`sxth`/`sxtw` + `lsl` (or `lsr` + `lsl`)](analyses.md#mask-and-shift-left-foldable-into-ubfiz-or-shift-round-trip-into-a-clearing-and) | `ubfiz`/`sbfiz` (or clearing `and`) |
| [zeroing producer + `uxtb`/`uxth`/`uxtw`/`and`/`mov Wd, Wd`, adjacent or not](analyses.md#redundant-zero-extension-after-a-producer-that-already-zeroed-those-bits) | drop the zero-extension |
| [`mov xd, xd`](analyses.md#mov-xd-xd-is-a-literal-no-op) | remove (architectural no-op) |
| [instruction recomputing a value its register or NZCV already holds, across a gap](analyses.md#value-already-in-its-register-local-value-numbering) | delete (an ADR/ADRP of a held page is reported apart: a relink fix) |
| [register write overwritten before any read, across a gap](analyses.md#register-write-overwritten-unread) | delete the write |
| [conditional branch the path to it already decides](analyses.md#conditional-branch-decided-by-known-values) | delete it (never taken) or `b` (always taken) |
| [`csel`/`csinc`/`csinv`/`csneg` whose condition the path decides](analyses.md#conditional-select-decided-by-known-flags) | `mov` of the operand it picks (`add #1`/`mvn`/`neg` of it, or the constant) |
| [ALU operation whose inputs are all known values, or whose result the known bits pin](analyses.md#operation-on-known-values-foldable-to-mov-imm) | `mov Rd, #result`, or delete when Rd already holds it |
| [`and #mask`/`ubfx #0` of a value its known bits already keep inside the mask](analyses.md#andubfx-that-known-bits-make-a-no-op) | delete in place, `mov Rd, Rn` out of place |
| [sign-extending producer + `sxtb`/`sxth`/`sxtw`](analyses.md#redundant-sign-extension-after-a-producer-that-already-replicated-the-sign) | drop the sign-extension |
| [`and`/`uxt*`/`sxt*`/`mov Wd, Wm` + a narrower `and`/`ands`/`tst`/`uxt*`/`sxt*`](analyses.md#andextend-chain-foldable-to-one) | the second reading the first's source, or one `and` of the intersected masks |
| [`and`/`orr`/`eor`/`sub`/`bic`/`orn`/`eon` with `Rs, Rs`](analyses.md#self-op-identities-andorreorsubbicorneon-rd-rs-rs) | `mov` / zero / all-ones |
| [`ldr`+`ldr` / `str`+`str` (consecutive)](analyses.md#adjacent-ldrstr-foldable-into-ldpstp) | `ldp`/`stp` (integer or FP/SIMD, and `ldpsw`); notes where a slot is in flight, since Apple cores do not forward a store to a pair load or a pair store to a load |
| [`str wzr`+`str wzr` (consecutive zero stores)](analyses.md#adjacent-zero-stores-foldable-into-str-xzr) | `str`/`stur xzr` |
| [`stp wzr, wzr` (W-form)](analyses.md#stp-wzr-wzr-foldable-into-str-xzr) | `str`/`stur xzr` |
| [`movi #0` + vector `cmeq`/`cmge`/`cmgt` (or FP `fcm*`)](analyses.md#zeroing-movi-then-vector-compare-foldable-to-compare-with-zero) | `cmeq`/`cmge`/`cmgt`/`cmle`/`cmlt Vd, X, #0` (drop the `movi`) |
| [`and` + `and`/`ubfiz` + `orr` (clear/isolate/merge)](analyses.md#bfxil-and-bfi-bitfield-insert-synthesis) | `bfxil`/`bfi` |
| [`and #lowmask` + `orr Rm, lsl #k` (or high mask + `lsr`; field reaches the top)](analyses.md#bfi-and-bfxil-synthesis-from-and--shifted-orr) | `bfi`/`bfxil` |
| [`csel Rd, Rn, Rn, cond`](analyses.md#csel-same-operand-identity-csel-rd-rn-rn-cond) | `mov Rd, Rn` |
| [`fcsel Vd, Vn, Vn, cond`](analyses.md#fcsel-same-operand-identity-fcsel-vd-vn-vn-cond) | `fmov Vd, Vn` |
| [`add`/`sub Rd, Rn, #0`](analyses.md#addsub-0-is-redundant) | `mov Rd, Rn`, or remove |
| [`add`/`sub #a` + `add`/`sub #b` (same register)](analyses.md#addsub-immediate-chain-foldable-to-one) | one `add`/`sub` carrying the sum (or `mov`) |
| [`adds`/`subs`/`ands` + `cmp #0` + `b.eq`/`b.ne`](analyses.md#redundant-zero-cmptst-after-a-flag-setting-alu) | drop the redundant `cmp`/`tst` |
| [`add`/`sub`/`and`/`bic` + `cmp #0` + `b.eq`/`b.ne`](analyses.md#addsubandbic--zero-cmp-foldable-to-s-variant) | `adds`/`subs`/`ands`/`bics` (drop the `cmp`/`tst`) |
| [`sub` + `cmp` / `add` + `cmn` of the same operands (either order)](analyses.md#sub--cmp-of-identical-operands-foldable-to-subs) | `subs`/`adds` (flag-exact; drop the compare) |
| [`subs`/`adds` + `cmp`/`cmn` of its own operands](analyses.md#subsadds--cmpcmn-of-identical-operands-redundant-compare) | drop the compare (flags already set) |
| [`cmp`/`cmn`/`tst`/`ccmp` whose flags are overwritten unread](analyses.md#compare-whose-flags-are-overwritten-unread) | delete (the compare writes no register) |
| [`cmp #0` + `cset`/`csetm` of `lt`/`mi`](analyses.md#compare-zero-sign-csetcsetm-foldable-into-lsrasr) | `lsr`/`asr Rd, Rn, #(msb)` (the sign bit; drop the compare) |
| [`mov #2^N` + `mul`](analyses.md#mul-by-constant-foldable-to-shiftadd) | `lsl`, or `add Rd, Ra, Ra, lsl #N` |
| [`mov #C` + `mneg`](analyses.md#mneg-by-constant-foldable-to-negsub) | `neg`, or shifted `neg`/`sub` |
| [`mov #2^N` + `madd`/`msub`](analyses.md#mov--maddmsub-foldable-to-shifted-addsub) | `add`/`sub Rd, Ra, Rn, lsl #N` |
| [`mov #2^N` + `udiv`](analyses.md#udiv-by-constant-foldable-to-shift) | `lsr` |
| [`mov #2^N` + `udiv` + `msub` (remainder)](analyses.md#remainder-by-power-of-two-foldable-to-and) | `and Rd, Rn, #(2^N-1)` |
| [`mov #C` + `add`/`sub`](analyses.md#mov--addsub-foldable-to-immediate-form) | `add`/`sub Rd, Rn, #C` (sign-crossed `add`↔`sub`, `cmp`↔`cmn` for `#-C`) |
| [`movz`/`movn` + `movk` of a constant below 2^24 + `add`/`sub`](analyses.md#mov--addsub-foldable-to-two-immediate-addsubs) | `add`/`sub Rd, Rn, #hi, lsl #12` + `add`/`sub Rd, Rd, #lo` (`add`↔`sub` for a negative constant) |
| [`mov #C` + `and`/`orr`/`eor`/`ands` or `bic`/`orn`/`eon`/`bics`](analyses.md#mov--andorreorands-or-bicorneonbics-foldable-to-bitmask-immediate) | `and`/`orr`/`eor`/`ands Rd, Rn, #C` (`#~C` for the inverting forms) |
| [the same with C two logical immediates](analyses.md#mov--andorreorands-or-bicorneonbics-foldable-to-two-logical-immediates) | `and Rd, Rn, #A` + `and Rd, Rd, #B` (`orr`/`eor` of two disjoint runs) |
| [`mov #INT_MIN` or `#INT_MAX` + `cmp` + `b.eq`/`b.ne`](analyses.md#mov--cmp--beqne-against-int_minint_max-foldable-to-bvsbvc) | `cmp xzr, Xn` or `cmn Xn, #1` + `b.vs`/`b.vc` |
| [`mov #C` + `ccmp`/`ccmn`](analyses.md#mov--ccmpccmn-foldable-to-immediate-form) | `ccmp`/`ccmn Rn, #C, #nzcv, cond` (sign-crossed for `#-C`) |
| [`cmp`/`cmn` + `ccmp`/`ccmn` on one register + `b.cond`/`csel`, one compare deciding it](analyses.md#cmp--ccmp-chain-decidable-by-one-compare) | that `cmp`/`cmn` (or `cbz`/`cbnz`) with the reader's condition adjusted |
| [`b.cond` + `cmp`/`cmn` + `b.cond`, sharing a target or the first skipping the pair](analyses.md#bcond--cmp--bcond-foldable-into-ccmp--bcond) | `ccmp`/`ccmn Rn, op, #nzcv, <inverse cond>` in the first branch's slot (one instruction and one branch fewer per link) |
| [`mov #(2^32-k)` + `cmp Xn` of a zero-extended value, read only through Z and C](analyses.md#mov--cmp-of-a-32-bit-value-against-232-k-foldable-to-w-form-cmn) | `cmn Wn, #k` |
| [`mov #1` + `csel`](analyses.md#mov-1--csel-foldable-to-csinccset) | `csinc Rd, Rn, wzr, cc` (`cset` when the other operand is ZR) |
| [`mov #-1` + `csel`](analyses.md#mov-1--csel-foldable-to-csinccset) | `csinv Rd, Rn, wzr, cc` (`csetm` when the other operand is ZR) |
| [`mov #C` + `lsl`/`lsr`/`asr`/`ror` (register amount)](analyses.md#mov--variable-shift-foldable-to-immediate-shift) | immediate-form shift, amount `C mod 32`/`64` |
| [`mov #bits`/`#C` + `fmov`/`scvtf`/`ucvtf` from GPR](analyses.md#mov--fmovscvtfucvtf-foldable-to-fmov-immediate) | `fmov Sd`/`Dd, #imm` |
| [`fmov`/`scvtf`/`dup` of `wzr`/`xzr` (or `mov #0` + transfer)](analyses.md#fpvector-zeroing-via-gpr-foldable-to-movi) | `movi dN, #0` / `movi vN.T, #0` |
| [`sxtw`/`mov w, w` + `scvtf`/`ucvtf Xn`](analyses.md#widening-extend--scvtfucvtf-foldable-to-w-form-conversion) | `scvtf`/`ucvtf` of `Wn` |
| [`ldr w8` + `scvtf`/`ucvtf` from GPR](analyses.md#load--scvtfucvtf-via-gpr-foldable-to-fp-load--convert) | `ldr s0` + FP-side convert (no cross-file transfer) |
| [`ldr`/`ldrsw` (literal) of an encodable constant](analyses.md#ldr-literal-foldable-to-movfmov-immediate) | `mov #imm` / `fmov #imm8` / `movi`+`mvni` for Q (no memory access) |
| [`adr` + `ldr [x8]`/`br x16`](analyses.md#adr--single-use-of-its-target-foldable-to-the-direct-form) | `ldr Rt, <literal>` / `b L` |
| [`umov Wd, Vn.s[0]` / `Xd, Vn.d[0]`](analyses.md#umov-of-lane-0-foldable-to-fmov) | `fmov Wd, Sn` / `Xd, Dn` (cheaper port; `.h[0]` under `-m fp16`) |
| [`and Xd, Xn, #0xffffffff` / `ubfx Xd, Xn, #0, #32`](analyses.md#low-32-zero-extension-foldable-to-mov-wd-wn) | `mov Wd, Wn` (a rename on Neoverse rather than an ALU op) |
| [`cmp` + `csel` (max/min shape)](analyses.md#cssc-synthesis-feature-gated--m-cssc) | `smax`/`smin`/`umax`/`umin` (`-m cssc`) |
| [`cmp #0` + `cneg`](analyses.md#cssc-synthesis-feature-gated--m-cssc) | `abs` (`-m cssc`) |
| [`rbit` + `clz`](analyses.md#cssc-synthesis-feature-gated--m-cssc) | `ctz` (`-m cssc`) |
| [NEON popcount round trip](analyses.md#cssc-synthesis-feature-gated--m-cssc) | `cnt Xd, Xn` (`-m cssc`) |
| [`cmp` + `b.<cond>`](analyses.md#compare-and-branch-synthesis-feature-gated--m-cmpbr) | `cb<cond> Rn, Rm`/`#imm, label` (`-m cmpbr`) |
| [`eor` + `eor` (16B vectors)](analyses.md#three-operand-sha3-logic-synthesis-feature-gated--m-sha3) | `eor3 Vd, Vn, Vm, Va` (`-m sha3`) |
| [`bic` + `eor` (16B vectors)](analyses.md#three-operand-sha3-logic-synthesis-feature-gated--m-sha3) | `bcax Vd, Vn, Vm, Va` (`-m sha3`) |
| [`autiasp`/`autibsp` + `ret`](analyses.md#split-pointer-authentication-return-foldable-into-retaaretab-feature-gated--m-pauth) | `retaa`/`retab` (`-m pauth`; auto-armed on arm64e) |
| [unsigned LR spill; raw `br`/`blr`; zero-discriminator `braaz`/`blraaz`](analyses.md#pac-hygiene-audit--a-pac-auto-armed-on-arm64e) | audit-only review items (`-a pac`; auto-armed on arm64e) |
| [`mov` chain + `cmp`/`tst`/`ccmp`/`ldr` whose immediate form the value misses](analyses.md#immediate-misfit-audit--a-imm) | audit-only review items, tallied by value, the constants within one step of an immediate first (`-a imm`) |
| [`mov` chain + `cmp`/`tst`/`ccmp`/`ldr` whose immediate form the value fits, the register not proven dead](analyses.md#constant-audit--a-const) | audit-only review items, every site tallied by value (`-a const`) |
| [`ldxr`/`stxr` fetch-op retry loop](analyses.md#exclusive-monitor-retry-loop-foldable-into-an-lse-atomic-feature-gated--m-lse) | `ldadd`/`ldset`/`ldeor`/`ldclr` (+ `mvn`/`neg`/`mov` pre-op) (`-m lse`) |
| [`ldxr`/`stxr` exchange retry loop](analyses.md#exclusive-monitor-retry-loop-foldable-into-an-lse-atomic-feature-gated--m-lse) | `swp` (`-m lse`) |
| [`ldxr` + `cmp` + `b.ne` + `stxr` CAS retry loop](analyses.md#exclusive-monitor-retry-loop-foldable-into-an-lse-atomic-feature-gated--m-lse) | `mov` + `cas` + `cmp` (`-m lse`) |
| [`mov #C` + `orr Xd, x28, Xc` (V8 cage base)](analyses.md#mov--cage-base-orr-foldable-to-add-immediate-feature-gated--m-v8) | `add Xd, x28, #C` (`-m v8`) |
| [`fmul` + in-place `fneg`](analyses.md#fmul--fneg-foldable-to-fnmul) | `fnmul` (bit-exact in every rounding mode) |
| [`mov #0` + `str`/`add`/`and`/`csel`/`ccmp` use](analyses.md#mov-0--use-foldable-to-zr) | use `wzr`/`xzr` |
| [`mov #0` + `mov` copy, the zero still live](analyses.md#mov-0--use-foldable-to-zr) | copy from `xzr` |
| [`mov #C` + `ldr`/`str [xn, xc]`](analyses.md#mov--register-offset-ldrstr-foldable-to-immediate-offset) | `ldr`/`str [xn, #C]` (or `ldur`/`stur`) |
| [`mul` + `add`/`sub`](analyses.md#mul--addsub-foldable-to-maddmsub) | `madd`/`msub` (or `mneg`) |
| [`sxtw`/`uxtw` + 64-bit `mul`/`madd`/`msub` of 32-bit values](analyses.md#sxtwuxtw--mul-foldable-to-smullumull) | `smull`/`umull`/`smaddl`/`smsubl` (and `u` forms), the extension deleted |
| [`smull`/`umull` + `add`/`sub`](analyses.md#smullumull--addsub-foldable-to-smaddlumaddl) | `smaddl`/`umaddl`/`smsubl`/`umsubl` |
| [`neg` + `add`/`sub`](analyses.md#neg--addsub-foldable-to-subadd) | `sub`/`add` |
| [`neg` + `csel`](analyses.md#neg--addsub-foldable-to-subadd) | `csneg` (inverted cond for the then slot) |
| [`mvn` + `csel`](analyses.md#mvn--andorreor-foldable-to-bicorneon) | `csinv` (inverted cond for the then slot) |
| [`add #1` + `csel`](analyses.md#add-1--csel-foldable-to-csinc) | `csinc` (inverted cond for the then slot) |
| [`mvn` + `and`/`orr`/`eor`/`ands`](analyses.md#mvn--andorreor-foldable-to-bicorneon) | `bic`/`orn`/`eon`/`bics` |
| [`add` (shifted or `uxtw`/`sxtw`) + `ldr`/`str [xt]`](analyses.md#add--ldr-foldable-to-register-offset-ldr) | `ldr`/`str [xn, xm{, lsl #s}]` (or `wm, uxtw`/`sxtw {#s}`) |
| [`sxtw` + `ldr`/`str [xn, xt]`](analyses.md#sxtw--register-offset-ldr-foldable-into-the-load) | `ldr`/`str [xn, ws, sxtw {#s}]` |
| [`mov wt, ws`/`ubfx xt, xs, #0, #32` + `ldr`/`str [xn, xt]`](analyses.md#zero-extend--register-offset-ldr-foldable-into-the-load) | `ldr`/`str [xn, ws, uxtw {#s}]` |
| [`lsl`/`ubfiz`/`sbfiz` + `ldr`/`str [xn, xt]`](analyses.md#index-shift--register-offset-ldr-foldable-into-the-load) | `ldr`/`str [xn, xs, lsl #s]` (or `ws, uxtw`/`sxtw #s`) |
| [`lsl`/`ubfiz`/`sbfiz` + `add #imm` + `ldr`/`str [xn, xt]`](analyses.md#index-shift--add--register-offset-ldrstr-foldable-to-scaled-register-offset) | `add xt, xn, #imm` + `ldr`/`str [xt, xs, lsl #s]` (or `ws, uxtw`/`sxtw #s`) |
| [`ldrb`/`ldrh`/`ldr` (or `ldrsb`/`ldrsh Wt`) + `sxtb`/`sxth`/`sxtw`](analyses.md#load--sign-extend-foldable-to-ldrsbldrshldrsw) | `ldrsb`/`ldrsh`/`ldrsw` (`Xt` for the re-widened sign loads) |
| [`ldr [sp, #a]` + `and`/`ubfx`/`lsr`/`asr`/extend keeping one aligned byte, halfword or word](analyses.md#load--field-extract-foldable-to-narrower-load) | `ldrb`/`ldrh`/`ldr w` (or `ldrsb`/`ldrsh`/`ldrsw`) at the field's offset |
| [`mov` copy + `cbz`/`cbnz`/`tbz`/`tbnz` or `str` of the copy](analyses.md#register-copy--cbztbz-foldable-to-a-branch-on-the-source) | the branch on, or store of, the copy's source |
| [`ldr w`/`x` + `fmov s`/`d` of the loaded register](analyses.md#ldr--fmov-foldable-to-fp-load) | `ldr s`/`d` from the same address |
| [`fmov w`/`x` from FP (or lane 0 moved out) + `str` of it](analyses.md#fmov--str-foldable-to-fp-store) | `str b`/`h`/`s`/`d` of the FP register |
| [`ldr` + `mov` copy of the loaded register](analyses.md#ldr--mov-of-the-loaded-value-foldable-into-the-load) | `ldr` straight into the copy's destination |
| [`add #a` + `ldr`/`str [xt]` (incl. `mov xt, sp`)](analyses.md#add--ldr-foldable-to-immediate-offset-ldr) | `ldr`/`str [xn, #a]` / `ldr [sp]` |
| [`ldr`/`ldp [xn]` + `add`/`sub xn`](analyses.md#ldrstr-or-ldpstp--addsub-foldable-to-post-indexed-form) | `ldr [xn], #±imm` / `ldp [sp], #imm` (post-index) |
| [`add`/`sub xn` + `ldr`/`stp [xn]`](analyses.md#addsub--ldrstr-or-ldpstp-foldable-to-pre-indexed-form) | `ldr [xn, #±imm]!` / `stp [sp, #-imm]!` (pre-index) |

## Compilation

armlint depends on [Capstone](https://www.capstone-engine.org/) and uses
`pkg-config` to locate it. On macOS:

```sh
brew install capstone
```

On Debian/Ubuntu:

```sh
apt install libcapstone-dev pkg-config
```

Build:

```sh
git clone https://github.com/gaul/armlint.git armlint
cd armlint
make all
```

Two test suites are available. `make test` runs the unit tests against
fabricated byte sequences, exercising the check registry directly.
`make integration-test` runs the snapshot suite under `fixtures/`:
each `.s` is assembled with `clang -arch arm64` and `armlint`'s
output is diffed against a checked-in `.expected` file. The
integration suite covers the Mach-O parser and the report formatting,
which the unit tests bypass. It needs a clang that can assemble
AArch64 and fails without one rather than reporting a pass it did not
earn; off an arm64 host it names the target explicitly, so an x86-64
Linux box runs the suite too. After an intentional output change,
regenerate the
snapshots with `make integration-test-regen` and review the diff
before committing.

On an AArch64 host, `make rwfuzz-test` runs armlint's advice:
`tools/rwfuzz` (see [Mining tools](#mining-tools)) applies every
finding's rewrite to random programs and runs original and rewrite
natively, in each of its modes. It fails on a difference, on a rewrite
it cannot apply, on a control arm that never saw a refused rewrite
change a result, or when `all` runs fewer finding kinds than
`RWFUZZ_MIN_KINDS` (150). `RWFUZZ_PROGRAMS` (20000) and `RWFUZZ_SEED`
size and vary the run (`RWFUZZ_MODE_PROGRAMS` sizes the modes besides
`all`, a tenth of it by default), and `RWFUZZ_JOBS` (1) spreads it
over worker processes without changing what it prints. CI runs it with
a worker per CPU: on every PR with the default seed, under gcc's
assembler and clang's on Linux, and on pushes to master, weekly and on
demand with the run's id as the seed and millions of programs.

Setting `ARMLINT_LIVENESS_SWEEP=1` extends the unit tests' liveness
cross-checks against Capstone to the entire 2^32 encoding space --
minutes of single-threaded CPU time, so CI runs it on pushes rather
than PRs. Both classifiers are covered off one decode per word: the
NZCV one (`classify_liveness`) and the register one
(`classify_reg_liveness`), whose property is that a register Capstone
reports as read must never be classified as dead or as no-effect.
Three Capstone over-reports are documented and skipped; everything
else is a defect on one side or the other, and the register half found
four on its first run. `ARMLINT_LIVENESS_SWEEP_THREADS` divides the
sweep across that many worker threads:

```sh
ARMLINT_LIVENESS_SWEEP=1 ARMLINT_LIVENESS_SWEEP_THREADS="$(sysctl -n hw.ncpu)" \
    make test
```

(`nproc` on Linux.)

### Testing against Capstone 6

Capstone 6 (in alpha as of 2026) rewrote the AArch64 module from
LLVM. armlint compiles against it unchanged via Capstone's
compatibility header, and CI tracks the 6.0.0-Alpha11 tag. Before
Alpha11 it tracked a commit instead: Alpha10 still leaves
`insn->alias_id` stale on non-alias instructions (the sweep's oracle
then reports a phantom `x30` read after every `ret`) and still
mis-reports the SYSL and integer-STLUR operands, and Alpha11 is the
first tag with all three fixed. To reproduce locally:

```sh
git clone --depth 1 --branch 6.0.0-Alpha11 \
    https://github.com/capstone-engine/capstone.git capstone6
cmake -B capstone6/build -S capstone6 -DCMAKE_BUILD_TYPE=Release
cmake --build capstone6/build -j8
make clean   # never mix objects built against different Capstone ABIs
make CAPSTONE_CFLAGS="-I$PWD/capstone6/include -DCAPSTONE_AARCH64_COMPAT_HEADER" \
     CAPSTONE_LIBS="$PWD/capstone6/build/libcapstone.a" all
```

The overrides must be `make` arguments (not environment variables) to
beat the Makefile's `pkg-config` defaults. The unit tests and the
`ARMLINT_LIVENESS_SWEEP=1` sweep pass under both major versions, and
running the sweep under **both** is the point rather than a
formality: the two model AArch64 register access differently, so each
version corroborates cases the other cannot. Capstone 6's model is the
sharper oracle -- it is what caught armlint treating a FEAT_MOPS main
stage as a kill of its own source pointer -- while 5.x is what armlint
ships against and so is what its corrections are written for;
`make integration-test` is expected to show cosmetic snapshot diffs
under v6 -- 22 of the 100 under Alpha11, which prints shift immediates
in decimal and drops `#` on PC-relative operands (branch targets,
`adr`, `ldr` literals), with every finding identical -- so the
fixtures remain pinned to Capstone 5.x rendering until v6 stabilizes.

## Usage

armlint is intended to be part of compiler test suites which should
`#include "armlint.h"` and link `libarmlint.a`. Disassemble the
just-emitted machine code with `check_instructions`; its return value is
the number of opportunities found, which a test can assert is zero:

```c
#include "armlint.h"   // also includes <capstone/capstone.h>

// code/code_len: the AArch64 bytes to check (e.g. a function the
// compiler just emitted); base_addr is the address they load at.
// Returns the opportunity count (0 == clean), or -1 on a decode error.
int lint(const uint8_t *code, size_t code_len, uint64_t base_addr)
{
    csh handle;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle) != CS_ERR_OK) {
        return -1;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    armlint_summary *summary = armlint_summary_create();
    int findings = check_instructions(
        handle, code, code_len, base_addr, /*verbose=*/true, summary,
        /*features=*/0,    // or ARMLINT_FEATURE_CSSC etc.
        /*symbols=*/NULL, /*nsymbols=*/0,    // see armlint_symbol
        /*on_finding=*/NULL, /*ctx=*/NULL);  // see armlint_finding_fn
    armlint_summary_print(summary);   // optional by-type tally

    armlint_summary_destroy(summary);
    cs_close(&handle);
    return findings;
}
```

The `summary` is optional -- pass `NULL` to skip the by-type tally --
and `verbose` controls whether each opportunity is printed as it is
found. `armlint_summary_skipped` reports how many bytes the scan
stepped over without linting (words this Capstone build cannot
decode, and V8 constant pools under `-m v8`), so incomplete coverage
of a data-laden section is not mistaken for a clean scan.

The optional `on_finding` callback is called once per opportunity,
with `ctx` as its first argument, the finding itself (its name, the
rewrite in `detail`, the same rewrite as `edits` -- which words of the
window become which instruction and which are deleted, for a consumer
that applies it -- and the instructions it spans in `lines`), the
absolute address of its first instruction (`base_addr` plus the
finding's offset), and a pointer to that instruction's bytes inside
the scanned buffer -- `insn_count * 4` of them, the window the
finding names. Where the summary answers "how many of each kind", the
callback answers "which instructions, at what address" -- the form
needed to join findings against anything else keyed by address, such
as an execution profile that weights each opportunity by how often
the code it names actually runs. It is independent of both `summary`
and `verbose`, so a consumer wanting only the per-finding stream
passes `NULL` for the summary and `false` for verbose.
`armlint_symbol_lookup` gives such a consumer the containing function
as data, by the rules the `-v` annotation prints it. The driver's
`--json` mode is built on both.

armlint can also read arbitrary AArch64 binaries (ELF, thin
Mach-O, or universal/fat Mach-O) directly:

```sh
./armlint /path/to/aarch64/binary
./armlint /bin/ls
./armlint -m cssc /bin/ls   # also suggest CSSC instructions
./armlint -m v8 jit.elf     # a V8 JIT dump from tools/v8dump2elf.py
                            # or a perf jitdump from tools/perfjit2elf.py
./armlint -s all /bin/bash  # every ARM64 slice of a universal binary
./armlint -A libfoo.so      # every byte, not only the function symbols' ranges
./armlint -f _main /bin/foo # lint just the one function
./armlint -b libfoo.so      # also verify the BTI landing pads (ELF)
./armlint -d /bin/ls        # also report functions that copy one another
./armlint -c /bin/ls        # also report the constants MOVZ/MOVK chains build
./armlint -a imm /bin/ls    # also audit the constants that miss an immediate
./armlint -a const jit.elf  # also audit the constants materialized needlessly
./armlint --json /bin/ls    # the findings as a JSON document keyed by address
```

Every option has a long name and a one-letter alias, and `armlint
--help` prints the table. The letters shared with x86lint (`-v`, `-A`,
`-f`, `-i`, `-c`, `-m`, `-a` and `--json`) mean the same thing in both
tools, and so do their long names. A value follows its option as the
next argument or joined with `=` (`--function=_main`).

| option | effect |
| --- | --- |
| `-v`, `--verbose` | print each finding with its one-line summary |
| `-A`, `--all-bytes` | scan every byte, not only the sized functions |
| `-f FUNC`, `--function FUNC` | scan only the function named FUNC |
| `-b`, `--bti` | also verify the BTI landing pads (ELF) |
| `-i`, `--isa` | an ISA census in place of the lint scan |
| `-d`, `--duplicates` | also report the functions that copy one another |
| `-c`, `--constants` | also report the constants MOVZ/MOVK chains build |
| `--json` | the findings as a JSON document on stdout |
| `-m FEATURE`, `--assume FEATURE` | the target has FEATURE: `cssc`, `lrcpc2`, `pauth`, `lse`, `cmpbr`, `sha3` or `fp16`; `v8` and `spidermonkey` name a JIT dump; `aapcs64` says calls and returns follow the standard |
| `-a AUDIT`, `--enable AUDIT` | also run the `pac`, `imm` or `const` audit |
| `-s SLICE`, `--slice SLICE` | the slice of a universal binary: `all`, INDEX or NAME |
| `-L DIR`, `--library-path DIR` | with `-b`, find the libraries it loads in DIR (repeatable) and report their BTI and GCS markers |
| `-h`, `--help` | print this table |

The sections below name each mode by its letter, which is how the
examples spell it.

A universal binary can carry more than one ARM64 slice. macOS 27's
`/bin/bash`, `/usr/bin/ssh` and `/usr/lib/dyld` each hold an `arm64e`
and an `arm64e.x1` slice, two compilations of the same program, so
armlint scans one slice by default -- the lowest variant, `arm64`
before `arm64e` before `arm64e.x1` -- and names the slices it skipped
on stderr. `-s all` (`--slice all`) scans every ARM64 slice and adds
up their findings; `-s NAME` (`-s arm64e.x1`) or `-s INDEX` (the
slice's position in the fat header, as `otool -f` numbers it) picks
one. `arm64e.x1` code signs and authenticates return addresses with
FEAT_PAuth_LR (`pacibsppc`, `retabsppc`), which Capstone 5 does not
decode: a scan of that slice skips those words as data, and the PAC
audit and `-m pauth` do not arm themselves there.

When an ELF binary kept its symbol table (`.symtab`), the scan is
restricted to the byte ranges of its function symbols: executable
sections routinely interleave non-code that *decodes* cleanly --
literal pools, jump tables, alignment islands -- which a linear
sweep would otherwise lint as code (four copies of SHA-1's round
constant in libcrypto's literal pools once made six of ten "dead
write" findings). Excluded bytes are tallied into the skipped count
and a summary line reports the restriction; pass `-A` to scan every
byte anyway. The dynamic symbol table is never used for this -- it
survives stripping but lists only exports, and scanning just those
would silently miss almost all code -- so a stripped binary scans
whole sections exactly as before, as does one whose table kept its
symbols but dropped their types. An unsized assembly label extends
to the next function's start, keeping coverage conservative. The
restriction is ELF-only: Mach-O's `nlist` records no symbol sizes,
so there is nothing to place a function's end by. The `-i` census is
a description of the file rather than a per-function report and is
never restricted.

Pass `-f NAME` to restrict the scan to the one function named NAME
-- "lint just this function". Every site spelling NAME is scanned (a
versioned export has several, and `-s all` adds up the slices'), the
count line reflects only their instructions, and the summary says
what was scanned: `scan restricted to function 'NAME': 1 site, 4012
bytes`. A name matching nowhere is a tool failure (exit 2) rather
than a clean scan of nothing. The function's extent is its recorded
size where the container records one (ELF `st_size`), and otherwise
reaches to the next symbol or function start, the way the `-v`
annotation, the census and `-d` already delimit a function -- so
`-f` works on Mach-O, whose `nlist` has no sizes, and on a stripped
ELF library's exports, since the dynamic symbol table is the one
consulted when `.symtab` is gone. `-f` combines with `-i` for a
per-function census, which turns "this binary dispatches on the CPU"
into "and here is what each target actually uses", one command per
variant; it is mutually exclusive with `-A`.

Linker-synthesized import glue is excluded from both the scan and
the census: Mach-O `__stubs`, `__stub_helper`, and `__objc_stubs`,
and ELF `.plt`, `.iplt`, and the `.plt.*` variants. Their shape is
the dynamic-linking ABI's business, not the compiler's -- the
classic lazy-binding `__stub_helper` alone would otherwise
contribute one spurious "LDR literal foldable" finding per imported
symbol (each fixed entry LDRs its lazy-bind-info offset into `w16`
from an inline literal), a couple of hundred lines of noise on a
typical `minos < 12` Mach-O binary.

`-m <feature>` (`--assume <feature>`) enables checks whose rewrites
use ISA-extension instructions the target must support: `cssc`
(Armv8.9/9.4 Common Short Sequence Compression:
`smax`/`smin`/`umax`/`umin`, `abs`, `ctz`), `lrcpc2` (Armv8.4 unscaled
store-release: `stlur`), `pauth` (Armv8.3 pointer authentication:
`retaa`/`retab`), `lse` (Armv8.1 atomics:
`ldadd`/`ldset`/`ldeor`/`ldclr`/`swp`), `cmpbr` (Armv9.6
compare-and-branch: `cbgt`/`cbeq`/...), `sha3` (Armv8.2 three-operand
vector logic: `eor3`, `bcax`), and `fp16` (FEAT_FP16 half-precision
transfers: `fmov Wd, Hn`). `pauth` arms automatically on arm64e
slices, whose ABI mandates FEAT_PAuth (the same auto-arm as the PAC
audit); the rest stay opt-in. `cssc`, `sha3` and `fp16` name
extensions that are never mandatory at any architecture version, so
those three assert a specific target rather than a version floor.

`-m v8` is V8 the JavaScript engine, not an architecture version. It
names an input rather than a target: a V8 JIT dump, the output of
`tools/v8dump2elf.py` for a pointer-compressed build, and asserts the
two facts about that stream that its checks need -- x28 is the
4GB-aligned pointer-compression cage base, and every
`ldr xzr, (literal)` word opens a constant pool the scans step over.
Both are knowledge about the scanned code rather than the hardware
and unsound for arbitrary binaries, so the mode stays opt-in.

`-m spidermonkey` likewise names an input: a SpiderMonkey JIT dump,
the output of `tools/smdump2elf.py` from the engine's
`JS_ARMLINT_DISASM` hook. That hook runs when the code is linked,
before Ion patches its inline-cache pointers over the all-ones
placeholders each site loads from the constant pool, so the dump
shows `ldr x16, <literal -1>` where the running code loads a real
pointer. The mode keeps the literal-load fold from reporting those as
`mov x16, #-1`; nothing else changes.

`-m aapcs64` asserts that the scanned code follows the AArch64
procedure call standard at every call and return. A fold that deletes
the instruction producing a temporary must prove the register dead,
and by default a call or a return ends that proof unproven: the
callee, or the caller, might read it. The standard says which
registers they may: x9-x15 and x16/x17 carry nothing across a call in
either direction, and x8 carries the indirect-result pointer in and
nothing out. Under the flag the proof succeeds for x9-x17 at a
`bl`/`blr` and for x8-x17 at a `ret`:

```
mov  w9, #5
add  w0, w1, w9      ; -> add w0, w1, #5, reported only with -m aapcs64
bl   callee
```

The findings it adds are true if the code keeps the standard, where
every other finding is unconditional, so it stays opt-in. It is wrong
for Go (arguments and results in x0-x15), for JIT code (refused with
`-m v8` and `-m spidermonkey`), and for assembly with a private
convention, such as Windows' `__chkstk` (x15) or the Linux kernel's
ftrace call sites (x9). librustc_driver gains 7,565 findings under it
(6.7%), Firefox's libxul 4,738, clang 2,406.

`-a <audit>` (`--enable <audit>`) enables opt-in informational checks
whose findings are review items rather than missed folds; `pac` audits
the binary against the arm64e-style full pointer-authentication
contract (return addresses spilled unsigned, unauthenticated
`br`/`blr`, and zero-discriminator `braaz`/`blraaz` -- authenticated,
but against a modifier of zero, so any same-key zero-discriminator
pointer in the process substitutes). Audit findings are review items
on a ladder: the raw-`br` check recognizes and auto-dismisses the
clang jump-table idiom, so what remains is BLRs, linker veneers, and
genuinely unclassified branches; the zero-discriminator rung marks
where the C-ABI IA+0 signing floor could upgrade to `__ptrauth`-style
diversified `braa`/`blraa`. The PAC audit arms automatically on arm64e
slices (whose ABI already assumes full signing), so macOS system
binaries surface their worklist with no flag; a plain arm64 slice
never opted in, so it stays silent unless you pass `-a pac`
explicitly. `imm` audits every materialized constant against its
consumer's immediate encoding and tallies the misses by value, so the
constants worth renumbering surface; see [Immediate-misfit audit
(`-a imm`)](#immediate-misfit-audit--a-imm---enable-imm) below. `const`
is its twin for the constants that encode: every materialized constant
whose consumer could have taken it as an immediate, counted whether or
not the constant's register dies and tallied by value, so a compiler
that materializes what it could have encoded surfaces as its constants;
see [Constant audit (`-a const`)](#constant-audit--a-const---enable-const).

By default armlint prints only a summary: the opportunities grouped by
type and sorted by prevalence, so it is clear which to look at first,
followed by a total and the number of instructions scanned. A large
binary can have hundreds of thousands of opportunities, so the
per-opportunity detail is suppressed unless requested:

```console
$ ./armlint /bin/ls
Optimization opportunities by type:
      38  ADD + LDR foldable to immediate-offset LDR
       2  AUTIASP/AUTIBSP + RET foldable to RETAA/RETAB (PAuth)
       2  CBZ/CBNZ of a live single-bit test foldable to TBZ/TBNZ

42 optimization opportunities in 4153 instructions
```

When the binary carries function boundaries to attribute against --
a symbol table, or a stripped Mach-O's `LC_FUNCTION_STARTS` -- the
summary adds a by-function companion table: the ten functions
holding the most findings, the tail summed into a residue line, so
a whole-binary count reads as "and here is where to start". A
finding the boundaries place under no function -- code before a
section's first symbol, or past the end of a sized ELF symbol --
lands in an honest `outside every function range` row rather than
the nearest neighbour, and a nameless function start is listed by
its address:

```console
$ ./armlint gofmt      # a Go linux/arm64 build
...
Optimization opportunities by function:
      53  time.Time.appendFormat
      51  internal/diff.Diff
      49  runtime/pprof.(*profileBuilder).pbMapping
      ...
    5481  in 1533 more functions
```

When the scan stepped over bytes without linting them -- words this
Capstone build cannot decode, V8 constant pools under `-m v8`, or
the bytes outside the function symbols' ranges -- a line before the
total says how many, so that partial coverage of a data-laden
section is not mistaken for a clean sweep.

Pass `-v` to also print each opportunity -- its one-line summary plus
the offending instructions, as shown below -- ahead of the summary:

```console
$ ./armlint -v /bin/ls
ADD + LDR foldable to immediate-offset LDR at offset: 0x60 <0x10000071c+0x44>: -> ldr w8, [x8, #0x2c] (2 instructions)
  add x8, x8, #0x2c
  ldr w8, [x8]
...
```

The `<...>` names the containing function so findings can be triaged
per function: `<_addhistnode+0x58>` when the symbol table carries a
name (Mach-O `nlist`, or the ELF `.symtab` with a `.dynsym`
fallback), or
the function's start address as above when a stripped binary's
`LC_FUNCTION_STARTS` still records its boundaries. A binary carrying
neither -- Go's linker, for one, emits its runtime symtab instead of
either structure -- prints the historic unannotated form, as does a
finding past the end of an ELF symbol whose recorded size stops short
of it: a stripped `libxul.so` keeps only its exports, and the last one
before 40 MB of unnamed code must not claim all of it.

Pass `--json` to replace the human report with the findings as a JSON
document, one object per line inside a `findings` array:

```console
$ ./armlint --json /bin/ls
{"file": "/bin/ls",
  "findings": [
    {"vaddr": 4294969184, "check": "ADD + LDR foldable to immediate-offset LDR", "detail": "-> ldr w8, [x8, #0x2c]", "section": "__TEXT,__text", "slice": "arm64e", "function_start": 4294969116, "function_offset": 68, "length": 8, "bytes": "08b10091080140b9", "text": ["add x8, x8, #0x2c", "ldr w8, [x8]"]},
    ...
  ],
  "instructions": 3846,
  "skipped": 0,
  "opportunities": 55
}
```

`vaddr` is the finding's **absolute** address -- not the
section-relative offset `-v` prints -- and is a number rather than a
hex string so that it composes with arithmetic. That is the point of
the mode: findings become joinable against anything else keyed by
address, and the join worth making is an execution profile, which
turns a static count of opportunities into a dynamic one. How often
a compiler *emits* a suboptimal encoding is a poor proxy for what it
costs; one inside a JIT's dispatch loop outweighs thousands in cold
initialization code, and only a profile can tell the two apart.

The document is [x86lint's](https://github.com/gaul/x86lint) shape,
with the differences AArch64 forces. A finding spans a window of
whole instructions, so `length` is a multiple of four, `bytes` is the
window's encoding, and `text` is an array of its disassembled lines
rather than one string; `detail` carries the rewrite the check
proposes. `function` and `function_offset` appear when the binary
kept symbols to attribute against -- `function_start` (an address) in
place of the name when only `LC_FUNCTION_STARTS` records the boundary
-- and `slice` names the ARM64 variant when the file is a universal
binary, since `-s all` puts several slices' findings in one document.
`skipped` counts the bytes the scan stepped over without linting,
so that a scan that resynchronized past undecodable words is not
read as a clean sweep, and `restriction` carries what narrowed the
scan -- `{"symbols": N}` under the default symbol-table restriction,
`{"function": NAME, "sites": N, "bytes": N}` under `-f`, and absent
under `-A` or when nothing restricted it -- so a partial scan is not
read as a clean sweep of the whole file either.

Findings are written as they are found rather than collected first,
so a large binary streams instead of accumulating tens of thousands
of objects in memory; the totals close the document because the scan
only knows them then. Section and symbol names are copied from the
file verbatim, so a binary whose string tables are not UTF-8 yields
strings that are not either. The exit status is unchanged, and a file
the driver rejects leaves stdout empty rather than half a document.
`--json` describes the lint scan alone: `-v`, `-i`, `-d`, `-c` and
`-b` are separate reports whose output would interleave with it, and
the driver refuses the combination rather than choosing for the
caller.

The exit status follows the grep convention -- 0 for a clean scan, 1
when any opportunity is found, 2 on a tool failure (a bad invocation,
an unreadable or malformed file) -- so armlint can gate a compiler
test suite and CI can tell a dirty scan from a broken run. `-b`
findings set the exit status like any other; the `-i` census, `-d`
and `-c` reports are informational and never set it.

## BTI landing-pad verification (`-b`, `--bti`)

With FEAT_BTI enforced, an indirect `br` or `blr` must land on a
`bti` whose targets admit it or the CPU raises a Branch Target
exception. The loader turns enforcement on, mapping the code
`PROT_BTI`, when the binary's GNU property note
(`.note.gnu.property`, `GNU_PROPERTY_AARCH64_FEATURE_1_AND`) carries
the BTI bit, so a binary makes two claims that can drift apart: the
note says "every indirect target is padded," and the code either
honours that or does not. `armlint -b` cross-checks them, the way
[x86lint](https://github.com/gaul/x86lint)'s `-e` does for
`ENDBR64`.

Which addresses an indirect branch can reach is not a property of
the instruction stream -- nothing in the bytes distinguishes a
landing site from fall-through code, which is why this is a driver
pass over the ELF metadata rather than a check in the table above.
A linked binary evidences a checkable subset of its indirect
targets:

* the entry point (`e_entry`) of a program with a `PT_INTERP`
  interpreter -- `ld.so` transfers to it with an indirect branch. A
  kernel-entered binary (static, static-PIE, `ld.so` itself) owes no
  pad there;
* `.init` and `.fini` (`DT_INIT`/`DT_FINI`), called through pointers;
* every `.preinit_array`/`.init_array`/`.fini_array` slot;
* `R_AARCH64_JUMP_SLOT` and `R_AARCH64_GLOB_DAT` relocations
  resolving to a definition in the same binary -- the slot's runtime
  value is that entry;
* `R_AARCH64_IRELATIVE` -- the loader calls the ifunc resolver
  indirectly;
* every defined dynamic function symbol -- a cross-object call
  always arrives through the caller's PLT or GOT;
* absolute-address relocations (`R_AARCH64_RELATIVE`,
  `R_AARCH64_ABS64`, and the packed `SHT_RELR` form) whose baked
  pointer lands in an executable section -- vtables and callback
  tables.

The last class proves only that the address is *taken*, not that it
is branched to, so it counts only when the pointer addresses a
function entry known to `.symtab` or `.dynsym`; a compare-only label
is `NOTYPE` and drops out, and a stripped binary loses this one
evidence class (the tool's usual trade: a false negative over a
false claim). The converse check -- flagging a *superfluous* `bti`
-- is not attempted, since a target materialized by `adrp`+`add`
leaves no relocation behind and absence of evidence proves nothing.

Every evidenced target is entered by a call or through a PLT: the
loader's `blr` into the entry point, init/fini and resolvers, a GOT
slot's `blr`, a PLT entry's `br x16`/`x17`. `bti c` admits all of
those (`br` is permitted when it comes through `x16` or `x17`, which
is why a PLT branches that way and why compilers' indirect tail
calls use those registers under `-mbranch-protection`), as do
`bti jc` and the `paciasp`/`pacibsp` a pac-ret prologue opens with. A
`bti j` admits `br` alone and is reported as a pad of the wrong
flavour -- a verdict x86, with its one `ENDBR64`, cannot express.

Four verdicts, reconciling the pads against the note:

* BTI declared, all targets padded -- clean;
* BTI declared, some target bare or `bti j` -- each miss is printed
  with its address, symbol and evidence (a Branch Target exception
  the moment the pages are mapped `PROT_BTI`);
* BTI not declared, but the targets carry pads -- the compiler
  emitted them and the link lost it: the linker ANDs the property
  across all inputs, so a single object built without
  `-mbranch-protection` silently disarms enforcement for the whole
  binary. One finding; `-v` lists any targets without pads (in a
  poisoned link, usually the culprit object's);
* no declaration, no pads -- not a BTI binary; nothing to hold it
  to, no findings.

Pads at the targets alone do not make the third verdict. A
distribution built for BTI ships its C startup files (`_start`,
`.init`/`.fini`, `frame_dummy`) and static runtime pieces (libgcc's
outline-atomics and CPU-feature constructors) with pads, and links
them into everything, so a Rust program's entry point and init
arrays have pads that its own code never had. `-b` therefore also
counts the functions -- from `.symtab`, else from the FDEs in
`.eh_frame` (a stripped binary) when they cover a fifth of the code
or more, else the exports -- that begin with a pad a call admits. Where fewer than 10% do, the verdict is not a BTI
binary, with both counts, and no finding:

```
BTI: no BTI in the property note; 7 of 8 indirect branch targets begin with a BTI c, but only 28 of 5152 functions do -- startup or runtime objects built for BTI, linked into code that was not; not a BTI binary
```

On Fedora 45 and Ubuntu 26.10 the split is wide: the Rust programs,
Ubuntu's clang-built libxul and its perf have pads at under 2% of
their functions, and every C binary whose note was really lost has
them at 58% or more (13% in Ubuntu's libnode, whose V8 was built
without). A Go program is recognized by its `.go.buildinfo`: Go code
has no landing pads and no FDEs, so a stripped one's function count
covers only the C it links, and the verdict is again not a BTI
binary.

The same word carries the pac-ret and GCS bits, so `-b` reports them
in the same pass: `-mbranch-protection=standard` emits BTI and
pac-ret together, and an asymmetric declaration earns a line. Those
lines are informational and never set the exit status -- the note's
pac-ret claim is about every input object having signed, which a
linked binary's instruction stream cannot be held to (a leaf
function legitimately never signs; the `-a pac` audit judges that
function by function). In the annotation-lost verdict the pads
evidence branch protection only, so the line states the bit's
absence without claiming a loss.

A binary's own note settles neither protection for the process it
runs in. glibc maps each object `PROT_BTI` by that object's note, so a
library without the BTI marker runs unguarded beside guarded ones. GCS
is the whole process's: under `glibc.cpu.aarch64_gcs=2` ("optional")
one object without the marker keeps it off for everything, and `=1`
("enforced") refuses to start. Given where its libraries are, `-b`
answers both, following `DT_NEEDED` breadth-first as ld.so does. It
searches each needing object's `$ORIGIN` run-path entries first, then
each `-L DIR` in order, and looks up the program interpreter by its
base name. The first AArch64 ELF64 file of a name wins, and any other
file of that name is skipped, as ld.so skips an x86-64 library in the
wrong directory. Fedora 45's qemu, with its libraries copied out of
the distribution:

```
$ armlint -b -L lib bin/qemu
...
Libraries: 70 loaded, all found under the library path
GCS: 6 of the 71 objects, itself included, lack the GCS marker, which keeps GCS off for a process that maps them: libgnutls.so.30, libpixman-1.so.0, libnettle.so.9, libgmp.so.10, libffi.so.8, libcrypto.so.4
BTI: 2 of the 71 objects, itself included, lack the BTI marker, each mapped without PROT_BTI: libgnutls.so.30, libnettle.so.9
```

`-v` lists each object, where it was found and its markers, as ldd
does. A run-path entry not relative to `$ORIGIN` names a directory on
the system the binary was built for, not necessarily the one armlint
runs on, and is not searched. A library that cannot be found is
named, and the counts then cover the objects found. Like the PAC and
GCS lines, these never set the exit status. On the survey's programs
they match its count from ldd and `readelf -n` exactly: qemu 6 of 71,
NetworkManager 5 of 55, cc1 1 of 9 (libgmp).

An object file gets verdicts of its own. The linker ANDs the
property word over its inputs, so one input without the BTI, PAC or
GCS bit clears it from the binary, and the binary can only show that
the bit is gone. In five of Fedora 45's lost notes every target had
its pad: the culprit was an input with nothing to point at, like the
empty `huf_decompress_amd64.S` whose hand-written note keeps GCS out
of Ubuntu's libzstd. Run over a build's objects, `-b` holds each to
its note with the evidence an object has: its global functions,
which a caller elsewhere may reach through a PLT, and the functions a
relocation other than a branch's takes the address of (outside
`.eh_frame`). A last line names what a link with it loses:

```
BTI: relocatable object; no function an indirect branch may reach, nothing to check
Link: the property note declares BTI and PAC; a binary this object is linked into loses GCS
```

Pads without the note make a finding, as a lost note does in a linked
binary. A PACIASP alone is no evidence of a BTI build there, though a
call may land on it: pac-ret code opens with one either way. All
twelve kernel modules of the survey read "not built for BTI", their
notes declaring PAC alone, and in eleven the functions' PACIASPs are
the only pads ("only pac-ret's PACIASP"). Mach-O has no BTI -- arm64e's
branch protection is pointer authentication, the `-a pac` audit's
subject -- so `-b` applies to ELF alone. The library exports the
single-site predicate (`armlint_bti_landing`); the evidence
collection lives in the driver, and `scripts/driver_test.sh` checks
every evidence class and verdict against shared objects it writes
itself.

## ISA census (`-i`, `--isa`)

`armlint -i` replaces the lint scan with a census: every instruction in
the binary's executable sections, attributed to the FEAT_* group it
requires, each group carrying the architecture version it became
*mandatory* at -- LSE and CRC32 at Armv8.1, LRCPC/FCMA/JSCVT and the
register-form PAC at 8.3, DotProd/LRCPC2/FlagM at 8.4, up through the
MOPS memcpy instructions at 8.8. The resulting ladder answers "what was
this binary compiled for": a `-march=armv8.1-a` build shows LSE atomics
woven through every mutex, a baseline build shows LDXR/STXR loops with
LSE only inside the outline-atomics helpers, which the census lists on
a line of their own.

```console
$ ./armlint -i libc.so.6
ISA census: 275103 instructions, 1 undecodable words skipped
  Armv8.0 baseline: 275043
  mandatory from Armv8.1: none
  mandatory from Armv8.3: none
  ...
  optional features: none
  behind run-time dispatch: LSE (21)
  branch protection (hint space): BTI (21), PAC (18)
  highest mandatory-from level: Armv8.0 baseline
```

Four groups never raise the ladder, each for a soundness reason of its
own. Features that never become mandatory in the v8 line (the crypto
extensions, FP16, SVE, MTE) are listed as *optional*: any of them can
be bolted onto an old target with a single `+feature` flag, so their
presence says nothing about `-march`. The hint-space branch-protection
forms (PACIASP/AUTIASP/BTI/XPACLRI) execute as NOPs on cores without
the extension -- `-mbranch-protection=standard` emits them precisely so
the binary stays v8.0-compatible -- so they get their own line and no
version claim; only the register-form PAC instructions (PACIA, RETAA,
BRAA, ...) evidence a real Armv8.3 target. The outline-atomics helpers
(`__aarch64_cas4_acq` and the rest, which every `-moutline-atomics`
build links -- GCC's default on AArch64 Linux since GCC 10) test for LSE
before using it, with one macro that libgcc, compiler-rt and Rust's
compiler_builtins share: `adrp xT ; ldrb wT, [xT, #lo12] ; cbz wT` and
the LSE instruction. An LSE instruction right after those three words
runs only on a core that has it, so it is listed as *behind run-time
dispatch*: on Fedora 45 and Ubuntu 26.10 the helpers alone put 53 and 49
Armv8.0 binaries at Armv8.1. Go makes the same choice inline before
every atomic, in its compiler's code and its runtime's assembly: a
flag byte loaded with `ldrb`, a `tbz wT, #0` (or `cbz wT`) on it to an
LL/SC loop, up to four words setting up the operands, then the LSE
instruction. That is listed behind run-time dispatch too when the
branch target opens with an exclusive load, since both arms doing the
operation is what makes it a dispatch rather than an atomic under a
condition. All of Go's LSE goes there: 1317 instructions in Fedora
45's go, 2950 in its podman. Both still read Armv8.1, from twelve
CRC32 instructions in hash/crc32's assembly, which Go picks by
function at startup. And an undecodable word is either data in text
or an extension this Capstone build cannot decode, so the skipped
count bounds what the census could have missed.

Otherwise the census reports presence, not requirement: other
dispatched fast paths -- an ifunc choosing a function, or Go's
hash/crc32 choosing its assembly -- count even though the binary runs
without them. Treat small exotic
tallies in a binary with many skipped words with suspicion -- string
pools embedded in text sometimes decode as valid SVE or atomics -- and
use `-v`, which prints up to four sample addresses per feature, to
check a surprising tally in a disassembler before believing it.

When the binary carries function boundaries (Mach-O
`LC_FUNCTION_STARTS`/`nlist`, ELF `.symtab`, or in a stripped ELF
binary the FDEs of `.eh_frame` with `.dynsym`'s names -- the same
sources that symbolize `-v` findings), the census adds per-function
pac-ret coverage:

```
  pac-ret coverage: 866 of 1113 functions sign the return address
```

A function counts as signed when its span contains PACIASP/PACIBSP or
the register-form `pacia`/`pacib x30, sp`. The ratio is a fingerprint,
not a target: leaf functions never spill the return address and
legitimately never sign, so Apple's fully signed arm64e binaries sit
around 78-85% (zsh 866/1113, ssh 912/1073, sshd 360/430) with the
remainder leaves -- the `-a pac` audit separately confirms zero
*unsigned spills* there, which is the claim that matters. The
signature of never opting in looks entirely different: Homebrew's
plain-arm64 libcapstone reads `0 of 1441`. A stripped ELF binary's
exports alone are no denominator -- they read `2 of 2` in Fedora 45's
libxul, whose FDEs give `214019 of 332957`. The line is omitted when no
boundary information exists (Go binaries carry neither structure).

FDEs stand in for functions only where they cover the code, so a
stripped ELF binary's census says how much of it their ranges reach:

```
  function boundaries: the FDEs of .eh_frame, covering 96.7% of the code
```

Compiled C, C++ and Rust carry unwind information for nearly every
function. A build without it leaves a sample nobody chose, and below a
fifth of the code (`ARMLINT_FDE_MIN_COVERAGE`) the line says so in
place of every per-function line. Fedora 45 and Ubuntu 26.10 split
wide. Go programs, whose own code has no FDEs, and both distributions'
Chromium cover 0.0-5.2%: the Ubuntu snap keeps 782 FDEs in 52.7M
instructions, and would otherwise read "573 of 782 functions sign the
return address". Every other binary covers 36% or more, nearly all
over 90%; the lowest is libffi, whose trampoline table has no CFI.
Without `.eh_frame` the exports alone would be the denominator, and
there are no per-function lines either.

The same functions give the rest of the hardening fingerprint, each
line read from the functions' words alone. Ubuntu 26.10's xfs.ko:

```
  pac-ret coverage: 3716 of 4800 functions sign the return address
  frame records: 3260 of 4800 functions set x29 from sp, 3246 of the 3702 that make calls
  stack protector: 1119 of 4800 functions call __stack_chk_fail, 1119 behind GCC's canary test and 0 behind clang's
  shadow call stack: 3526 of 4800 functions push the return address onto it
```

* A function keeps a frame record when one of its first eight
  instructions sets x29 from sp: `mov x29, sp`, or the `add` or `sub`
  of an immediate (Go's prologue writes `sub x29, sp, #8`). A leaf
  often keeps none even under `-fno-omit-frame-pointer`, so the share
  among the functions that make calls is the one to read. Fedora 45's
  libavcodec keeps frame records in 4375 of the 4740 functions that
  call, and Ubuntu 26.10's in 2 of 5896: ffmpeg's configure appends
  its own `-fomit-frame-pointer` after the flags Ubuntu passes.
* The stack-protector line counts the functions that call
  `__stack_chk_fail`, found the way the call reaches it: the PLT entry
  whose GOT slot a JUMP_SLOT relocation binds to it, a Mach-O
  `__stubs` entry the indirect symbol table names, a definition in
  the binary itself, or in an object the branch a relocation binds to
  it. Each PLT entry is decoded from its own ADRP and LDR of the GOT
  slot: objdump's `@plt` labels assume one entry size and name the
  wrong import on a BTI-padded PLT. Each function is then attributed
  to the test that guards its call: GCC's `subs; mov xN, #0` before a
  `b.ne` to the call (or a `b.eq` over it), or clang's `cmp` before a
  `b.ne`. That tells the compilers apart in a binary whose `.comment`
  is stripped, as Fedora's and Ubuntu's are. Fedora's GCC-built
  libxul reads 94422 GCC tests and 1 clang test, and Mozilla's
  clang-built one 93298 clang tests. Fedora's cc1 reads `0 of 58156`,
  because gcc.spec drops `-fstack-protector-strong`; Ubuntu's reads
  `10305 of 52867`. The line is left out when the routine cannot be
  resolved (a stripped static binary), since a 0 there would be a
  guess.
* The shadow-call-stack line counts the prologues that push the return
  address with `str x30, [x18], #8`. It prints only when one does,
  which outside a kernel or Android means never.

## Immediate-misfit audit (`-a imm`, `--enable imm`)

`armlint -a imm` adds an audit to the lint scan that is the complement
of the `mov` folds. Those report a `movz`/`movn`/`movk` chain whose
consumer could have taken the value as an immediate; the audit reports
the chain whose consumer has an immediate form the value *misses*:
`movz x16, #0x100, lsl #16 ; cmp x0, x16`, where `0x1000000` is one
step past the largest `cmp` immediate. Four consumer classes are
checked, each against its own encoding: `add`/`sub`/`adds`/`subs` and
`cmp`/`cmn` (a 12-bit immediate, optionally shifted by 12, in either
sign -- `cmp x0, #-5` is `cmn x0, #5`), the logical ops
`and`/`orr`/`eor`/`ands`/`tst` (a bitmask immediate; the complement for
`bic`/`orn`/`eon`/`bics`), `ccmp`/`ccmn` (a 5-bit immediate, `ccmn`
covering `-1..-32`), and a register-offset `ldr`/`str` indexed by the
constant (the scaled 12-bit or the unscaled signed 9-bit offset). The
consumer must follow the chain directly, the operand rules are the
folds' own (the constant in an immediate-capable slot, the other
operand neither the zero register nor the constant's), zero and
all-ones are skipped, and the chain and the consumer may differ in
width where the value survives the change (a W consumer reads the low
half of an X chain, a W chain zero-extends into an X consumer).

Nothing at the site can be rewritten -- the chain is already the
cheapest spelling of that value -- so the finding is informational,
like the PAC audit's, and the review item is the constant itself.
The exception is a plain `add` or `sub` of a constant below 2^24,
which needs no register at all: when the constant's register dies,
the [two-immediate fold](analyses.md#mov--addsub-foldable-to-two-immediate-addsubs)
reports the site too, and the audit still lists the value, since
renumbering it saves one more instruction. A value the code's author
chose (an object-size limit, a sentinel, the bit assignment of a
flags field) that lands one step outside the encoding costs a
materialization and a register operand at every use,
and choosing it one step differently turns every site into the
immediate form. The audit therefore needs no liveness proof -- a
constant hoisted into a live register amortizes its materialization,
but each use still pays for the register operand the immediate form
would not need -- and each finding names what would have encoded. The
summary tallies the audit by value, most frequent first, so the
constants worth renumbering sort to the top:

```console
$ ./armlint -a imm libxul.so
Optimization opportunities by type:
   80391  MOV + ADD/SUB/CMP: constant has no add/sub immediate form (imm audit)
   ...
   10279  MOV + AND/ORR/EOR/TST: constant is not a bitmask immediate (imm audit)
   ...
    6364  MOV + CCMP/CCMN: constant is outside imm5 (imm audit)
   ...
    1228  MOV + register-offset LDR/STR: constant has no immediate-offset form (imm audit)
   ...

Immediate misfits by value (-a imm), within one step of an immediate form:
    2707  bitmask imm    w  #0x50         nearest bitmask immediates 0x10 and 0x40 (1 bit away)
    2501  add/sub imm12  w  #0x270f       nearest add/sub immediates 0x2000 and 0x3000
    1489  bitmask imm    x  #0xfffb000000000000 nearest bitmask immediate 0xffff000000000000 (1 bit away)
    1000  add/sub imm12  x  #0x15f90      nearest add/sub immediates 0x15000 and 0x16000
    ...
     159  ldr/str offset b  #0x10d9       immediate offsets cover -256..255 unscaled, 0..4095 x size scaled
    ...
  (7309 more distinct values)

Immediate misfits by value (-a imm), beyond one step (informational):
   11978  add/sub imm12  x  #0x8000000000000000 largest add/sub immediate is 0xfff000
    5738  add/sub imm12  x  #0x7ffffffffffffffd largest add/sub immediate is 0xfff000
    ...
  (7906 more distinct values)

135936 optimization opportunities in 28583984 instructions
```

Each row is a count of sites, the consumer class, a width letter (the
consumer's register width, `w` or `x`; for a load or store its access
size, `b`/`h`/`w`/`x`), the constant (a load/store misfit is tallied
as its byte offset), and a hint naming what would have encoded: the two
nearest 4 KiB multiples, the bitmask immediates fewest bit flips away,
the `imm5` or offset range. A bitmask hint sometimes adds a widened
mask -- `0xdf`, the byte with its ASCII case bit clear, is not a
bitmask immediate but `0xffffffdf` is, and the two agree on any operand
whose bits above the mask are known clear -- which is a compiler's fix
(known bits) rather than a renumbering. Each table prints its top 40
rows and counts the rest.

Two tables, because a real corpus is dominated by constants no
renumbering reaches. The first holds the constants within one step of
an encodable neighbour: an add/sub magnitude up to `0x1000000`, so a
4 KiB multiple lies within 4 KiB of it; a bitmask at most two bit
flips away; a `ccmp` magnitude up to 63; a load/store byte offset
within twice the scaled range of its access size, or the 256 bytes
below the unscaled range. That table is the renumbering worklist, and
its rows have owners: in the Firefox libxul.so above, `0x50` under
`tst` is `JS::shadow::Zone::GCState` with Sweep = 4 and Compact = 6,
a two-bit mask one flip from contiguous; `0x270f` is `nsAtom`'s
`kAtomGCThreshold = 10000`, tested as `++count >= 10000` and so
compared against 9999, where 8193 would encode; the byte loads at
`0x10d9` are `Document` bit-field bytes just past the 4 KiB byte-load
range. The second table holds everything beyond reach, whose whole
magnitude is the point: `INT64_MIN` under `cmp` (the niche rustc
gives the dataless variants of a `Vec`- or `String`-carrying enum,
plus Gecko's `TimeDuration` sentinel), the JS::Value tags, the words
of the interface IDs every `QueryInterface` compares.

To find the sites of one value, `-v` prints each finding as
`MOV + ADD/SUB/CMP: ... at offset: 0x... <function+0x...>: -> #0x270f;
nearest ...`, so a grep for the constant lists them with their
containing functions, which point at the definition to change. The
findings count toward the total and the non-zero exit status like any
other, so a test suite that gates on a clean run should not pass
`-a imm`; the worklist is for reading.
[analyses.md](analyses.md#immediate-misfit-audit--a-imm) walks the
rules and two corpora in full: this libxul.so run and V8's JetStream 3
JIT output (`-m v8 -a imm` on a `tools/v8dump2elf.py` dump), where
the table opened with a 16 MiB reservation bound one step past
`0xfff000` at 92,109 sites, since fixed in V8 by comparing against the
largest encodable bound.

## Constant audit (`-a const`, `--enable const`)

`armlint -a const` is the misfit audit's twin for the constants that
encode: a `movz`/`movn`/`movk` chain whose consumer has an immediate
form the value *fits* -- `movz w8, #0 ; cmp w6, w8`, where `cmp w6, #0`
(or `cbz w6`) was available. The same four consumer classes, the same
operand rules and the same adjacency; what differs is the verdict. The
`mov` folds already report this shape, but only once the forward scan
proves the constant's register dead, because their rewrite deletes the
chain. In compiler output that proof fails for reasons unrelated to
the site -- a call ends the scan, a register allocator keeps the
constant live for a second use -- and in a JIT that materializes every
constant input the shape is the rule, not the exception. The audit
needs no proof: the consumer's immediate form is a valid rewrite with
the chain kept, and the finding shows that form (`-> cmp w6, #0x0`; a
sign-crossed `cmn` for a negative whose magnitude encodes; `-> mov w9,
w10` for an add of zero; the scaled or unscaled offset form of a load
or store), so a site the fold proves is reported under both names. Its
count is the population an instruction-selection change reaches, and
the summary tallies it by value:

```console
$ ./armlint -m v8 -a const maglev.elf
Optimization opportunities by type:
   15840  MOV + ADD/SUB/CMP: constant has an add/sub immediate form (const audit)
   ...
      88  MOV + AND/ORR/EOR/TST: constant is a bitmask immediate (const audit)
   ...

Constants with an immediate form, by value (-a const):
    3808  add/sub imm12  w  #0x0          zero: the zero register, or cbz/cbnz under eq/ne
     965  add/sub imm12  w  #0x1          add/sub immediate
     482  add/sub imm12  w  #0xfffffffe   sign-crossed: #0x2 under the opposite add/sub (cmp/cmn)
     442  add/sub imm12  w  #0xffffffff   sign-crossed: #0x1 under the opposite add/sub (cmp/cmn)
     365  add/sub imm12  w  #0x2          add/sub immediate
     343  add/sub imm12  w  #0x3          add/sub immediate
     304  add/sub imm12  w  #0xb          add/sub immediate
    ...
  (1173 more distinct values)
```

Each row is a count of sites, the consumer class and width letter as in
the misfit tables, the constant as the consumer reads it (a load/store
as its byte offset), and the immediate form it had. That run is V8's
Maglev tier over JetStream 3 (74 benchmarks, 10.9M instructions,
`-m v8 -a const` on a `tools/v8dump2elf.py` dump): 15,928 sites, 14,486
of them `cmp` and 1,075 `cmn`, zero alone at 3,808. Maglev's compare,
branch and bounds-check nodes asked the register allocator for both
operands in registers, so every constant they compared against was
materialized first; with the constant taken as an immediate in the IR
instead (a pending V8 change,
`[maglev] Take the constant operand of int32 compares as an immediate`),
the same corpus reports 2,534 sites, zero at 1,181. Across the other
corpora the audit separates compilers from JITs: clang-24 (21.9M
instructions) has 4,167 sites, led by `movz x11, #0 ; cmp x10, x11`
throughout GlobalISel's match-table executor (1,566 zero compares) and
`movz w10, #0x1, lsl #16 ; orr w9, w9, w10` in
`AArch64AsmBackend::getFixupKind` (675); SpiderMonkey's Ion output
(16.5M) has 2,635, nearly all one `tst` of a single-bit flag in its
inline-cache stubs, the mask moved through a register
(`mov w1, #0x2 ; tst w0, w1`; 2,481); its Baseline output (35.8M) 321
small `cmp` constants; go 27; dyld 13; bash none.

What the audit leaves out, with the numbers from the Maglev corpus
above: a compare with the constant on the *left* (`movz w2, #0xe0 ;
cmp w2, w9`) has no immediate form for that instruction -- the rewrite
swaps the operands and commutes the condition of every flag reader,
which neither the audit nor the folds follow -- and that was the
larger half, 11,343 of 24,476 constant compares, every constant-index
bounds check among them; a constant built by the bitmask `mov` alias
(`orr Rd, zr, #imm`) is not a chain and is not seen (578 of 215,190
materialized-constant consumers); and a consumer in a shifted- or
extended-register form (`add x3, x1, x2, lsl #2`) is outside all four
classes. Like `-a imm`, the findings count toward the total and the
exit status; the table is for reading.
[analyses.md](analyses.md#constant-audit--a-const) walks the rules.

## Duplicate code (`-d`, `--duplicates`)

`armlint -d` adds a report on which functions are copies of one
another, and on which findings are the same advice counted again in
each copy. A function is a span between the boundaries `-v` uses to
name functions: Mach-O `nlist` and `LC_FUNCTION_STARTS`, or the ELF
`.symtab` (`.dynsym` as a fallback), where a sized symbol ends at its
size. An executable section with no boundary inside it counts as one
function, which is how a JIT dump's code blobs arrive. Trailing NOP
and zero padding is not part of a function.

Each function is keyed twice:

* The **identical** key is the code as it executes. A branch, `adr`,
  `adrp` or literal load that reaches outside the function counts by
  the absolute address it resolves to. One that stays inside keeps its
  encoding, which is relative to the function. Two functions with the
  same identical key behave the same wherever they are loaded, so a
  linker's identical-code folding could keep just one.
* The **up to constants** key also masks the fields that tell
  instances of one piece of code apart:
  * `movz`/`movn`/`movk` immediates;
  * the words the function's own literal loads read (and V8 constant
    pools, under `-m v8`);
  * every target outside the function;
  * the low 12 bits an `add` or a load/store adds to an `adrp` page.

  This merges a template's or a generic's instances that differ only
  in what they call and address, and a JIT's copies of one stub that
  differ only in the pointers they embed. It also merges two stubs that
  differ only in a constant they guard. That is the intended reading
  of "duplicate code", but keep it in mind when reading the numbers.

```console
$ ./armlint -d librustc_driver.dylib
Optimization opportunities by type:
   ...

Duplicate code (-d): 174219 functions, 103924556 bytes
  identical: 36353 copies of 5900 functions, 4591292 bytes (4.4%)
  up to constants: 86331 copies of 11651 functions, 24890780 bytes (24.0%)
  how often each distinct function appears, up to constants: once 76237, 2-10 times 10101, 11-100 times 1484, more 66
  findings: 18673 of 96161 (19.4%) repeat an earlier copy's at the same offset
      7510 of  27595  ADD/SUB immediate chain foldable to one
      3086 of  16891  register already holds the recomputed value
      2028 of   6156  branch to the next instruction is a no-op
   ...

96161 optimization opportunities in 25974168 instructions
```

In scan order, the first function with a given key is the original
and the later ones are its copies. Percentages are of the bytes in
functions. The rustc above keeps 4.4% of its code in identical copies
that the linker did not fold; one example is 350 copies of a single
168-byte LLVM `DenseMap` lookup. A further fifth of its code is
generic and template instances that differ only in what they call and
address.

A finding **repeats** when an earlier copy of its function (up to
constants) has a finding of the same type at the same offset: the same
advice to whatever emitted the code, counted again. The by-type table,
the total and the exit status still count every finding. The
`findings` lines say how much of that count is repetition, overall and
by type. `-v` marks each repeated finding by appending ` [repeat]` to
its header line. `tools/v8_analyze_findings.py` and
`tools/jsc_analyze_findings.py` read that marker and add a repeats row
under their per-tier tables. `-v` also lists the most duplicated
functions. Here it is on SpiderMonkey's Octane code (a
`tools/smdump2elf.py` dump):

```console
$ ./armlint -d -v sm-octane.elf
...
  most duplicated up to constants, by bytes past the original:
      copies variants    bytes findings distinct  original
          86       86     3568     1118       13  <BL_f1e37185c0>
          86       86     3424     1290       15  <BL_f1e371c3b0>
         118      118      240      472        4  <ION_f1e3379700>
...
```

The columns:

* `variants`: how many distinct identical keys the copies have. 1 means
  every copy is the same function byte for byte.
* `findings`: the findings in all the copies together.
* `distinct`: how many of those findings are not repeats.

The first row above is 86 Baseline blocks of 3,568 bytes each. They
are the same code up to constants, and no two are byte-identical. Their
1,118 findings are 13 pieces of advice.

| corpus | functions | identical | up to constants | findings repeated |
| --- | ---: | ---: | ---: | ---: |
| librustc_driver | 174,219 | 4.4% | 24.0% | 19.4% |
| HotSpot, javac (every tier) | 24,739 | 4.6% | 10.9% | 24.9% |
| SpiderMonkey, Octane | 5,579 | 0.7% | 9.1% | 14.6% |
| V8, Octane | 2,534 | 0.9% | 1.7% | 0.6% |

Most of HotSpot's repeats (51,417 of 66,222) are in C1's per-method
stubs, every one of whose 86,790 findings is a "suboptimal MOVZ/MOVK
sequence". C2's own code is barely repeated: 382 of its 21,371
findings.

Limitations:

* Keys are 64-bit hashes plus the function's length, so a false merge
  is possible but improbable.
* In an unlinked object file every relocated word is masked, so
  functions that differ only in a relocated target key alike.
* A stripped ELF binary has boundaries from its FDEs and exports, so
  `-d` does not see code without unwind information (Go's, or
  assembly without CFI) as functions of its own.
* With `-s all`, every slice feeds one table. A function that both
  compilations contain counts as a copy, and its findings as repeats.
* The `adrp` page tracking is linear, not flow-sensitive.
* Pointers stored as data inside a blob, such as a JIT's absolute
  dispatch table, are not masked.

## Constant chains (`-c`, `--constants`)

`armlint -c` adds a report on the constants the code builds with
`movz`/`movn` + `movk` chains. A chain is a run of two or more of them
into one register at one width: the runs the "suboptimal MOVZ/MOVK
sequence" check judges. The [`-a imm` audit](#immediate-misfit-audit--a-imm---enable-imm)
reports a constant that just misses its consumer's immediate form, and
the [`-a const` audit](#constant-audit--a-const---enable-const) one that fits it but
was materialized anyway. This report is their complement: it counts
what every constant too wide for one instruction costs. Constants are
tallied by width and value,
so `w #0x1deb8` and `x #0x1deb8` are two values, and ranked by the
instructions spent on them.

Within a function, a chain that builds a value an earlier chain of the
same function already built is a **rebuild**. The functions are the
ones `-d` uses. A rebuild spends the instructions again instead of
keeping the value in a register. The usual causes are a call that
clobbered the register and a loop invariant that was not hoisted. Not
every rebuild is a miss: the two arms of an if/else both need their
build, and a rebuild after a call can be cheaper than a spill. The
rebuild counts bound what keeping the values could save; they do not
measure it.

```console
$ ./armlint -c librustc_driver.dylib
Optimization opportunities by type:
   ...

Constant chains (-c): 25981139 words, 174219 functions
  every chain: 73533 building 17385 distinct values, 208685 instructions (0.80%)
  rebuilds within a function: 22192 in 4922 functions, 59481 instructions (0.23%; 28.5% of chain instructions)
  how often a function builds a value it rebuilds: twice 5825, 3 times 1381, 4 times 676, 5 or more times 1220
  most instructions spent building one value:
    instructions   chains  value
           19792     4948  x #0xf1357aea2e62a9c5
            6180     1545  x #0xbf58476d1ce4e5b9
            3774     1887  w #0x7a3e8
            3302     1651  w #0x1deb8
   ...
    (17365 more distinct values)
  most instructions spent rebuilding one value within a function:
    instructions rebuilds functions  value
            6616     1654       826  x #0xf1357aea2e62a9c5
            1952      976       246  w #0x1deb8
   ...
    (3323 more distinct values)

96161 optimization opportunities in 25974168 instructions
```

Every word of the executable sections is scanned, except V8 constant
pools under `-m v8`, and the percentages are of those words. Each
ranking lists its top 20 values. Here `x #0xf1357aea2e62a9c5` is the
multiplier of rustc-hash's `FxHasher`, built with four instructions at
every inlined hash, and `w #0x1deb8` is a field offset into rustc's
global context. `-v` adds where to look. It gives the addresses of a
value's first three chains; for a rebuilt value, it gives the function
that builds it most often and its first builds there:

```console
    instructions rebuilds functions  value
            6616     1654       826  x #0xf1357aea2e62a9c5  built 120 times in <__RNvNtCshPlmC27tfnj_16rustc_query_impl9execution25collect_active_query_jobs>: 0x2603918, 0x2603f44, 0x260452c (+117 more)
```

| corpus | chain instructions | distinct values | rebuilt |
| --- | ---: | ---: | ---: |
| librustc_driver | 0.80% | 17,385 | 28.5% |
| clang-24 | 1.10% | 22,502 | 33.6% |
| Firefox libxul.so | 0.61% | 11,753 | not counted |
| HotSpot, javac (every tier) | 17.8% | 44,350 | 63.9% |
| SpiderMonkey, Octane | 10.2% | 7,465 | 58.2% |
| V8, Octane (`-m v8`) | 3.9% | 485 | 73.6% |

The chain instructions are a share of the words scanned, and the
rebuilt ones a share of the chain instructions.

* clang's costliest value is `x #0xbf58476d1ce4e5b9`, splitmix64's
  multiplier. LLVM's `DenseMap` hashes every pointer key by
  multiplying it by that constant (`densemap::detail::mix`). The value
  takes 45,804 instructions in 11,451 chains, 19% of clang's chain
  instructions.
* libxul.so is stripped. Its `.dynsym` bounds 5 functions in the text,
  so its rebuilds go uncounted. Its totals are led by SpiderMonkey's
  `UndefinedValue()` (`x #0xfff9800000000000`, 7,661 chains) and by
  nsresult codes: `NS_ERROR_ILLEGAL_VALUE` (`w #0x80070057`, 3,616)
  and `NS_ERROR_FAILURE` (`w #0x80004005`, 3,337).
* HotSpot's costliest value is `x #0x0`: 112,251 three-instruction
  chains, 26% of its chain instructions, all but 8 of them in the stubs
  C1 and C2 append to each method. The stub
  `isb ; mov x12, #0 ; movk ; movk ; mov x8, #0 ; movk ; movk ; br x8`
  calls the interpreter, and its method and entry address are
  placeholders, patched when the call is resolved. A method's stubs are
  one function, so the same placeholders also lead the rebuilds.
* SpiderMonkey's costliest value is the `JS::Value` Int32 tag,
  `x #0xfff8800000000000` (12,865 chains). `UndefinedValue()` (8,901),
  `Int32Value(2)` and `Int32Value(1)` join it in the top six, between
  runtime pointers. One Baseline blob rebuilds the Int32 tag 2,773
  times.
* V8's costliest value, `x #0x17cb0007c000`, is the address of a typed
  array's backing store. Maglev and TurboFan embed it in the code of
  Octane's Mandreel benchmark, the Bullet physics engine compiled to
  JavaScript: 3,992 chains in 146 functions, most of them followed
  directly by an indexed access such as `str w1, [x3, x0, lsl #2]`.
  One Maglev function rebuilds it 222 times.

Limitations:

* Only move-wide chains count. A constant loaded from a literal pool,
  built by an `orr` + `movk` hybrid, or encoded in one instruction is
  not counted.
* A W chain zero-extends into its X register, so `w #0x1deb8` and
  `x #0x1deb8` leave the same register contents. They still count as
  two values, and a build of one does not make the other a rebuild.
* A rebuild is a build of the same value earlier in the function, in
  address order. Neither dominance nor liveness is checked.
* A JIT patches many of its constants at runtime. The census cannot
  tell a patch site's placeholder from a constant.
* The functions are `-d`'s. A stripped ELF with only `.dynsym` has
  functions for its exports alone. A binary with no boundaries at all
  is one function per section, which makes every repeated value in a
  section a rebuild.
* With `-s all`, every slice feeds one table.

## Ranking findings by a profile

A count of findings says how often a compiler emits a shape, not how
often the shape runs. Two tools weigh the findings by a `perf` profile
instead, so that the checks worth a compiler patch come first.

`tools/perfjit2elf.py` converts a perf jitdump -- the `jit-<pid>.dump`
file a JIT writes for `perf record`, as V8 does under `--perf-prof` --
into ELF objects for armlint, and attributes the profile's samples to
the code object that was live at each address when the sample was
taken. `tools/weigh_findings.py` then sums, per check, the samples on
the instructions its findings name:

```console
$ perf record -k mono -e cycles:u d8 --perf-prof cli.js
$ perf script -F time,ip --ns > samples.txt
$ tools/perfjit2elf.py jit-1613573.dump --samples samples.txt \
      -o jit.elf --weights jit.weights
522976 samples, 309354 (59.2%) in 15268 of 89687 code objects
$ ./armlint -m v8 --json jit.elf > findings.json
$ tools/weigh_findings.py findings.json jit.weights
10258 samples on 455357 findings, 1.96% of 522976 (a sample under two findings counts twice)

Optimization opportunities by samples:
  samples  share  sampled   sites  check
     1854  0.35%      534   31903  adjacent LDRs foldable into LDP
     1289  0.25%      215    5626  LDR literal foldable to MOV/FMOV immediate
     1238  0.24%      302   30671  adjacent STRs foldable into STP (reverse order)
      906  0.17%       53    5138  MOV chain + register-offset LDR/STR foldable to ADD + immediate offset
      871  0.17%       18     483  MOV + ADD/SUB foldable to two immediate ADD/SUBs
...
```

That is V8 running JetStream 3 on a Cortex-A76, in November 2026. By
count the list is led by "redundant zero-extension after zeroing op",
with 75,455 findings; it is seventh here. The two-ADD fold has 483
findings and 18 of them hold its samples. `--check TEXT` lists a
check's hottest sites with their rewrites, which is where a patch
starts.

Both tools test themselves with `--selftest`, which `make tools-test`
runs. `perf record -k mono` puts the samples on the clock the jitdump's
timestamps use; without it nothing lines up. A JIT reuses the memory
of code it throws away, so the converter lays the objects out back to
back at addresses of its own rather than at the JIT's, and writes
only the sampled ones unless given `--all`. The weights file is
plain text, `ADDRESS SAMPLES` a line with an optional `total N`, in
the address space of the JSON's `vaddr`, so a profile of a binary on
disk can be weighed too once its addresses have the load bias taken
off.

Two cautions. A finding's weight is an upper bound on what its
rewrite touches, not the time it would save: a sample lands on the
instruction that was waiting to retire, which is often the one after
a cache-missing load or a taken branch. And the profile shows what
the findings do not cover: in the run above the hottest avoidable
sequence, a double-to-int32 conversion with its slow-path call
inline, was no finding at all.

## Mining tools

`tools/` holds the research utilities that feed armlint's check
backlog -- and one that checks the checks -- built separately with
`make tools`:

* `tools/pairscan` counts adjacent-instruction pairs by normalized
  shape (registers collapsed to classes, immediates to `#0`/`#i`)
  across the executable sections of ELF and Mach-O binaries,
  surfacing frequent patterns worth a new check. `-e SUBSTR` prints
  example sites for shapes matching a substring.
* `tools/defuse` profiles block-local def-to-use distances (how far a
  value's sole consumer sits from its producer) and multi-instruction
  redundancies no pair statistic can see: dead definitions, redundant
  reloads of the same address, re-materialized constants, and zero
  compares of a value whose producer could have set the flags.
* `tools/shapescan.py` counts a fixed list of *specific* candidates --
  the rows TODO.md tracks -- with their real operand, range and
  encodability conditions applied, which is what separates a
  population from a pair count. `adrp` + `add` is the standing
  example: 753,648 adjacent dependent pairs across the corpus, of
  which 43,434 have a target inside ADR's reach. Run
  `tools/shapescan.py --selftest` first: it assembles every reference
  instance with clang and checks each mask in both directions -- that
  it matches no instruction belonging to another mask, and that it
  matches every spelling of its own listed in `ALSO`. The second half
  is the one that matters most, because a mask too narrow to see the
  `stur`, the `ldp q`, or the 64-bit form of its shape reports a small
  number rather than a wrong one, and nothing looks broken.
  `-e SHAPE` prints example sites. Needs numpy.
* `tools/addpairscan.py` sizes the ADD-immediate + `LDP`/`STP` family,
  which one shape mask cannot split honestly: the half whose combined
  offset fits the pair's signed, pre-scaled `imm7` folds two
  instructions into one, while the half that overflows it can only be
  split into two singles at no size saving. 8,775 against 17,565
  across the corpus. Carries its own `--selftest`; needs numpy.
* `tools/rwfuzz` checks armlint's advice by running it. It generates
  random AArch64 programs, applies the rewrite of every finding in
  them to a copy, and runs original and rewrite natively from the same
  random registers, vector registers, flags and memory: any difference
  is a soundness bug. Every finding states its rewrite as edits to its
  window (`armlint_edit`), spelled as the advice is, and rwfuzz
  assembles them with the host's assembler, so any check's advice can
  be run and what runs is what a reader sees. `tools/rwfuzz all`
  plants shapes for every check family, weighted to raise the rarely
  found kinds, and reports by finding name; a mode per check (`zext`,
  `ccmp`, `cbc`, ...) or per family (`mem`, `arith`, `fp`, `lse`,
  `frame`) narrows that, and `-f NAME` narrows it to one finding over
  the same programs. `-t NAME` instead plants only the shapes that
  yield NAME, to run one kind hard, and `-C` runs nothing but reports
  which shape yields which kinds, what wants work, and a new weight
  table. `all` and the family modes run one in 8 of the findings the
  random filler produces in nearly every program (dead writes,
  branches to the next instruction, unread flags, constant folds), and
  `all` one in 8 of its control rewrites, so that the time goes to the
  rarer kinds. `-j JOBS` runs the programs in that many worker
  processes; each program has its own seed and its code and memory
  fixed addresses, so the output is the same for any JOBS. A control
  arm applies a rewrite where armlint refused to, so a harness that
  stopped seeing differences would show it. Needs an AArch64 host,
  since the programs run natively, and a C compiler driver that
  assembles (`RWFUZZ_CC`, default `cc`); links `libarmlint.a`.
* `tools/tblgen_audit.py` checks armlint's flag and register model
  against LLVM's own instruction definitions. `llvm-tblgen --dump-json`
  on `AArch64.td` lists every A64 instruction with its encoding and
  its implicit NZCV and register defs and uses; the tool builds one
  word per record, has `tools/tblgen_probe` print Capstone's access
  lists next to armlint's classifiers for it, and then runs armlint
  itself over `mov ; W ; cbz`, `mov ; W ; mov` and `cmp ; b.ne ; W ;
  b.ne` probes, where a finding means a write or a read of W's went
  unmodelled. That second step is what proves a blind spot, since
  armlint already corrects much of what Capstone omits. It found
  FJCVTZS, SUBPS, the SVE compares and the MOPS source pointer;
  `--masks` derives the encoding masks for a new family. Needs a built
  `llvm-tblgen` and clang.

The workflow that produced several of the current checks: compile a
representative corpus, run `pairscan` to rank pair shapes, classify
the top shapes as by-design or foldable, then use `defuse` to decide
whether a candidate needs adjacency only or a liveness window, and
`shapescan.py` to size the survivor with its real conditions applied
before writing any code. `pairscan` and `defuse` lean on Capstone's
register-access model, which mis-reports the compare aliases
(`CMP`/`CMN`/`TST` mark their first operand as a write); `defuse`
corrects for this, and armlint's own checks decode the raw encodings
precisely to avoid that class of problem. `shapescan.py` decodes raw
encodings for the same reason, and self-tests them because that is
where its own bugs live: every wrong figure it has produced came from
a mask one bit too loose or a destination modelled as write-only when
the instruction merges into it.

## References

* [Arm A-profile A64 Instruction Set Architecture](https://developer.arm.com/documentation/ddi0602/latest/) - per-instruction reference, including alias conditions
* [Arm Cortex-A optimization guides](https://developer.arm.com/documentation) - per-microarchitecture tuning notes
* [Apple Silicon CPU Optimization Guide](https://developer.apple.com/documentation/apple-silicon/cpu-optimization-guide) - Apple M-series tuning notes
* [Encoding of immediate values on AArch64](https://dinfuehr.com/blog/encoding-of-immediate-values-on-aarch64/) - the bitmask-immediate scheme explained
* [Capstone disassembly framework](https://www.capstone-engine.org/) - library to parse instructions
* [x86lint](https://github.com/gaul/x86lint) - x86-64 equivalent of armlint

## License

Copyright (C) 2026 Andrew Gaul

Licensed under the Apache License, Version 2.0
