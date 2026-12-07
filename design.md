# armlint design

How armlint decides that a rewrite is safe to report, what the driver
scans and leaves out, and how the claims are tested. The
[README](README.md) has the table of analyses and the usage summary;
[analyses.md](analyses.md) gives each check's own argument.

## Soundness model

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
  many findings are held back while a bounded forward scan (32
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

## What the driver scans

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

## Target and input assertions (`-m`)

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

The same assertion arms two findings of the
[correctness audit](analyses.md#read-of-what-a-call-left-undefined--a-correctness),
which read it the other way round: what the standard says a callee
need not keep is undefined after the call, and a read of it is a
suspect. Those are claimed after an indirect call only, because a
compiler that can see a direct callee may know more than the standard
promises. It also arms the audit's
[frame findings](analyses.md#frame-not-as-the-caller-left-it--a-correctness)
that rest on the standard: a return with the stack pointer moved, or
with a saved callee-saved register not restored.

## JSON output (`--json`)

The README shows the document's outline; this is what its fields mean.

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

## Tests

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

`make test` also runs `scripts/doc_check.py`, which ties these
documents to the code: every link between the Markdown files must
resolve, every analysis in [analyses.md](analyses.md) must have a row
in the README's table, every finding name armlint reports must appear
in analyses.md, and the forward scan's length stated above must be
the code's. The names that older sections document under other
wording are listed in `scripts/doc_check_legacy_names.txt`, which may
only shrink.

It runs `scripts/state_check.py` as well. A check that matches
across instructions keeps a flag saying its window is open, and
`armlint_flush` closes every window at a barrier -- an undecodable
word, a constant pool, the end of a region -- by clearing those flags
one by one; the script verifies that no flag of the state is missing
from that list.

On an AArch64 host, `make rwfuzz-test` runs armlint's advice:
`tools/rwfuzz` (see [Mining tools](tools.md#mining-tools)) applies every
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
