# Census and audit modes

The reports the driver produces besides the lint scan: verdicts on the
binary's hardening, censuses of what its code uses, and audits whose
findings are review items rather than rewrites. The
[README](README.md#usage) lists the options.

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
pass over the ELF metadata rather than a check in the
[table of analyses](README.md#implemented-analyses).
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

## Audits (`-a`, `--enable`)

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
`correctness` is different in kind: its findings say the code is
suspected wrong, where every other finding says it is longer or slower
than it need be. It holds five checks. One is the loads, stores and
store-exclusives that are UNPREDICTABLE because two of their register
fields name one register (`ldr x0, [x0], #8`), which one core runs and
another traps on; see [UNPREDICTABLE register
overlap](analyses.md#unpredictable-register-overlap--a-correctness).
Another is a read of something the call before it does not preserve:
the condition flags after any call, and with `-m aapcs64` a scratch
register or the upper half of `v8`-`v15` after an indirect one; see
[read of what a call left
undefined](analyses.md#read-of-what-a-call-left-undefined--a-correctness).
The third is a load-exclusive and store-exclusive that break the
pairing rules: a memory access or a call between the two, a store of
another size or to another address than the load, or a store with no
load before it; see [exclusive pair broken or
mismatched](analyses.md#exclusive-pair-broken-or-mismatched--a-correctness).
The fourth follows each function from its entry to its returns and
reports a return that leaves the stack pointer moved or a saved
callee-saved register unrestored (both with `-m aapcs64`), one through
a signed return address that was not authenticated or was
authenticated at another stack pointer, and any instruction that moves
the stack pointer off 16-byte alignment; see [frame not as the caller
left it](analyses.md#frame-not-as-the-caller-left-it--a-correctness).
The fifth reads the `.eh_frame` of a linked ELF binary and reports a
call at which the unwind table has the frame, the saved return
address, a saved callee-saved register or the signing somewhere other
than the code does; see [unwind
information that does not match the
code](analyses.md#unwind-information-that-does-not-match-the-code--a-correctness).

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
