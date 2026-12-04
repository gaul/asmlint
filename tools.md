# Tools

`tools/` holds the research utilities behind the check backlog and
the JIT measurements, built with `make tools`. The
[README](README.md#tools) has a one-line table of them.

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
  It turns on each feature-gated family (`-m cssc`, `-m cmpbr`, ...)
  only where the host runs its instructions, so on a host without
  CSSC the four CSSC checks' shapes are planted and none folds. QEMU's
  user-mode emulation is a host that has it: on AArch64 Linux, with
  the tools built as usual,

  ```
  qemu-aarch64 -cpu max ./tools/rwfuzz -j 10 -n 400000 -t '(CSSC)' all
  ```

  runs the MAX/MIN, ABS, CTZ and CNT rewrites, about four minutes for
  those 400,000 programs in a Linux container on an M4. Only rwfuzz
  itself is emulated; the assembler it calls runs natively. QEMU 8.1
  or later is needed: rwfuzz on Linux writes its code through one
  mapping and runs it from another, and older versions do not drop
  their translation of the second when the first is written.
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
