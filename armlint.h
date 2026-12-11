/*
 * Copyright 2026 Andrew Gaul <andrew@gaul.org>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef ARMLINT_H
#define ARMLINT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <capstone/capstone.h>

#ifdef __cplusplus
extern "C" {
#endif

// Pure predicate: true iff imm is encodable as an AArch64 logical
// (bitmask) immediate at the given register width (32 or 64).
//
// Exposed for direct testing. The encoding excludes 0 and the
// all-ones value at the given width.
bool is_bitmask_immediate(uint64_t imm, unsigned reg_width);

// NZCV flag-liveness classification of a single 32-bit A64 instruction
// word, used by the forward scan that drops a CMP/TST once the flags are
// provably dead. Exposed so the test suite can cross-validate it against
// Capstone's register-access model (test_liveness_matches_capstone).
//
// The classifier is hand-rolled rather than derived from Capstone because
// Capstone's implicit-flag model is incomplete: 5.0.x cs_regs_access
// records none of the NZCV reads of BC.cond, MRS NZCV, CFINV/XAFLAG/
// AXFLAG, RMIF, SETF8/SETF16, or the FEAT_MOPS main/epilogue stages
// (which it decodes but models no flag access for), and 6.0.0-Alpha10
// still misses MRS NZCV (fixed by d770dd02, first tagged in
// 6.0.0-Alpha11) -- precisely the readers that must not be dropped.
// The cross-check therefore treats Capstone as a one-directional partial
// oracle (see the test for the exact properties).
//
// The register-side scan (classify_reg_liveness) does trust Capstone's
// operand access flags, and has its own correction for the same reason.
// Capstone drops the XZR destination of CMP/CMN/TST and leaves the first
// SOURCE operand in slot 0, where it marks it CS_AC_WRITE -- the
// convention for slot 0. Taken at face value that turns every compare of
// a watched register into a proof that the register is dead, so
// insn_writes_no_gpr recognizes the S-variant forms whose Rd is 31 and
// demotes their operands back to reads.
//
// The mirror case is a read Capstone reports and armlint throws away.
// insn_reg_access honors a read flag on a WRITTEN operand only when
// insn_reads_gpr_dest confirms the encoding really is a
// read-modify-write, because Capstone marks whole encoding classes
// read+write. That list has to name every genuine RMW: MOVK, BFM, and
// the pointer authentication transforms, which sign, authenticate or
// strip Rd in place.
typedef enum {
    LIV_UNKNOWN,        // no effect on NZCV; keep scanning
    LIV_OVERWRITE,      // writes all NZCV without reading them first
    LIV_READ,           // reads any of NZCV
    LIV_TERM_SAFE,      // terminator after which prior NZCV is unobservable
    LIV_TERM_UNSAFE,    // terminator whose target may observe NZCV
} liveness_t;

liveness_t classify_liveness(uint32_t op);

// The register-side twin of classify_liveness: how a single instruction
// affects the liveness of ONE general-purpose register, used by the
// forward scans that prove a producer's destination dead before
// deleting it. Exposed for the same reason -- so the test suite can
// cross-validate it against Capstone (test_reg_liveness_matches_capstone
// and the exhaustive sweep beside it).
//
// The register side trusts Capstone more than the NZCV side does: it
// takes the operand access flags rather than re-deriving them, with
// corrections applied in insn_reg_access for the places 5.x gets them
// wrong. That makes the cross-check MORE valuable here, not less --
// the classifier and its oracle share a source, so a disagreement is
// nearly always a real defect on one side. Most corrections were found
// that way. One was not: an operand Capstone 5 gives no access flags
// at all -- the SVE forms it decodes (`index z16.s, w20, #1`,
// `mov z18.s, w6`), MTE's IRG, FP16's `fmov h2, w11` -- is taken as a
// read, since the oracle is silent there too; the dead-write check
// found those, in hand-written SVE crypto, dyld and rustc. Every
// branch (BC.cond included) and every exception instruction (a system
// call reads registers Capstone does not list) ends a scan.
//
// `reg` is a 0..30 GPR encoding number, as returned by arm64_gpr_num.
liveness_t classify_reg_liveness(const cs_insn *insn, int reg);

// The same question from the encoding alone, for a word no one has
// decoded: the instructions at a branch target, which a scan in the
// straight-line stream reaches only as buffer words. Exact for the
// data-processing classes value numbering decodes and for the common
// loads and stores (unsigned offset, unscaled, pre/post-index, register
// offset, the pairs): LIV_READ for a read, LIV_OVERWRITE for a write
// with nothing read, LIV_UNKNOWN for neither. Everything else, NOP
// aside, answers LIV_READ -- unmodelled ends the scan unproven. The
// exhaustive sweep holds both directions to Capstone: a register it
// reads must classify LIV_READ, and one classified LIV_OVERWRITE must
// be in its write set.
liveness_t classify_word_reg_liveness(uint32_t op, unsigned reg);

// Map a Capstone AArch64 register id to its 0..30 GPR encoding number,
// or -1 for the zero register, SP, and every non-GPR. Exposed so the
// cross-check can walk Capstone's register lists in armlint's own
// numbering rather than reimplementing the mapping and drifting from
// it.
int arm64_gpr_num(unsigned reg);

// State carried across instructions for sequence-based checks. Owned by
// the caller; created once per scan and reset between non-contiguous
// regions (e.g. between executable sections).
typedef struct armlint_state armlint_state;

armlint_state *armlint_state_create(void);
void armlint_state_destroy(armlint_state *state);
void armlint_state_reset(armlint_state *state);

// ISA-extension feature bits for armlint_state_set_features. Checks
// that suggest extension instructions stay silent unless their
// feature is enabled (the CLI maps -m cssc etc. onto these).
#define ARMLINT_FEATURE_CSSC (1u << 0)
#define ARMLINT_FEATURE_LRCPC2 (1u << 1)
#define ARMLINT_FEATURE_PAUTH (1u << 2)
#define ARMLINT_FEATURE_LSE (1u << 3)
// Bit 6, not 4: the two V8 knowledge bits below already claimed 4
// and 5, and their values are part of the shipped header's contract.
#define ARMLINT_FEATURE_CMPBR (1u << 6)
#define ARMLINT_FEATURE_SHA3 (1u << 7)
// FEAT_FP16 supplies the half-precision transfer forms, notably
// FMOV Wd, Hn -- the target of the halfword arm of the lane-0 UMOV
// fold. Without it that arm stays silent; the S and D arms need no
// extension and are always live.
#define ARMLINT_FEATURE_FP16 (1u << 8)
// V8CAGE differs in kind from the ISA bits above: it asserts a runtime
// invariant of the scanned code rather than a hardware capability --
// that x28 holds V8's pointer-compression cage base, which is 4GB
// aligned so its low 32 bits are zero. The checks it gates are unsound
// for arbitrary code and stay silent without it.
#define ARMLINT_FEATURE_V8CAGE (1u << 4)
// V8POOL is a knowledge bit like V8CAGE, but about the instruction
// stream's shape rather than a register invariant: V8's JIT opens each
// inline constant pool with a self-describing marker -- LDR XZR,
// (literal) whose imm19 counts the 32-bit data words that follow
// (guard, alignment, and constants; the marker itself is not counted).
// Under this bit every scan loop skips the marker and its data instead
// of decoding embedded constants as instructions, and the branch-target
// map ignores them. Unsound for arbitrary code, where a literal load to
// XZR is a legal (if pointless) discarded load followed by real
// instructions; enable it only for V8 JIT dumps (v8dump2elf output).
#define ARMLINT_FEATURE_V8POOL (1u << 5)
// The two V8 bits describe one input -- a JIT dump from a
// pointer-compressed V8 -- and neither is useful alone on it: without
// V8POOL the pool words decode as instructions, polluting both the
// findings and the liveness proofs the V8CAGE fold relies on, and
// without V8CAGE the dump's dominant pair goes unreported. This mask
// is what the CLI's -m v8 sets. The bits stay separate for a V8 built
// without pointer compression (Node's default), whose dumps still
// carry the pools but allocate x28 like any other register and so
// want V8POOL alone.
#define ARMLINT_FEATURE_V8 (ARMLINT_FEATURE_V8CAGE | ARMLINT_FEATURE_V8POOL)
// SMPATCH is a knowledge bit about SpiderMonkey JIT dumps (the
// JS_ARMLINT_DISASM hook, converted by tools/smdump2elf.py). The hook
// runs when the code is linked, but Ion patches its inline-cache
// pointers afterwards: each site loads an all-ones placeholder from
// the constant pool (movWithPatch / pushArgWithPatch of ImmWord(-1))
// that CodeGenerator::link overwrites with the IC's address. Under
// this bit the literal-load fold leaves a 64-bit all-ones literal
// alone, since the value in the dump is not the value the code runs
// with. Unsound elsewhere, where a pooled -1 is a real constant that
// MOVN materialises in one instruction. The CLI's -m spidermonkey sets
// it.
#define ARMLINT_FEATURE_SMPATCH (1u << 9)

// Not an ISA extension either, but a fact about the scanned code: it
// follows the AArch64 procedure call standard (AAPCS64) at every call
// and return. The standard leaves x9..x15 (temporaries) and x16/x17
// (the linker's veneer scratch) without meaning across a call, so a
// callee cannot read what its caller left there and a caller cannot
// read what its callee left; x8, the indirect-result pointer, carries
// meaning into a call and none out of it. Under this bit the forward
// register-liveness proof (armlint_advance_pending_mz and its branch-
// target walk) takes a BL or BLR as the death of x9..x17 and a RET as
// the death of x8..x17, where it otherwise stops unproven. The
// register a BLR or RET branches through, or authenticates with, is
// read. x0..x7 (arguments and results), x18 (the platform register)
// and the callee-saved registers are left as they were.
//
// Unsound for code with its own convention: Go's register ABI passes
// arguments and results in x0..x15; JIT code and its stubs (the CLI
// refuses this with -m v8 or -m spidermonkey); hand-written assembly
// and helpers with private conventions (Windows' __chkstk takes x15,
// the Linux kernel's patched-in ftrace call reads x9). The flag proofs
// have always ended NZCV at a call or return on the same standard. The
// CLI's -m aapcs64 sets it.
#define ARMLINT_FEATURE_AAPCS64 (1u << 10)

// Audit bits, kept in the high half of the same features word. They
// are different in kind from the ISA bits above: -m asserts what the
// target supports so rewrites may use it, while an audit opts into
// informational checks that flag missing hardening rather than a
// missed fold. Audit findings are review items -- a benign residue
// (jump tables under the PAC audit) is expected in the output.
#define ARMLINT_AUDIT_PAC (1u << 16)
// Immediate-misfit audit (-a imm): a MOVZ/MOVN/MOVK-materialized
// constant feeding a consumer that has an immediate form the value
// cannot use -- an add/sub, logical, conditional-compare or
// load/store-offset operand one step outside its encoding. Nothing in
// the code can be rewritten; the finding points at the constant's
// definition (a limit, a sentinel address, a bit assignment) as the
// place to renumber. See check_imm_misfit_audit.
#define ARMLINT_AUDIT_IMM (1u << 17)
// Constant audit (-a const): the immediate-misfit audit's twin for the
// constants that DO encode -- a MOVZ/MOVN/MOVK-materialized constant
// feeding one of the same consumers, whose immediate form takes the
// value. The MOV-chain folds report the subset of these sites whose
// constant register they prove dead; the audit reports every site,
// with no liveness proof, and the summary tallies them by value, so
// a compiler that materializes what it could have encoded shows up
// as its constants. See check_const_audit.
#define ARMLINT_AUDIT_CONST (1u << 18)
// Correctness audit (-a correctness): findings that say the code is
// suspected wrong rather than longer or slower than it need be. Three
// checks: the memory accesses the architecture leaves UNPREDICTABLE
// because two register fields overlap (check_unpredictable_overlap),
// reads of what a call left undefined (check_undefined_after_call),
// load-exclusive/store-exclusive pairs that break the pairing rules
// (check_exclusive_pair), returns that leave the frame wrong
// (check_frame_consistency), and, from that check too, unwind rows
// that disagree with the code (armlint_summary_set_unwind).
#define ARMLINT_AUDIT_CORRECTNESS (1u << 19)

// Enable ISA-extension-gated checks (a bitmask of ARMLINT_FEATURE_*).
void armlint_state_set_features(armlint_state *state, unsigned features);

// Give binary-aware checks access to the full scanned buffer (the
// bytes the driver is disassembling, offset 0 = the first byte).
// Checks that chase PC-relative data -- literal pools -- read from
// it; without a buffer those checks stay silent. Setting the buffer
// also runs a one-pass scan of its direct branches (B/BL, B.cond,
// CBZ/CBNZ, TBZ/TBNZ) to build the branch-target map that gates the
// 2->1 memory-op folds against side entries; without a buffer that
// gate stays off. The pointer must outlive the scan. That branch scan
// honors the state's feature bits (ARMLINT_FEATURE_V8POOL skips V8
// constant pools), so set features before setting the buffer.
void armlint_state_set_buffer(armlint_state *state, const uint8_t *buf,
                              size_t len);

// Findings reported by check functions. start_offset is the offset of
// the first instruction of the suboptimal run; insn_count is its length.
// detail is a short summary (e.g. the constructed constant, or the
// suggested folded instruction) shown in the header. lines[] holds the
// disassembled offending instructions, one per line; unused slots are
// empty strings.
//
// Checks own the formatting of their detail and lines so that reporting
// does not need to retain the original cs_insn array (cs_disasm_iter
// recycles a single cs_insn slot).
#define ARMLINT_FINDING_LINES      5
#define ARMLINT_FINDING_LINE_LEN   96
#define ARMLINT_FINDING_DETAIL_LEN 128

// The rewrite a finding suggests, as edits to the words of its window:
// what a tool applying the advice would change (tools/rwfuzz runs the
// original and the edited code side by side). Each edit names one word
// by its offset, in start_offset's terms, and replaces it with the one
// A64 instruction in text -- or deletes it, when text is empty. Words
// of the window that no edit names stay as they are. The text is
// spelled the way the detail spells it: a PC-relative operand (a
// branch target, a literal's address) is the absolute offset the
// detail shows, not a displacement. A finding whose advice is not one
// concrete rewrite -- an audit, a count, a choice left to the reader --
// carries no edits.
#define ARMLINT_FINDING_EDITS      8
#define ARMLINT_FINDING_EDIT_LEN   48

typedef struct {
    size_t offset;
    char text[ARMLINT_FINDING_EDIT_LEN];
} armlint_edit;

// Consumer classes of the immediate-misfit audit, carried on its
// findings so the driver's summary can tally misfits by constant.
enum {
    ARMLINT_MISFIT_NONE = 0,
    ARMLINT_MISFIT_ADDSUB,   // ADD/SUB/ADDS/SUBS/CMP/CMN: imm12, LSL #12
    ARMLINT_MISFIT_LOGICAL,  // AND/ORR/EOR/ANDS/TST (BIC/ORN/EON): bitmask
    ARMLINT_MISFIT_CCMP,     // CCMP/CCMN: imm5
    ARMLINT_MISFIT_LDST,     // register-offset LDR/STR: imm12 scaled, simm9
};

typedef struct {
    const char *name;
    size_t start_offset;
    unsigned insn_count;
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    char lines[ARMLINT_FINDING_LINES][ARMLINT_FINDING_LINE_LEN];
    // The rewrite as edits, nedits of them (see armlint_edit).
    unsigned nedits;
    armlint_edit edits[ARMLINT_FINDING_EDITS];
    // Set only by the two constant audits (zero for every other
    // check; clear_finding_strings resets them with the text): the
    // consumer class, its operation width (32 or 64; for a load/store
    // the access size in bits), whether the constant encoded (the
    // -a const audit) or missed (-a imm), and the constant the
    // immediate form would carry (for a load/store the byte offset).
    unsigned char misfit_kind;
    unsigned char misfit_width;
    unsigned char misfit_fit;
    uint64_t misfit_value;
} armlint_finding;

// Shared signature for per-instruction checks and pre-instruction
// pending-state advancers. Each returns true and fills *out when it
// produces a finding for the given instruction; the advancers ignore
// offset (their finding's offset was recorded when the deferred state
// was opened).
typedef bool (*armlint_check_fn)(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Ordered table of every check the driver runs per instruction. The
// pre-instruction advancers (armlint_advance_pending*) appear at the
// front of the list and must run before the per-instruction checks --
// see the comment on armlint_advance_pending for why ordering matters.
// Iterate from 0 to armlint_check_registry_count - 1; both
// check_instructions (driver) and the test harness drive findings off
// this single list, so adding a check requires editing only one place.
// Consumers must drop any finding for which
// armlint_finding_has_side_entry() returns true before reporting it;
// the driver and the test harness both do.
extern const armlint_check_fn armlint_check_registry[];
extern const size_t armlint_check_registry_count;

// True when some instruction of the finding's window AFTER the first
// is the target of a direct branch -- a side entry into the rewritten
// window, which invalidates any multi-instruction rewrite because the
// entering path skips the window's head. Registry consumers drop such
// findings at emission. Requires the branch-target map built by
// armlint_state_set_buffer; without a buffer this always returns
// false (single-instruction findings are immune either way).
bool armlint_finding_has_side_entry(const armlint_state *state,
                                    const armlint_finding *finding);

// Track MOVZ/MOVN + MOVK chains and flag one whose final value is
// reachable more cheaply, measured against LLVM's own constant
// planner, AArch64_IMM::expandMOVImm, ported. Its forms are a single
// bitmask-immediate MOV (ORR Rd, ZR, #imm); the minimal move-wide
// chain -- one instruction per non-zero halfword for a MOVZ-based
// chain and one per non-0xFFFF halfword for a MOVN-based chain (each
// with a floor of one), whichever is smaller; and the forms beyond
// those: a bitmask ORR then MOVKs, two bitmask immediates combined by
// ORR, AND or EOR, MOVN (+ MOVK) then EOR/EON of the register with
// itself shifted, and MOVZ + MOVK then an ORR of the low half into
// the high. An X chain whose value fits in 32 bits is planned in its W
// register, which zero-extends, as LLVM selects it. Where the plan
// ties the bitmask or move-wide form, that form is the rewrite shown.
// Despite the name, the bitmask immediate is just one of the
// rewrites.
//
// May produce a finding when a non-matching instruction closes a
// previously open sequence, so callers must invoke armlint_flush
// after the last instruction of a region to catch a trailing
// sequence.
bool check_movz_movk_bitmask(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect a shift (immediate) -- LSL/LSR/ASR, or ROR via the
// same-register EXTR alias -- immediately followed by an arithmetic or
// logical shifted-register op that consumes the shift's destination.
// The pair can be replaced by a single shifted-register form (the
// shift rides on the consumer's Rm). ROR folds only into the logical
// consumers: the arithmetic shifted-register encoding reserves shift
// type 11.
//
// The rewrite deletes the shift, so its destination must be dead
// afterward: a consumer that overwrites it proves that on the spot,
// and one writing a fresh register defers through the forward
// register-liveness scan (see armlint_advance_pending_mz). With
// Rd = 31 the flag-setting consumers are CMP, CMN and TST, which fold
// under those names (lsl x10, x10, #2 ; tst x15, x10 -> tst x15, x10,
// lsl #2) and, writing no register, always defer; the other Rd = 31
// consumers are dead writes and are excluded.
//
// The shift result may sit in the consumer's Rm slot (any consumer) or
// its Rn slot (commutative consumers only -- ADD/ADDS/AND/ANDS/ORR/EOR
// and EON, which is XNOR; the fold swaps the two sources so the shifted
// value lands on Rm). The other ("independent") source operand must not
// also be the shift destination: with both sources equal to it (e.g.
// `lsl wt,ws,#k ; add wt,wt,wt`) the rewrite would read a stale
// pre-shift value, so that case is rejected. An XZR independent
// operand is likewise rejected -- such consumers are shifted register
// copies or constants, not ops the shift rides into.
bool check_lsl_fold(armlint_state *state, const cs_insn *insn,
                    size_t offset, armlint_finding *out);

// Detect an immediate LSL/LSR shift immediately followed by an ORR/EOR/ADD
// whose Rm carries the complementary shift (opposite direction, amounts
// summing to the register width) and whose Rn is the shift's destination.
// The pair is a funnel shift and folds to a single EXTR Rd, Rhi, Rlo, #lsb
// (where the LSR'd source is the low half and the LSL'd source the high
// half); when both funnel sources are the same register it is a rotate and
// folds to ROR Rd, Rs, #lsb. Only ADD/ORR/EOR qualify -- the two shifted
// fields are disjoint, so all three agree with EXTR bit-for-bit -- and the
// consumer's shift must be logical (LSL/LSR), never ASR (its sign fill would
// collide with the other field). Like check_lsl_fold, the rewrite deletes
// the shift, so its destination must be dead afterward: a consumer that
// overwrites it proves that on the spot, and one writing a fresh register
// defers through the forward register-liveness scan (Rd = 31 is a dead
// write and excluded); the inline-shifted source must be a different
// register so the shift does not clobber it.
bool check_funnel_to_extr(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect a zero test of Rn -- any of CMP Rn, #0 / CMP Rn, ZR /
// CMN Rn, #0 / CMN Rn, ZR / TST Rn, Rn (all Rd=31 aliases that leave
// Z = (Rn == 0)) -- immediately followed by B.EQ or B.NE; the pair is
// replaceable by CBZ Rn / CBNZ Rn with the same branch target. The
// unsigned B.HI / B.LS fold the same way after the SUBS-based zero
// tests (CMP Rn, #0 / CMP Rn, ZR): subtracting zero never borrows, so
// C is known set and HI (C && !Z) reduces to NE, LS (!C || Z) to EQ.
// The TST Rn, Rn and CMN forms are excluded from the hi/ls fold --
// ANDS clears C, and adding zero never carries, making HI never taken
// and LS always taken for those spellings. Emission is deferred via
// the pending-finding mechanism so the rewrite is only suggested when
// downstream code provably does not observe the dropped NZCV state --
// see armlint_advance_pending. That scan walks the fall-through only;
// the taken edge is proven before the deferral opens, by the same
// scan run at the branch target (nzcv_dead_at_target), because
// compiled code can hand flags across a branch: HotSpot's lock fast
// paths return their result to the target in them (`cmp x10, xzr ;
// b.eq L` ... `L: str x11, [x14] ; b.ne slow`). The target scan follows
// a B and both edges of a CBZ/CBNZ/TBZ/TBNZ; a path leaving the scanned
// buffer, or one the bounded scan cannot resolve, refuses.
// A sign-condition B.MI/PL/LT/GE after the same zero tests folds to
// TBZ/TBNZ on the sign bit when the target is within TBZ's reach
// ("compare-zero signed-branch foldable into TBZ/TBNZ"), under the
// same two proofs.
bool check_cmp_zero_branch(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Detect TST Rn, #(1<<k) (ANDS XZR, Rn, #imm) immediately followed by
// B.EQ or B.NE; the pair is replaceable by TBZ Rn, #k or TBNZ Rn, #k
// when the branch target fits in TBZ's shorter (14-bit signed) range.
// Like check_cmp_zero_branch, the TST's flags must be dead on both
// edges: at the branch target (nzcv_dead_at_target) before the
// deferral opens, then on the fall-through by the forward scan.
bool check_tst_branch(armlint_state *state, const cs_insn *insn,
                      size_t offset, armlint_finding *out);

// Detect CMP or CMN of the zero register against a shifted register
// (`cmp xzr, x0, lsr #47`) immediately followed by B.EQ or B.NE. The
// pair asks whether Rm is zero in the bits the shift keeps, which TST
// with a logical immediate asks too:
//   cmp xzr, x0, lsr #47 ; b.ne L  -> tst x0, #0xffff800000000000 ; b.ne L
// The count stays at two. A shifted-register compare costs a cycle
// more than a TST on most cores and is not among the compares that
// fuse with the branch. The mask is a run of ones at one end of the
// register, so it always encodes. Only Z survives the rewrite, so the
// flags must be dead on both edges, as for check_tst_branch.
bool check_zero_shift_cmp(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect TST Rn, #(1<<k) immediately followed by CSET or CSETM of a
// condition the masked bit fully determines; the pair is a flag-free
// single-instruction bit extract:
//   tst w0, #0x10 ; cset w8, ne  -> ubfx w8, w0, #4, #1
//   tst w0, #0x10 ; csetm w8, ne -> sbfx w8, w0, #4, #1
// NE folds directly (Z clear <=> the bit is set); MI is accepted as
// its synonym when the isolated bit is the producer's sign bit (N is
// that bit). EQ/PL would need an inverted extract (no single
// instruction), and every other condition is constant after TST
// (C = V = 0) -- all are skipped.
//
// CSET's 0/1 result zero-extends identically at either width, so any
// W/X producer/consumer combination folds (the extract renders at the
// consumer's width, bumped to X for bits above 31). CSETM's all-ones
// must replicate at its own width, so a W-form CSETM after an X TST
// of a high bit is skipped. Reads the tst_* pair state owned by
// check_tst_branch (this check runs first in the registry and does
// not expire it).
//
// The rewrite deletes the TST and writes no flags, so all four NZCV
// flags disappear; emission defers through the forward flag-liveness
// scan (armlint_advance_pending) until NZCV is provably dead, exactly
// like the TBZ folds.
bool check_tst_cset(armlint_state *state, const cs_insn *insn,
                    size_t offset, armlint_finding *out);

// Flag-free counterpart of check_tst_branch: a producer that isolates
// a single bit k of Rs into Rd -- a non-flag-setting AND with a
// one-bit mask, or a one-bit UBFM/SBFM extract (`ubfx/sbfx Rd, Rs,
// #k, #1`, including the `lsr/asr Rd, Rs, #(datasize-1)` sign-bit
// aliases) -- immediately followed by CBZ/CBNZ of Rd. Rd == 0 iff
// Rs[k] == 0, so the pair folds to TBZ/TBNZ Rs, #k with the same
// target. No NZCV is involved on either side.
//
// The rewrite deletes the producer, so the masked temp Rd must be
// dead afterward -- on BOTH edges of the branch. Emission is deferred
// (armlint_advance_pending_tb): the forward register-liveness scan
// proves the fall-through path (Rd overwritten before any read or
// control transfer), and the taken path is covered by containment --
// the finding is emitted only when the branch target lies within
// [fall-through, kill], the span the scan just proved free of reads
// and control transfers, so the taken edge enters that clean span and
// reaches the same kill. This is the canonical skip-a-small-block
// shape; if/else diamonds whose kill precedes the join are left
// unflagged by the deleting grade.
//
// When the deleting proof cannot hold -- the temp read again, a
// control transfer, window expiry, a backward or uncontained target,
// or end of region -- the pair downgrades instead of dropping: the
// branch alone rebinds to a TBZ/TBNZ of the producer's SOURCE bit at
// its own position and the producer stays ("CBZ/CBNZ of a live
// single-bit test foldable to TBZ/TBNZ"). The rebind holds regardless
// of the producer's liveness (a self-masked AND still carries the
// isolated bit unchanged), so it needs no proof at all -- provided the
// source still holds the bit there: an in-place extract has moved it
// (after lsr x2, x2, #63 it is bit 0), so only an AND or an
// out-of-place producer rebinds. The branch's own displacement (imm19
// units) must fit the signed 14-bit TBZ encoding. This is the shape a
// compiler emits for Java-style `(flags & F) == 0` tests whose masked
// temp it re-tests with CBZ.
//
// A W-form CBZ after a producer isolating bit >= 32 is rejected (the
// branch cannot observe the bit -- degenerate). ANDS producers are
// excluded (deleting one loses the NZCV write), as are ZR sources
// (constant branches) and ZR destinations. The deleting grade's TBZ
// displacement (imm19 + 1 units) is range-checked against the signed
// 14-bit encoding, though the containment gate restricts it far more
// tightly in practice.
bool check_single_bit_cbz(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect NEG Rt, Rn (SUB Rt, ZR, Rn, no shift, non-S) immediately
// followed by CBZ/CBNZ Rt of the same width: -x is zero exactly when
// x is, so the branch can test Rn and the negation go. Rt must be
// dead on every edge where it held -x: in place (Rt == Rn) that is
// only the fall-through of a CBZ or the target of a CBNZ, since NEG
// changed nothing where x = 0 -- at X width, or at W width where bits
// 32..63 were already zero (a W NEG zeroes them); otherwise both. The
// fall-through is proven by the register-liveness scan
// (defer_dead_mov), the target by reg_dead_at_target. Reported as
// "NEG + CBZ/CBNZ foldable to CBZ/CBNZ of the source".
bool check_neg_cbz(armlint_state *state, const cs_insn *insn,
                   size_t offset, armlint_finding *out);

// Detect CSET Rd, cond (CSINC Rd, ZR, ZR, invert(cond)) immediately
// followed by one of three consumers of Rd -- each expressible as a
// single instruction reading the same still-live NZCV, making the
// CSET deletable:
//   cset w8, eq ; cbnz w8, L      -> b.eq L   (CBZ inverts: b.ne L)
//   cset w8, eq ; eor w9, w8, #1  -> cset w9, ne
//   cset w8, eq ; neg w9, w8      -> csetm w9, eq
// The temp is 0 or 1 zero-extended across the full X register, so a
// consumer of either width observes the same truth value and all
// width combinations fold; the rewrite takes the consumer's width.
// Raw CSINC condition fields AL/NV (a constant 0, not a conditional)
// and ZR destinations are excluded, as are EOR immediates other than
// 1, EOR writing SP (Rd = 31 in a logical immediate), shifted or
// flag-setting NEG forms, and NEG/EOR discarding to ZR.
//
// The branch consumer also covers TBZ/TBNZ #0 of the temp (bit 0 of
// a 0/1 value is its truth value) under its own finding names.
//
// Deleting the CSET requires the temp dead afterward. For the branch
// consumer that means dead on BOTH edges: emission defers through the
// two-edge scan (armlint_advance_pending_tb) built for the single-bit
// fold -- the forward scan proves the fall-through path and the taken
// edge is covered by containment in [fall-through, kill]. B.cond's
// displacement (imm19 + 1 units, replacing the producer) is
// range-checked at the positive encoding limit. When the deleting
// proof cannot hold -- a backward or uncontained target, the temp
// read again, a control transfer, scan-window expiry, end of region,
// or the displacement limit -- the branch consumer downgrades instead
// of dropping: the branch alone is rebound to B.cond and the CSET
// kept ("... of a live CSET foldable to B.cond"), which is valid for
// the adjacent pair regardless of liveness since CSET preserves the
// flags. This is the shape a compiler emits for a multi-use condition
// it must materialize anyway (ART's arm64 backend re-tested the CSET
// output with CBNZ until its HIf codegen learned to branch on the
// still-live flags). For EOR/NEG, a consumer overwriting the temp
// itself kills it on the spot (emit immediately); otherwise emission
// defers through the plain forward scan (defer_dead_mov), downgrading
// on a failed proof just like the branch consumer: the EOR (NEG)
// alone becomes an independent inverted CSET (CSETM) off the
// still-valid flags with the original CSET kept ("... of a live CSET
// foldable to ...").
bool check_cset_fold(armlint_state *state, const cs_insn *insn,
                     size_t offset, armlint_finding *out);

// Detect CMP Rn, #0 immediately followed by a CSET or CSETM that
// materializes the compared register's sign -- a single shift of the
// sign bit:
//   cmp x1, #0 ; cset  x0, lt -> lsr x0, x1, #63   (w: #31)
//   cmp x1, #0 ; csetm x0, mi -> asr x0, x1, #63   (w: #31)
// Subtracting zero can neither borrow nor overflow, so the compare
// leaves N = sign(Rn), Z = (Rn == 0), C = 1, V = 0: conditions LT
// (N != V) and MI (N) both hold exactly when Rn is negative. CSET
// writes that bit as 0/1 (LSR of the sign bit); CSETM writes it
// replicated as 0/all-ones (ASR). The GE/PL complements need a second
// instruction (EOR #1 / MVN) and stay unflagged. The widths must
// agree: an X CSETM after a W compare is a 64-bit mask no single
// W-form shift produces (the sound-but-fiddly mixed CSET cases are
// gated with it). Rn = 31 compares SP, which the shift cannot name;
// AL/NV condition fields and ZR destinations are excluded by the
// CSET/CSETM decode. The rewrite DELETES the compare and sets no
// flags, so emission defers until NZCV is provably dead
// (armlint_advance_pending_sgn). Reported as "CMP #0 + sign
// CSET/CSETM foldable to LSR/ASR".
bool check_cmp_cset_sign(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect CMP Rn, #0, TST Rn, Rn or CMN Rn, #1 directly followed by a
// CSEL of Rn and ZR or a CSINV Rd, Rn, ZR at the same width whose
// condition makes it a clamp at 0 or -1 -- max(x, 0), min(x, 0),
// max(x, -1), min(x, -1) -- one BIC, AND, ORR or ORN of x and its sign
// mask (GCC PR 125640):
//   cmp x1, #0 ; csel x0, x1, xzr, gt   -> bic x0, x1, x1, asr #63
//   cmn w1, #1 ; csinv w0, w1, wzr, ge  -> orr w0, w1, w1, asr #31
// The compare goes, so the finding waits for NZCV to die unread
// (armlint_advance_pending_scl). Reported as "compare with 0 or -1 +
// CSEL/CSINV clamp foldable to a logical op of the sign".
bool check_sign_clamp(armlint_state *state, const cs_insn *insn,
                      size_t offset, armlint_finding *out);
bool armlint_advance_pending_scl(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect CMP Rx, Rm directly followed by a CSEL Rt of Rm and ZR (either
// way round, any condition c) and a SUB Rd, Rx, Rt, all at one width:
// x - (c ? m : 0) is c ? x - m : x, and SUBS computes x - m with the
// very flags the CMP set, so the three are two (GCC PR 127538, a GCC 16
// regression; LLVM emits it too):
//   cmp x0, x1 ; csel x1, x1, xzr, hs ; sub x0, x0, x1
//     -> subs x1, x0, x1 ; csel x0, x1, x0, hs
// Rt holds the difference instead of the select, so it must not be the
// minuend and must be dead after the SUB unless the SUB wrote it
// (defer_dead_mov). Reported as "CMP + CSEL of the subtrahend or zero
// + SUB foldable to SUBS + CSEL".
bool check_cond_sub_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect CMP Rx, #0 or TST Rx, Rx, then CSET Rt, NE (or HI), then SUB
// Rd, Rx, Rt, adjacent, the compare and the SUB at one width: x minus
// (x != 0), a saturating decrement (GCC PR 124848), which SUBS #1 and
// a CINC on the borrow compute:
//   cmp x1, #0 ; cset w9, ne ; sub x9, x1, x9
//     -> subs x9, x1, #1 ; cinc x9, x9, lo
// The SUBS sets other flags than the compare, so NZCV must die unread,
// and the CSET's register must die unless the SUB wrote it; both are
// proved in armlint_advance_pending_sdc. Reported as "CMP #0 + CSET NE
// + SUB foldable to SUBS #1 + CINC (saturating decrement)".
bool check_sat_dec(armlint_state *state, const cs_insn *insn,
                   size_t offset, armlint_finding *out);
bool armlint_advance_pending_sdc(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect the split pointer-authentication epilogue: AUTIASP or
// AUTIBSP immediately followed by a plain RET. The Armv8.3 combined
// forms do both steps in one instruction -- same key (IA/IB), same
// modifier (SP), same register (x30):
//   autiasp ; ret -> retaa
//   autibsp ; ret -> retab
// Compilers emit the split spelling when the binary must also run on
// pre-Armv8.3 cores: the hint-space AUT executes as a NOP there,
// while the combined forms are UNDEFINED -- which is also why the
// check is gated on ARMLINT_FEATURE_PAUTH (-m pauth). arm64e mandates
// FEAT_PAuth, so the driver arms that flag automatically on arm64e
// Mach-O slices (see scan_macho in main.c); plain arm64 keeps it
// opt-in. Fine print:
// the combined forms do not write the authenticated address back to
// x30, so after the return it holds the still-signed value where the
// split form left the raw one; AAPCS64 makes x30 a plain temporary
// once the call returns, so no conforming caller observes the
// difference (the register twin of the BL-clobbers-NZCV liveness
// rule). On a forged return address both spellings deny the hijack;
// only the diagnosis point differs (FEAT_FPAC faults the standalone
// AUT, the combined form faults given FEAT_FPACCOMBINE, and earlier
// cores branch to a poisoned address either way). RET Xn (n != 30),
// the zero-modifier AUTIAZ/AUTIBZ (no combined return exists), and
// the general-encoding AUTIA x30, SP spelling (unseen in compiler
// output) do not fold. A RET that is itself a branch target -- a
// shared epilogue whose other paths skip the AUT -- is suppressed by
// the central side-entry gate. Reported as "AUTIASP/AUTIBSP + RET
// foldable to RETAA/RETAB (PAuth)".
bool check_aut_ret(armlint_state *state, const cs_insn *insn,
                   size_t offset, armlint_finding *out);

// Detect BR x30: an indirect branch through the link register is a
// spelled-out return. The transfer is architecturally identical to
// RET -- same target, no flags, no writes -- and the sole difference
// is the branch-type hint, which the return-address predictor keys
// on: RET pops the prediction stack the matching BL pushed, while BR
// is predicted as an ordinary indirect branch and desynchronizes
// that stack for the surrounding call tree (the Neoverse and Apple
// optimization guides both state the rule directly: returns use
// RET). A 1-for-1 rewrite with nothing to prove -- no flags, no
// liveness, and a single-instruction finding is sound from any
// entry. Under BTI the rewrite only relaxes the target's landing-pad
// requirement (RET is exempt); on FEAT_GCS hardware a genuine return
// must be RET anyway (BR x30 bypasses the shadow-stack pop, and code
// doing that deliberately deserves the reviewer's eye this finding
// draws). The authenticated BRAA/BRAAZ forms differ in encoding and
// never match; applying the rewrite turns `autiasp ; br x30` into
// the split epilogue the -m pauth fold then takes to RETAA. Reported
// as "BR x30 foldable to RET".
bool check_br_x30(armlint_state *state, const cs_insn *insn,
                  size_t offset, armlint_finding *out);

// Detect a direct branch whose target is the instruction immediately
// after it: control arrives there whether or not the branch is
// taken, so the instruction is a pure no-op. B, B.cond/BC.cond,
// CBZ/CBNZ, and TBZ/TBNZ write no register and no flags, which makes
// deletion sound with no condition or liveness reasoning at all --
// both outcomes fall through. BL is the one deliberate exclusion: it
// writes x30 even over a zero-length span, and `bl .+4` is the
// classic get-the-PC idiom, so deleting it would break its actual
// purpose. The distance test is exactly imm == 1 (in instruction
// units); imm == 0 is branch-to-self, a spin loop, not a no-op.
// Deleting a branch that is itself a branch target is sound -- the
// entering path falls through to the same successor. The shape
// survives in binaries through JIT emitters and patchers,
// empty-block artifacts, and refactored hand assembly. Reported as
// "branch to the next instruction is a no-op".
bool check_branch_to_next(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// A conditional branch whose target is the instruction after next,
// followed by an unconditional B in the slot it skips:
//   b.ne 1f ; b L ; 1:   ->   b.eq L
// The pair takes L on the opposite condition and falls through
// otherwise, which is the inverted conditional branch to L: B.cond
// with the condition inverted, CBZ for CBNZ, TBZ for TBNZ, and the
// reverse. L must be within the conditional form's reach (1 MiB, or
// 32 KiB for TBZ/TBNZ) from either word, since the code closes up by
// one, and in the conditional's own function by the anchors
// check_instructions was given: Mach-O has no conditional-branch
// relocation, so a conditional tail call has to be spelled this way
// there, and without anchors the two cannot be told apart. Not
// matched: a B whose displacement is zero (an object file's branch
// awaiting its relocation), BL, B.AL/B.NV and BC.cond. The generic
// side-entry gate drops the finding when another branch lands on the
// B. Reported as "conditional branch over a B foldable to the inverted
// branch".
bool check_branch_over_branch(armlint_state *state, const cs_insn *insn,
                              size_t offset, armlint_finding *out);

// Detect a conditional branch whose outcome the straight-line path to
// it already decides:
//     mov  w8, #1
//     cbz  x8, L            -> delete (never taken: x8 is 0x1)
//     ldr  w8, [sp, #8]     ; clang: llvm::Expected's flag, tested twice
//     tbnz w8, #0, L1
//     str  w8, [x19]
//     tbz  w8, #0, L2       -> b L2 (always taken: bit 0 of w8 is 0)
//     cmp  x1, #6 ; b.hs L  ; a switch lowered to a compare tree
//     cmp  x1, #4 ; b.le L
//     cmp  x1, #5
//     b.eq L                -> b L (always taken: x1 is 0x5)
// B.cond/BC.cond, CBZ/CBNZ and TBZ/TBNZ are decided from what the
// known-value engine (the kv_* functions in armlint.c) has established
// about their register or flags: the bits known zero and one and the
// unsigned and signed ranges of each GPR -- from constants (any result
// a decoded instruction computes from known inputs), zeroing producers
// (an AND, a bitfield extract, a narrow or W-form load, any W-form
// write, a CSET), copies, and the fall-through of every conditional
// branch before it (CBZ: not zero; CBNZ: zero; TBZ: the bit set;
// TBNZ: clear; B.cond after a compare with an immediate or a known
// register: a bound) -- and, for the flags, the set of states still
// possible: those the flag setter can leave (exactly one when its
// operands are known; a SUBS sets Z only with C, an ANDS clears C and
// V), less those each B.cond that fell through accepts. A flag setter
// repeating an earlier one on unwritten registers keeps what the
// branches after the first learned. A never-taken branch is deleted; an
// always-taken one becomes B to the same target, which also leaves the
// code after it unreachable from here.
//
// The facts hold on the straight-line path only: every one ends at a
// branch target (a side entry arrives without them), after B/BL/BR/
// BLR/RET, exceptions, UDF and every system instruction but NOP, BTI,
// the barriers and MRS, and at a flush; conditional branches keep them,
// since the fall-through keeps its registers. Writes come from the
// decoded instruction, else from insn_gpr_write_mask, which
// over-reports rather than miss one. A value a MOVK builds is known
// only when the links back to the MOVZ/MOVN are the minimal encoding
// of the result: a JIT's patch site is a fixed-length MOVZ/MOVK
// sequence, longer than its placeholder needs, whose snapshot does not
// show the value it holds once patched (check_value_recompute's reason
// too), so a branch on one is not decided; ADR/ADRP values move with
// the image and are not tracked either. The finding is the branch
// alone, with the instruction that established the deciding fact shown
// first. A branch to the next instruction is check_branch_to_next's,
// and the conditions AL and NV decide nothing to report. Reported as
// "conditional branch that is never taken" and "conditional branch
// that is always taken".
bool check_branch_decided(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect a CSEL/CSINC/CSINV/CSNEG whose condition the path to it
// already decides, by the same three steps as the branch check above
// (the flag setter's operation alone, the compare with what is known
// of its register, the states earlier branches left). The select is
// then a MOV of the operand it picks -- Rn, or Rm through the else
// operation: ADD #1, MVN, NEG, or the constant when Rm is ZR -- that
// reads no flags. A select on flags a branch has already tested is
// left alone (kv_nzcv_branched): SpiderMonkey's Spectre string
// mitigation follows a branch with a CSEL on the same condition,
// decided on purpose. CSEL Rd, Rn, Rn is check_csel_self's, Rd = ZR a
// discarded result, AL/NV not conditions. A W select that picks Rd
// itself still zeroes bits 32..63, so it is deleted only where they
// are known zero already. Reported as "conditional select decided by
// known flags".
bool check_csel_decided(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);

// Detect the Armv8.0 exclusive-monitor retry loop and suggest the
// single Armv8.1 FEAT_LSE atomic (-m lse). Three shapes, matched
// with strict adjacency plus exact branch targets:
//   L: ldxr  x8, [x0]              L: ldxr x8, [x0]
//      add   x9, x8, x1               stxr w10, x1, [x0]
//      stxr  w10, x9, [x0]            cbnz w10, L
//      cbnz  w10, L                -> swp x1, x8, [x0]
//   -> ldadd x1, x8, [x0]
//   L: ldxr  x8, [x0]
//      cmp   x8, x1
//      b.ne  E                     -> mov x8, x1
//      stxr  w10, x2, [x0]            cas x8, x2, [x0]
//      cbnz  w10, L                   cmp x8, x1
//   E:
// The fetch-op's middle op picks the atomic: ADD -> LDADD,
// ORR -> LDSET, EOR -> LDEOR, BIC -> LDCLR (all direct),
// AND -> MVN + LDCLR, SUB -> NEG + LDADD, and ADD/SUB #imm12 ->
// MOV #imm + LDADD; the pre-op's scratch reuses the loop's
// computed-value register, which the rewrite proves dead anyway.
// Commutative ops accept either operand order; SUB/BIC need the
// loaded value on the left. The exclusive pair's ordering carries
// over exactly: LDAXR contributes the A suffix, STLXR the L. Every
// form is the official compiler mapping of the same C11 atomic op
// (GCC and LLVM emit the loop at -march=armv8-a and the LSE form at
// armv8.1+), which is the equivalence argument; the LSE forms are
// also wait-free where the loop can livelock under contention.
// Soundness gates: the fetch-op rewrite writes neither the computed
// value nor the store-exclusive status, so BOTH must be proven dead
// by the dual-register forward scan (armlint_advance_pending_lse);
// the swap and CAS shapes watch only the status, since SWP and CAS
// themselves produce the old value. The registers must be pairwise
// sane -- address and operand loop-invariant (not written inside
// the loop), no SP base, no ZR participants except the CAS shape's
// comparand and stored value (gc compares against WZR and stores
// WZR routinely), in-place computation (Rnew == Rold) accepted for
// the direct ops and excluded for the scratch-using ones (the
// scratch would collide with the atomic's own destination, a
// CONSTRAINED UNPREDICTABLE encoding). The CBNZ tests the status
// register at either width (the status write zero-extends) with
// target exactly the LDXR; a branch into the loop interior is
// suppressed by the central side-entry gate (entry at the LDXR
// itself is fine -- that is the loop's own back edge).
// CAS specifics: the CMP must be the shifted-register form at the
// exclusives' width (W compare over W exclusives is exact; an X
// compare over W exclusives would let the comparand's high bits
// veto a store that CAS would perform, and byte/half loops compare
// through a zero-extended 32-bit CMP that CASB/CASH cannot express,
// so only word and doubleword sizes match), the B.NE must exit to
// exactly the instruction after the CBNZ (both paths converge
// there, so one death scan covers both), and the status register
// may alias the loaded register (gc reuses REGTMP for both). The
// three-instruction rewrite MOV + CAS + CMP preserves the loop's
// entire visible exit state: CAS leaves the old value in the MOV'd
// scratch exactly where the loop left it, and the trailing CMP
// (operand order mirrored from the original) recomputes the same
// NZCV, so only the status register needs a death proof. The
// early-exit path also leaves the exclusive monitor armed where the
// rewrite does not, which well-formed code cannot observe (a STXR
// without a paired LDXR is CONSTRAINED UNPREDICTABLE). Diverging
// early exits (LLVM's CLREX tail), immediate-form comparands, the
// CBNZ-as-compare zero-expected shape, and MIN/MAX-shaped loops
// are recorded in TODO.md. Reported as "LDXR/STXR loop foldable to
// LSE atomic (LSE)".
bool check_lse_rmw(armlint_state *state, const cs_insn *insn,
                   size_t offset, armlint_finding *out);

// Dual-register death advancer for the deferred LSE-loop finding:
// commits once every watched register (the loop's computed value and
// store-exclusive status; the swap and CAS shapes watch the status
// only) is overwritten, discards on any read or control transfer,
// parallel to armlint_advance_pending_mz.
bool armlint_advance_pending_lse(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// PAC audit (opt-in, ARMLINT_AUDIT_PAC / -a pac): flag a return
// address spilled to the stack unsigned. pac-ret exists because a
// spilled x30 is the classic ROP target -- sign it before it leaves
// the register file and a stack overwrite faults at authentication
// instead of steering the return. A signed prologue therefore opens
// with PACIASP/PACIBSP before its save of x30; this check reports
// any SP-based x30 spill (STP pre-index or signed offset with either
// data register x30, STR unsigned offset or pre-index) with no
// signing hint in the same straight-line run: a 16-instruction
// window, reset by any control transfer, because real prologues sign
// first and never branch between the signing and the save (interposed
// callee-saved pairs are covered by the window). Leaf functions
// never spill x30 and so produce no findings. Out of scope: non-SP
// bases (a jmp_buf in setjmp is a real PAC surface but a different
// shape) and STP post-index (not a prologue store). The flag asserts
// the full-PAC contract; over a binary that never opted into pac-ret
// it reports every function's spill, by design -- which is why the
// driver arms this audit automatically only on arm64e Mach-O slices
// (which did opt in) and leaves plain arm64 to an explicit -a pac
// (see scan_macho in main.c). Reported as
// "LR spill without PACIASP/PACIBSP (PAC audit)".
bool check_pac_lr_spill(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);

// PAC audit twin for indirect control flow: flag every plain BR and
// BLR. In fully signed code, function-pointer transfers go through
// BRAA(Z)/BLRAA(Z), which authenticate the target register before
// branching; each raw BR/BLR is a JOP hazard. The output is an
// auditor's worklist, not an error list, and a jump-table classifier
// keeps compiler switch dispatch off it: the clang idiom
//   adrp xB,#pg ; add xB,xB,#off ; ldrsw xE,[xB,xI,lsl #2] ;
//   adr xA,#. ; add xT,xA,xE ; br xT
// computes its target as a PC-relative base plus a signed offset read
// from a table at a statically materialized (read-only) address --
// not a corruptible pointer -- so a BR to exactly that xT is
// dismissed. The match is strict-adjacency and conservative: the
// dangerous direction for an audit is hiding a real hazard, so only
// this exact five-producer shape is recognized. A BLR is never
// dismissed (a call has no jump-table form), nor is any BR whose
// register was not just computed by the idiom -- so linker veneers
// (adr+br, no table load) and the compact ldrb-scaled table variant
// stay flagged, as does any genuinely unclassified branch. The
// authenticated variants and RET differ in encoding and never match.
// Reported as "unauthenticated BR/BLR (PAC audit)".
bool check_pac_raw_indirect(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// The next rung of the same audit ladder: flag the zero-discriminator
// authenticated branches BRAAZ/BRABZ and BLRAAZ/BLRABZ. These
// authenticate their target, but against the constant-zero modifier,
// so the signature proves only "some pointer signed with this key and
// discriminator zero" -- and on arm64e that class is enormous, since
// the C ABI signs every plain function pointer IA+0 (the census shape:
// a loaded pointer, a NULL check, then BLRAAZ; or a signed epilogue
// tail-calling through BRAAZ). An attacker who can write the slot
// substitutes any other IA+0-signed pointer in the process, so this is
// the weakest live PAC form: one rung above raw BR/BLR (which prove
// nothing) and one below the diversified BRAA/BLRAA Xn, Xm forms,
// whose modifier -- typically the pointer's storage address, per
// __ptrauth address diversity -- narrows the substitution class to
// pointers signed for that one slot. Those diversified forms set
// Z = 1 (bit 24) and never match here, including with Xm = SP; RETAA/
// RETAB (SP-diversified by construction) are a different encoding
// entirely. Findings are worklist items, not errors: IA+0 is the ABI
// floor for interchangeable C function pointers, and each site is a
// candidate for a __ptrauth-qualified upgrade rather than a bug.
// Reported as "zero-discriminator authenticated BR/BLR (PAC audit)".
bool check_pac_zero_disc_indirect(armlint_state *state, const cs_insn *insn,
                                  size_t offset, armlint_finding *out);

// Immediate-misfit audit (opt-in, ARMLINT_AUDIT_IMM / -a imm): a
// MOVZ/MOVN/MOVK chain immediately followed by a consumer that has an
// immediate form -- ADD/SUB/ADDS/SUBS (and CMP/CMN), the logical ops
// (and TST), CCMP/CCMN, or a register-offset LDR/STR indexed by the
// constant -- whose encoding the value misses: not 0..0xfff or a
// 4 KiB multiple up to 0xfff000 (nor sign-crossed), not a bitmask
// immediate, outside imm5, outside the scaled imm12 / simm9 offset
// range. The operand rules are the sibling folds' (the constant in an
// immediate-capable slot, the other operand neither ZR nor the
// constant register), but the chain and consumer widths may differ: a
// W consumer reads the low half of an X chain exactly, and a W chain
// zero-extends into an X consumer. Zero and all-ones constants are
// skipped (the MOV #0 fold and the self-op identities own them).
//
// Unlike a fold nothing here can be rewritten in place -- the
// materialization is the cheapest spelling of that value -- so the
// finding is informational: the constant itself is the review item,
// and a renumbering that lands it inside the encoding turns every
// site into the immediate form. The detail names the nearest encodable
// neighbours, and the driver's summary tallies the audit's findings by
// value so the constants worth renumbering sort to the top. Emitted
// immediately (no liveness proof: a live constant register amortizes
// the materialization, but each consumer still pays for the register
// operand). Reported per consumer class as "MOV + ...: ... (imm
// audit)".
bool check_imm_misfit_audit(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Constant audit (opt-in, ARMLINT_AUDIT_CONST / -a const): the
// immediate-misfit audit's twin for the constants that encode. A
// MOVZ/MOVN/MOVK chain immediately followed by an add/sub, logical,
// conditional-compare or register-offset load/store consumer whose
// immediate form takes the value, under the misfit audit's operand
// rules. Reported at once, with no liveness proof: the MOV-chain
// folds report the subset of these sites whose constant register
// they prove dead (the two-for-one rewrites), and the audit counts
// every site, which is the population a compiler change reaches. The
// finding renders the consumer's immediate form with the chain kept,
// and the driver's summary tallies the audit by value. Reported as
// "MOV + ADD/SUB/CMP: constant has an add/sub immediate form (const
// audit)" and its three siblings.
bool check_const_audit(armlint_state *state, const cs_insn *insn,
                       size_t offset, armlint_finding *out);

// Correctness audit (opt-in, ARMLINT_AUDIT_CORRECTNESS / -a
// correctness): a memory access the architecture leaves UNPREDICTABLE
// or CONSTRAINED UNPREDICTABLE because two of its register fields
// name the same register:
//   * a load or store with writeback (pre- or post-indexed LDR/STR of
//     any size, LDRAA/LDRAB, LDP/LDPSW/STP) whose base is also a
//     general register it transfers, the base not being SP;
//   * LDP, LDPSW, LDNP, LDXP or LDAXP, general or vector, loading both
//     halves into one register;
//   * STXR/STLXR/STXP/STLXP of any size whose status register is also
//     a value stored or, not being SP, the base.
// A core may execute these as a NOP, as UNDEFINED, or with an UNKNOWN
// value in the register or in memory. Assemblers refuse most of them
// (clang's lets the same-register LDP with writeback, LDNP and LDXP
// through), so a finding points at a code generator that assembles
// for itself. It is a review item with no rewrite: the fix is a
// different register, and only the generator knows which.
//
// The registry entry sees the forms Capstone decodes (under Capstone
// 5, the stores and store-exclusives); check_instructions classifies
// the words it refuses by hand, so the load forms are found only
// through that entry point. check_instructions also walks the buffer
// first, from offset 0 and from each function symbol, along
// fall-through and direct branches, and a word the walk does not
// reach is not reported: that keeps the data in a text section from
// matching, at the cost of code entered only through an indirect
// branch. A caller that drives the registry itself has no such map
// and gets every match. Reported as "load
// with writeback into its own base (UNPREDICTABLE)", "store with
// writeback of its own base (UNPREDICTABLE)", "load pair into one
// register twice (UNPREDICTABLE)" and "store-exclusive status
// overlaps an operand (UNPREDICTABLE)".
bool check_unpredictable_overlap(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Correctness audit, second check: a read of something the procedure
// call standard does not carry across the call before it, with
// nothing in between having written it. Three findings.
//
// "condition flags read after a call left them undefined": after BL
// or BLR, a B.cond, CSEL-family, CCMP/CCMN, FCSEL, FCCMP (under a
// condition other than AL/NV) or ADC/SBC before any flag setter.
// Reported for every convention armlint knows of -- none returns a
// result in NZCV -- with one exception: a direct call whose callee is
// a straight-line fragment of at most 64 instructions ending in a
// return or a jump. LLVM's outliner makes such fragments out of code
// that sets the flags for its caller, or that sits between a compare
// and its branch.
//
// "scratch register read after an indirect call left it undefined (-m
// aapcs64)": after BLR, a read of x9..x17. "upper half of a
// callee-saved vector register read after an indirect call (-m
// aapcs64)": after BLR, a store of q8..q15 or a full-width
// three-register vector operation on one; the callee keeps d8..d15
// only. Both need ARMLINT_FEATURE_AAPCS64, since a JIT or Go keeps
// other conventions, and both are claimed for an indirect call only:
// a compiler that sees the callee of a direct call may know which
// registers it leaves alone and keep values in them (GCC's -fipa-ra,
// 93,005 such reads in Debian 13's binaries), and hand-written
// callers of hand-written callees do the same by agreement. A
// thread-local access is an indirect call that keeps every register;
// its two shapes are exempt (ELF's TLS descriptor sequence, and a
// call through a pointer loaded, within the eight instructions
// before, from offset 0 of what x0 then holds, which is Mach-O's
// getter and its descriptor), and so is arm64e's call of an import
// through its signed GOT slot, whose callee the compiler knows.
//
// The claim is straight-line: it ends at a write, at a branch target
// or function symbol (another path may arrive with the value set), at
// an unconditional branch or return, and at a word that does not
// decode; it survives the fall-through of a conditional branch. Reads
// are certain reads, decoded from the word's fields, because
// insn_reg_access errs toward a read. Call and reader must both be
// reached by the walk check_unpredictable_overlap describes. No
// rewrite: the fix is the instruction that should have set the value.
bool check_undefined_after_call(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Correctness audit, third check: a load-exclusive and the
// store-exclusive that follows it. The architecture promises that
// such a loop makes progress only if nothing between the two
// accesses memory or branches indirectly, and leaves a store of
// another size or to another address than the load CONSTRAINED
// UNPREDICTABLE. Four findings, each at the store-exclusive.
//
// "memory access between a load-exclusive and its store-exclusive":
// any load, store or prefetch in between, the spill of a register
// allocator run over an already expanded loop. "call between a
// load-exclusive and its store-exclusive": BL, BLR or SVC in between.
// "store-exclusive does not match its load-exclusive": another access
// size, a pair against a single, or another address. "store-exclusive
// with no load-exclusive before it": the store follows a function
// symbol, a call, a CLREX or another store-exclusive on an unbroken
// line with no branch target in it.
//
// The pairing is straight-line: a load-exclusive opens a region that
// the next store-exclusive within 64 instructions closes, and that an
// unconditional branch, a return, an undecodable word or another
// load-exclusive abandons; a conditional branch out of it (the exit
// of a compare-and-swap) does not. Another address is claimed only
// when proven, because compilers recompute the address into whatever
// register is free (add x0, sp, #128 ; ldaxr w0, [x0] ; ... ; add x2,
// sp, #128 ; stlxr w0, w1, [x2]): the store's base must have been set
// since the load by a 64-bit ADD/SUB immediate that takes the same
// source as the one just before the load with another offset, or
// that advances the load's own base. Load and store must both be
// reached by the walk check_unpredictable_overlap describes, which
// needs check_instructions. No rewrite.
bool check_exclusive_pair(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Correctness audit, fourth check: what a function owes its caller at
// a return. Five findings.
//
// "return with the stack pointer not restored (-m aapcs64)" and
// "callee-saved register not restored before return (-m aapcs64)":
// at a RET, sp is not where the function's entry found it, or one of
// x19..x29 or d8..d15 was stored to the stack, then written, and not
// loaded again on any path here. "return through a signed return address
// that was not authenticated": PACIASP (or the B-key, zero-modifier
// or PACIA x30, sp forms) and a plain RET with no authentication or
// strip between. "return address authenticated at another stack
// pointer than it was signed at": AUTIASP or RETAA with sp moved since
// the signing. "stack pointer moved off 16-byte alignment": ADD/SUB
// sp, sp, #imm or a writeback through sp by an amount that is not a
// multiple of 16, reported at the instruction with no path needed.
//
// The first four are computed by check_instructions before the scan
// (frm_analyze) and only reported here, so a caller that drives the
// registry itself gets the alignment finding alone. A function is
// the code from one entry of the reach walk to the next; the pass
// follows fall-through and in-function direct branches, tracking sp
// and x29 as offsets from sp at entry, the saved and written
// callee-saved registers, and the signing of x30, with disagreement
// at a join becoming unknown and unknown never reported. A direct
// call followed by another entry, padding or the end marks its callee
// as not returning; a return reached after a call with no part of an
// epilogue since is not judged; a direct call to straight-line code
// of at most 64 instructions (an outlined fragment) applies that
// code's effect on sp and the registers; and a function that is such
// code itself, or that another function branches into the middle of,
// is not judged at all. No rewrite.
//
// With unwind rows installed on the summary check_instructions is
// given (armlint_summary_set_unwind), the same pass compares them
// with its facts at every call of a function an FDE starts at, and
// three more findings come from here: "unwind information places the
// frame where the code does not" (the row's CFA, sp or x29 plus an
// offset, is not sp as the entry found it), "unwind information finds
// the return address where the code did not store it" (the row's slot
// for x30 is not that of the first store of x30, or the row has it in
// the register still) and "unwind information and the code disagree
// on whether the return address is signed". A fourth, "unwind
// information finds a callee-saved register where the code did not
// store it", is the second for x19..x29: the row's slot is neither of
// the first two places the code stored the register while it held
// the caller's value, no other row of the FDE gives the register
// that place (a call in a landing pad or in a separately wrapped arm
// is not a wrong table), and "still in the register" counts only
// once the function has written it. Only calls are compared, since a
// table built for exceptions need be right nowhere else, except that
// a rule given as an offset from sp is compared at every
// instruction; one finding a function. Not compared: a function
// whose first row is not CFA = sp, a call into an outlined fragment
// or through a TLS descriptor, a rule that is another register or an
// unread expression, and the signing after XPACLRI.
bool check_frame_consistency(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect a producer that provably zeros bits 63..P of its destination,
// followed -- directly or after instructions that leave the register
// alone -- by an in-place zero-extension consumer that clears bits
// >= C with P <= C: a no-op. Producers: any W-form data-processing
// write (P=32) and the W-form integer loads (P=8/16/32 by access
// width; the B/H/W LSE atomics, LDAPR and the load-acquire and
// load-exclusive forms too), with sharper value-derived thresholds --
// in both W and X form -- for UBFM (P from the field geometry,
// covering LSR/UBFX/UXTB/UXTH), AND/ANDS immediate (P = top set bit of
// the mask + 1), MOVZ (P = bit count of the known value), and
// CSINC Rd, ZR, ZR (CSET: P = 1). Consumers: an in-place UBFM with
// immr=0 of any width
// (UXTB/UXTH/UXTW and general UBFX #0, #C), an AND with a contiguous
// low mask (C = mask width), or MOV Wd, Wd (C = 32 via the W write).
//
// Each register keeps its own fact from its producer until anything
// writes it again (writeback bases, atomics and the other operands
// Capstone 5 leaves unflagged included), and every fact ends at a
// branch target, a call, an unconditional transfer, an exception or
// UDF, and the end of the region; a conditional branch keeps them,
// since the fall-through path keeps its registers. A consumer that
// changes nothing leaves the fact in place, so a second one reports
// against the same producer. The finding spans the producer through
// the consumer -- the central side-entry gate covers the gap too --
// and renders the gap as one elided line.
bool check_redundant_zext(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect an AND (immediate) or UBFX #0 (UXTB/UXTH among them) whose
// input the known-value engine behind check_branch_decided already
// confines to the mask, so the operation clears nothing:
//     tst  x9, #3           ; librustc_driver: a tagged pointer's tag
//     b.ne L                ; tested
//     and  x9, x9, #~3      -> delete (the tag bits are already 0)
//     and  w7, w7, #4       ; JavaScriptCore: a mask re-applied
//     adds w6, w6, #1       ; across unrelated work
//     b.vs L
//     and  w7, w7, #4       -> delete
// The input's possible bits are those its known-zero bits and its range
// leave open -- from a zeroing producer (an AND, a bitfield extract, a
// narrow or W-form load, a CSET), from the fall-through of a TST +
// B.NE, TBNZ or compare, from copies. In place the instruction deletes
// (a W form only when the register's top half is already zero, since it
// clears that too); out of place it becomes `mov Rd, Rn` at its width,
// which moves the same bits.
//
// A known value is check_const_fold's, an X-form keep-the-low-half mask
// out of place check_and_lo32_mov's, and a mask or extract right after
// the AND, bitfield operation or W-form copy that bounded its input is
// the pair folds' (the AND/extend chain, the shift + AND extraction);
// one right after an ORR or EOR immediate is this check's. An in-place
// zero-extension check_redundant_zext reports is that check's; this one
// runs just before it, so its per-register zeroing facts still describe
// the input. Reported as "AND/UBFX that known bits make a no-op", with
// the instruction that established the input's bits first.
bool check_and_known_noop(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect a sign-extending producer (LDRSB / LDRSH / LDRSW, or any
// SBFM: the SXTB / SXTH / SXTW aliases, ASR immediate, and the
// general SBFX / SBFIZ shapes, whose sign threshold follows from the
// field geometry) immediately followed by an SXTB / SXTH / SXTW
// consumer whose destination width matches the producer's and whose
// sign threshold is at least the producer's. The consumer is
// redundant: the producer already replicated the sign bit through the
// same upper bits.
bool check_redundant_sext(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// The mirror of the two redundant-extension checks: where they delete
// a second mask or extension that changes nothing, this deletes (or
// merges away) a FIRST one whose effect the second discards. A
// producer P -- AND #imm, UXTB/UXTH/UBFX #0, MOV Wd, Wm (AND-type,
// leaving Rs & mask), or SXTB/SXTH/SXTW/SBFX #0 (SXT-type,
// sign-extending a low field) -- immediately followed by a consumer C
// of P's destination -- AND/ANDS/TST #imm, UXT*/UBFX #0, SXT*/SBFX #0
// -- is one instruction when:
//   C reads only bits P passes through unchanged: C, reading Rs
//     and w8, w8, #0xff ; and w8, w8, #0x3f  -> and w8, w8, #0x3f
//     sxtw x0, w1 ; sxtb w0, w0              -> sxtb w0, w1
//     mov w0, w2 ; and x19, x0, #0x7fffffff  -> and x19, x2, #0x7fffffff
//   both are masks: one AND of their intersection, when it encodes
//     and w9, w20, #0xffffff00 ; and w9, w9, #0xffff -> and w9, w20, #0xff00
//   (in the W form when only W encodes it and C sets no flags, the W
//   write zero-extending; MOV #0 when the intersection is empty and C
//   sets no flags);
//   an SXT is followed by a wider SXT, or by a mask keeping all of it:
//   P's extension at C's width, or P writing C's destination.
// Each rewrite computes C(P(Rs)) exactly; ANDS/TST, which recompute
// N and Z from the same value at the same width, keep their flags.
//
// Excluded: a C that overwrites P's destination and changes nothing --
// check_redundant_zext's and check_redundant_sext's first arm's shape,
// whose rewrite deletes C instead (an ANDS is never deletable and
// merges into P) -- and an in-place SXT whose field an in-place
// zero-extension keeps, check_redundant_sext's second arm, decided
// with that arm's own decoders. ANDS producers (their flags would go
// with them), SP and ZR destinations, and ZR sources are left out.
//
// The rewrite deletes P, so its destination must be dead after C: a C
// that overwrites it proves that on the spot, and any other C defers
// through the forward register-liveness scan (defer_dead_mov). May
// co-fire with check_and_lo32_mov, which respells an X-form low-32
// mask as MOV Wd, Wn where this check deletes it. Reported as
// "AND/extend chain foldable to one".
bool check_and_ext_chain(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect a W-form shift or bitfield op -- ASR #n, LSL #n, SBFX with
// lsb > 0, SBFIZ -- followed by SXTW Xd of its result: the producer
// leaves bit 31 equal to its field's sign, so the pair sign-extends
// that field to 64 bits, which one X-form SBFX or SBFIZ of the
// producer's source does:
//   asr w1, w1, #11 ; sxtw x1, w1  -> sbfx x1, x1, #11, #21
//   lsl w8, w9, #3  ; sxtw x8, w8  -> sbfiz x8, x9, #3, #29
// The SXTW need not follow directly: gaps follow the field folds'
// rule (field_fold_gap_ok -- nothing in between reads or writes the
// producer's destination, writes its source, or branches). The
// rewrite deletes the producer, so an SXTW writing elsewhere defers
// the producer's destination through the forward register-liveness
// scan. SBFM #0 producers (SXTB/SXTH/SBFX #0) are check_and_ext_chain's.
// Reported as "W-form shift + SXTW foldable into SBFX/SBFIZ".
bool check_wshift_sxtw_fold(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Detect LSL Rd, Rs, #a immediately followed by LSR/ASR Rd, Rd, #b
// with b >= a. The pair extracts bits Rs[datasize-a-1 .. b-a] and
// zero- or sign-extends them; equivalent to a single UBFX/SBFX
// Rd, Rs, #(b-a), #(datasize-b).
bool check_lsl_lsr_to_ubfx(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Detect LSR or ASR Rd, Rs, #n immediately followed by AND Rd2, Rd,
// #((1<<w)-1) (any width 1..datasize-1). The pair extracts bits
// Rs[n+w-1 .. n] and zero-extends; equivalent to a single UBFX Rd2, Rs,
// #n, #w. For LSR the width is capped at datasize-n if the mask is
// wider than the LSR-fillable bits. For ASR the two shifts agree only
// below the sign-fill bits, so the pair folds only when n + w <=
// datasize, and a field reaching the top renders as UBFX's LSR alias
// (asr x4, x4, #63 ; and x4, x4, #1 -> lsr x4, x4, #63); reported as
// "ASR+AND foldable into UBFX". Rd2 = Rd kills the shift's result on
// the spot; any other Rd2 (not SP) defers through the forward
// register-liveness scan (defer_dead_mov), since the rewrite deletes
// the shift.
bool check_lsr_and_to_ubfx(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Mirror of check_lsr_and_to_ubfx for the opposite ("mask then
// shift-right") order. Detect AND Rd, Rs, #mask -- where mask is a
// single contiguous run of 1s [lo, hi] -- followed by LSR Rd, Rd, #n
// (the LSR reads and writes the AND's destination), directly or past a
// gap that leaves Rd unread and unwritten and Rs unwritten. The
// pair extracts Rs[hi .. n] (the run bits at or above the shift) into
// the low bits; equivalent to a single UBFX Rd, Rs, #n, #(hi+1-n).
//
// Foldable only when lo <= n <= hi: lo > n would leave the field above
// bit 0 (no single-UBFX form), and n > hi shifts the whole run out
// (a degenerate zero result). Replicated/rotated-wrapping masks are
// not single runs and are skipped. ANDS (flag-setting) is excluded.
bool check_and_lsr_to_ubfx(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// The left-shift mirror of the two checks above: an AND-low-mask, a
// zero-extension or an LSR followed by LSL Rd, Rd, #n (the LSL reads and
// writes the producer's destination), directly or past a gap as in
// check_and_lsr_to_ubfx.
//   and wd, ws, #((1<<w)-1) ; lsl wd, wd, #n -> ubfiz wd, ws, #n, #w
//     ((ws & low-w-bits) << n; width capped at datasize-n when it would
//      overflow), and
//   lsr wd, ws, #a ; lsl wd, wd, #a -> and wd, ws, #~((1<<a)-1)
//     (equal shifts clear the low a bits).
// A sign extension (SXTB/SXTH, W or X; SXTW) in front of the LSL is
// the signed twin, reported as "sign-extend + LSL foldable into
// SBFIZ":
//   sxtw xd, ws ; lsl xd, xd, #n -> sbfiz xd, xs, #n, #32
// with the same width cap. Its width must match the LSL's: a W-form
// extension clears the top half, where an X-form SBFIZ would carry
// the sign into it.
// LSR + LSL with unequal shifts has no single-instruction form -- the
// surviving field is neither low- nor zero-aligned -- and is not
// flagged. ANDS (flag-setting) is excluded by the low-mask decoder.
bool check_and_lsr_lsl_fold(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Detect MOV Xd, Xd encoded as ORR Xd, XZR, Xd, LSL #0 -- a literal
// no-op that reads and writes the same 64 bits. The W-form MOV Wd, Wd
// is NOT flagged here: it zero-extends X[63:32] and is handled as a
// consumer in check_redundant_zext.
bool check_mov_reg_self(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);

// Detect ADD/SUB (immediate) with imm = 0 and the non-flag-setting
// variant (S = 0). When Rd == Rn the instruction is a no-op; when
// Rd != Rn it is equivalent to MOV Rd, Rn. The SP encoding (Rd = 31
// or Rn = 31) is excluded because that's the canonical MOV-to/from-SP
// alias. The Rd == Rn case immediately following an ADR/ADRP with
// the same Rd is also excluded: that's the linker-resolved
// "page-relative addressing" pair where the offset happened to be 0,
// removable only by re-linking.
// Detect a non-flag-setting ADD/SUB (immediate) immediately followed
// by a second one that reads its destination -- two adjustments of the
// same register by constants, which one instruction can carry:
//
//   add x11, sp, #0x130 ; add x11, x11, #0x81 -> add x11, sp, #0x1b1
//   sub x8, x29, #0x100 ; add x8, x8,   #0x30 -> sub x8, x29, #0xd0
//
// ("ADD/SUB immediate chain foldable to one"). The kinds mix freely:
// each instruction contributes a signed amount and the fold renders
// whichever of ADD/SUB carries the sum, or MOV when they cancel.
//
// The sum must encode as ADD/SUB's 12-bit field, optionally shifted
// left by 12. That single gate also handles the compiler's own split
// of a wide constant (`add x8, x8, #0x1, lsl #12 ; add x8, x8, #0x20`)
// with no special case: the shifted form reaches only multiples of
// 4096, so a sum of 0x1020 fails and the already-minimal pair stays
// unflagged. Widths must agree -- a W-form producer zero-extends its
// 32-bit sum before an X-form consumer reads it, which 64-bit
// arithmetic on the original source does not reproduce.
//
// Both instructions must be non-flag-setting. An ADDS/SUBS producer
// cannot be deleted without losing its NZCV write; an ADDS/SUBS
// consumer is excluded for a subtler reason -- the folded instruction
// computes the same result but not the same flags, because C and V
// depend on the intermediate the fold erases.
//
// A zero adjustment on either side is not a chain but a redundant
// instruction, and check_add_sub_zero already reports it on its own
// terms; neither end opens or closes on one, so no window is reported
// twice.
//
// The rewrite deletes the producer, so its destination must be dead
// afterward: a consumer writing that same register kills it
// structurally (the dominant shape), and a fresh destination defers
// through the forward register-liveness scan. A producer writing SP
// (Rd = 31 in this encoding) never opens -- the stack pointer is never
// dead, since an asynchronous signal delivered between the two
// instructions observes the intermediate value.
//
// The shape is stack-address arithmetic: an object's frame offset is
// not a constant until the compiler assigns the frame layout, long
// after a field offset was fixed at instruction selection, so the two
// constants never meet a folding peephole. See TODO.md for the
// mechanism and the corpus measurements.
bool check_add_sub_imm_chain(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

bool check_add_sub_zero(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);

// Detect self-op identities: AND/ORR Rd, Rs, Rs (shifted-register,
// LSL #0, Rn == Rm) collapses to MOV Rd, Rs; EOR/SUB/BIC Rd, Rs, Rs
// collapses to MOV Rd, XZR (zero); ORN/EON Rd, Rs, Rs collapses to
// MOV Rd, #-1 (MOVN Rd, #0). Flag-setting variants (ANDS/SUBS/BICS)
// are skipped because the flag-set is the user's intent.
bool check_self_op(armlint_state *state, const cs_insn *insn,
                   size_t offset, armlint_finding *out);

// The vector twin of check_self_op: an ASIMD three-same operation whose
// two source registers are the same, so the result is a constant or the
// operand back.
//
//   eor v26.16b, v26.16b, v26.16b  ->  movi v26.2d, #0
//   and v0.16b,  v1.16b,  v1.16b   ->  mov  v0.16b, v1.16b
//   orr v0.16b,  v0.16b,  v0.16b   ->  delete
//
// EOR, BIC and SUB collapse to zero; AND and ORR give the operand back.
// ORN gives all-ones, a different rewrite, and is absent from the
// mining corpus. BSL/BIT/BIF share EOR's U bit but read the
// destination as a third source, so they are a different shape.
//
// One member must NOT be flagged: `orr Vd, Vn, Vn` with Rd != Rn is the
// canonical spelling of the vector MOV, emitted for every
// `mov vd.16b, vn.16b`. Only its in-place form -- writing a register
// its own value -- is a finding, and only at 16B: at 8B it zeroes bits
// 64..127, so deleting it is no rewrite. Counting the copies inflated
// a first pass over this shape from 353 to 2,158.
//
// Like the scalar check this is 1-for-1 with no liveness argument: the
// destination and its value are unchanged, nothing is deleted except in
// the in-place identity case, and no flags or memory are touched. What
// it buys is not size but issue: MOVI with a zero immediate is on
// Neoverse V2's "Zero Latency MOVs" list (section 4.12) and on Apple
// Firestorm's rename-eliminated set, while the self-op is on neither
// and occupies a vector pipe slot -- and, being in place at every site
// in the corpus, carries a false dependency on the register's own
// previous value. Neoverse N1's guide documents no such elimination, so
// this is "cheaper on newer cores, neutral on older", like
// check_and_lo32_mov.
bool check_vector_self_op(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// An ALU instruction whose Rm operand is the zero register, so the
// operation collapses to a copy, a constant, or a NOT:
//
//   orr w0, w1, wzr  ->  mov w0, w1        add/sub/eor/bic likewise
//   and w0, w1, wzr  ->  mov w0, wzr       mul likewise
//   orn w0, w1, wzr  ->  mov w0, #-1
//   eon w0, w1, wzr  ->  mvn w0, w1
//
// Rm is the deliberate side. Every CANONICAL degenerate spelling puts
// ZR in Rn instead -- `mov Rd, Rm` is `orr Rd, ZR, Rm`, `neg` is
// `sub Rd, ZR, Rm`, `mvn` is `orn Rd, ZR, Rm` -- so requiring Rm = 31
// with Rn != 31 keeps all of them out without special-casing the alias
// table. Rd = 31 is excluded too: that instruction writes nothing and
// belongs to the dead-ZR-destination candidate, which the corpus
// measures at zero.
//
// The S-variants are excluded because their flag write is a second
// result the rewrite would drop, and the shifted forms because a
// shifted ZR is still zero but is not what the swept population
// counted. 1-for-1 with no liveness argument, like the two self-op
// checks: same destination, same value, no flags or memory touched.
bool check_zr_operand_alu(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect UMOV of lane 0 -- umov w0, v1.s[0], umov x0, v1.d[0], and
// under ARMLINT_FEATURE_FP16 umov w0, v1.h[0] -- which move exactly
// the bits FMOV Wd, Sn / Xd, Dn / Wd, Hn already reach, Sn/Dn/Hn being
// views of the low bits of Vn. One instruction either way; FMOV uses a
// cheaper port on Apple cores. Confined to lane 0 because FMOV
// (general) can only address the low element, and to the H/S/D sizes
// because no FMOV reads a byte element.
bool check_umov_lane0_fmov(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Detect the two X-form spellings that keep only the low 32 bits --
// AND Xd, Xn, #0xFFFFFFFF and UBFX Xd, Xn, #0, #32 -- both of which
// compute what MOV Wd, Wn already computes, every W write zeroing the
// upper half. One instruction either way; the MOV is a rename on
// Neoverse rather than an ALU op. Excludes an SP destination (AND-imm
// reads Rd = 31 as SP, the rewrite as WZR), a ZR destination (dead
// outright), a ZR source (a zero materialization, not a truncation),
// and Rd == Rn, whose rewrite would read "mov Wd, Wd" -- a real
// truncation that looks deletable; check_redundant_zext owns the
// in-place cases that really are deletable.
bool check_and_lo32_mov(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);

// Detect CSEL Rd, Rn, Rn, cond -- the same-operand case where both
// branches of the conditional select produce Rn. The cond is
// irrelevant, the NZCV read is wasted, and the instruction is
// equivalent to MOV Rd, Rn. Only matches CSEL (op2 = 00); the other
// members of the family -- CSINC / CSINV / CSNEG -- have different
// "else" branches and are NOT identities when Rn == Rm.
bool check_csel_self(armlint_state *state, const cs_insn *insn,
                     size_t offset, armlint_finding *out);

// FP mirror of check_csel_self: FCSEL Vd, Vn, Vm, cond with Vn == Vm
// selects the same value on both branches, so the condition is
// irrelevant and the instruction is a register copy --
// FMOV (register). FCSEL is a pure bit-pattern select (no
// arithmetic, no NaN processing), and both FCSEL and FMOV zero the
// vector register above the written lane, so the rewrite is exact
// for the full 128 bits; the pointless NZCV read disappears too.
// Single and double precision only (half precision, FEAT_FP16, is
// not matched, consistent with the other FP checks); FP registers
// have no ZR/SP encoding, so no operand exclusions apply. Reported
// as "FCSEL same-operand identity".
bool check_fcsel_self(armlint_state *state, const cs_insn *insn,
                     size_t offset, armlint_finding *out);

// Detect the 3-instruction BFXIL synthesis pattern:
//   AND Rd, Rd, #~mask    ; clear Rd[w-1..0]
//   AND Rt, Rs, #mask     ; isolate Rs[w-1..0] into Rt
//   ORR Rd, Rd, Rt        ; combine
// (the two ANDs in either order). Equivalent to a single
// BFXIL Rd, Rs, #0, #w. Aliasing constraints: Rt != Rd (so the
// isolate doesn't clobber the cleared Rd in place), Rt != Rs (so
// the isolate doesn't modify the source), and Rs != Rd (the
// degenerate case where the source is the just-cleared register
// yields a no-op instead of BFXIL).
//
// The BFXIL/BFI rewrite writes only Rd and drops the isolate's temp Rt
// (it is never written by the rewrite). Emission is therefore deferred
// until the forward register-liveness scan (armlint_advance_pending_mz)
// proves Rt dead after the ORR; a downstream read of Rt before it is
// overwritten would make dropping the isolate unsound.
bool check_bfxil_synth(armlint_state *state, const cs_insn *insn,
                       size_t offset, armlint_finding *out);

// Detect the 2-instruction bitfield insert whose field reaches the top
// of the register, so the merged source needs no isolate -- the ORR's
// shift truncates it:
//   AND Rd, Rd, #((1<<k)-1)      ; ORR Rd, Rd, Rm, LSL #k
//     -> BFI   Rd, Rm, #k, #(W-k)
//   AND Rd, Rd, #~((1<<(W-k))-1) ; ORR Rd, Rd, Rm, LSR #k
//     -> BFXIL Rd, Rm, #k, #(W-k)
// Both instructions must write Rd in place, Rm must be neither Rd (the
// ORR would read the masked value) nor ZR (nothing is merged), and the
// AND's mask must be exactly the complement of the bits the shifted
// ORR overwrites -- a narrower mask clears a bit the insert would
// keep, a wider one keeps a bit the ORR merges into. The ORR
// overwrites the masked value on the spot, so no register is dropped
// and the finding reports immediately. Reported as "BFI synthesis via
// AND-ORR" and "BFXIL synthesis via AND-ORR".
bool check_and_orr_shift_bfi(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect MUL Rd, Rn, Rm (the MADD Rd, Rn, Rm, ZR alias) where one
// operand is set by an immediately preceding MOV chain (MOVZ/MOVN +
// optional MOVKs) to a constant C. The MUL is foldable to a single
// shifted-register instruction when C is a small step from a power
// of two:
//   C = 2^N (N >= 1)     -> LSL Rd, R<other>, #N
//   C = 2^N + 1 (N >= 1) -> ADD Rd, R<other>, R<other>, LSL #N
// The 2^N - 1 case is intentionally not folded: AArch64 has no single
// shifted-register form computing x*(2^N - 1) directly --
// SUB Xn, Xn, Xn, LSL #N gives x*(1 - 2^N), the negation -- so the
// rewrite needs two instructions (LSL+SUB or SUB+NEG), at parity with
// MOV+MUL in instruction count. The MOV chain's width (W vs X) must
// match the MUL's; MUL is commutative, so either Rn or Rm may be the
// MOV destination. ZR as Rd or as the "other" operand is excluded, as
// is the surviving operand being the MOV destination itself
// (MUL Rd, Xc, Xc): the rewrite would still read the constant
// register, so the MOV could never be deleted.
//
// Runs before check_movz_movk_bitmask in the registry: that check
// closes the MOV chain on any non-MOV instruction, so ours must
// inspect state->mov_active first.
bool check_mul_strength_reduce(armlint_state *state, const cs_insn *insn,
                               size_t offset, armlint_finding *out);

// Detect MNEG Rd, Rn, Rm (the MSUB Rd, Rn, Rm, ZR alias) where one
// operand is set by an immediately preceding MOV chain to a constant
// C. The MNEG is foldable to a single shifted-register instruction
// for three families of constants:
//   C = 1                -> NEG Rd, R<other>
//   C = 2^N (N >= 1)     -> NEG Rd, R<other>, LSL #N
//   C = 2^N - 1 (N >= 2) -> SUB Rd, R<other>, R<other>, LSL #N
// The 2^N - 1 family is the elegant complement of MUL's 2^N + 1:
// SUB Xd, Xn, Xn, LSL #N computes x*(1 - 2^N) = -x*(2^N - 1), exactly
// what MNEG needs.
//
// 2^N + 1 (N >= 1) is NOT folded: the rewrite -((x << N) + x) is two
// instructions (ADD-shifted then NEG, or SUB+NEG), at parity with
// MOV+MNEG.
//
// Same plumbing as check_mul_strength_reduce -- runs before
// check_movz_movk_bitmask so the MOV chain state is still active.
// Shares its exclusions, including the surviving operand being the
// MOV destination itself (MNEG Rd, Xc, Xc).
bool check_mneg_strength_reduce(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Detect UDIV Rd, Rn, Rm where Rm is set by an immediately preceding
// MOV chain to a constant C that is a power of two (C = 2^N, N >= 1).
// The pair folds to a single shift:
//   mov xc, #2^N ; udiv xd, xn, xc  ->  lsr xd, xn, #N
// Width (W vs X) of the MOV chain must match the UDIV.
//
// UDIV is NOT commutative, so unlike the MUL strength reduction only
// the divisor (Rm) can come from the MOV; an Rn-from-MOV match would
// be a reciprocal-multiply problem, not a shift. Non-pow2 divisors
// have no single-instruction shift rewrite and are excluded.
//
// SDIV is intentionally NOT included: SDIV by 2^N is not equivalent
// to ASR by N on negative dividends (SDIV rounds toward zero; ASR
// rounds toward -inf), so the fold would be incorrect.
//
// C == 0 is degenerate (UDIV by zero produces 0 on AArch64, no trap)
// and C == 1 is the identity case; both are excluded. Rd == ZR
// discards the result and Rn == ZR makes the dividend always zero --
// different idioms, not strength reduction. The dividend must also
// not be the MOV destination itself (UDIV Rd, Xc, Xc): the LSR
// rewrite would still read the constant register, so the MOV could
// never be deleted.
//
// Runs alongside check_mul_strength_reduce / check_mneg_strength_reduce
// before check_movz_movk_bitmask so the MOV chain state is still
// active.
bool check_udiv_strength_reduce(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Detect ADD/ADDS/SUB/SUBS (shifted-register, LSL #0) where one
// operand is set by an immediately preceding MOV chain to a constant
// C that fits the AArch64 ADD/SUB immediate form (12-bit imm with
// optional LSL #12: C in [1, 0xFFF] or C a multiple of 0x1000 with
// C/0x1000 in [1, 0xFFF]). The pair folds to a single immediate-form
// instruction:
//   mov xc, #C ; add  xd, xn, xc -> add  xd, xn, #C
//   mov xc, #C ; adds xd, xn, xc -> adds xd, xn, #C
//   mov xc, #C ; sub  xd, xn, xc -> sub  xd, xn, #C
//   mov xc, #C ; subs xd, xn, xc -> subs xd, xn, #C
// CMP and CMN (S-variant with Rd == ZR) are rendered as the aliases.
//
// A NEGATIVE constant whose magnitude fits the encoding folds
// sign-crossed into the opposite consumer (add <-> sub, adds <->
// subs, cmp <-> cmn), reported as "MOV + ADD/SUB foldable to
// sign-crossed immediate form":
//   mov xc, #-5 ; add xd, xn, xc -> sub xd, xn, #5
// The crossing is exact for every flag, not just the result:
// SUBS Rn, Rm with Rm = -C computes Rn + NOT(-C) + 1 = Rn + C, the
// identical 65-bit sum as ADDS Rn, #C, so N, Z, C and V agree
// bit-for-bit (and symmetrically for ADDS of a negative). MOVN
// chains reach these values naturally.
//
// ADD is commutative so either Rn or Rm may be the MOV destination;
// SUB requires Rm == mov_rd (Rn == mov_rd would need a reverse-
// subtract, which AArch64 does not encode in a single instruction).
// Width of the MOV chain (W vs X) must match the ADD/SUB's. C == 0 is
// excluded -- that pattern is the MOV-to-Rn or no-op case already
// handled by check_add_sub_zero. ZR as the non-mov operand is also
// excluded (it makes the ADD/SUB degenerate), as is the surviving
// operand being the MOV destination itself (ADD Rd, Xc, Xc, or
// CMP/SUB of Xc against itself): the immediate rewrite would still
// read the constant register, so the MOV could never be deleted.
//
// Runs alongside check_mul_strength_reduce / check_mneg_strength_reduce
// before check_movz_movk_bitmask so the MOV chain state is still
// active when the consumer is examined.
bool check_mov_add_sub_imm_fold(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Detect ADD/SUB (shifted-register, LSL #0, not the flag-setting
// forms) where one operand is set by an immediately preceding MOV
// chain of two or more instructions to a constant C below 2^24 that
// no single ADD/SUB immediate encodes. The chain and the ADD fold to
// two immediate ADDs, the high 12 bits with LSL #12 and then the low
// 12 bits:
//   mov w9, #0xdeb8 ; movk w9, #0x1, lsl #16 ; add x21, x0, x9
//     -> add x21, x0, #0x1d, lsl #12 ; add x21, x21, #0xeb8
// The constant is the one the ADD/SUB reads: a W chain zero-extends
// into an X consumer, and a W consumer reads an X chain's low half.
// A negative constant whose magnitude is below 2^24 splits into the
// opposite operation (add <-> sub), exactly modulo 2^width. Only the
// non-flag-setting forms split: each of two instructions would set
// the flags of its own partial sum. The operand rules are
// check_mov_add_sub_imm_fold's (SUB takes the constant in Rm only;
// the other operand is neither ZR nor the constant register). A chain
// check_movz_movk_bitmask reports -- a bitmask immediate, or longer
// than its value needs -- is left to it, a bitmask ORR and the ADD
// being two instructions as well.
//
// The rewrite deletes the chain, so the finding emits at once when
// the ADD/SUB overwrites the constant register and otherwise waits
// for the forward scan of defer_dead_mov to prove that register dead.
// Runs before check_movz_movk_bitmask so the MOV chain state is still
// active.
bool check_mov_add_sub_split(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect a logical shifted-register op (LSL #0) where one operand is
// set by an immediately preceding MOV chain to a constant C, and the
// constant the immediate form needs is a valid AArch64 bitmask
// immediate at the consumer's width. The pair folds to the immediate
// form. For the direct (N = 0) ops the immediate is C itself:
//   mov xc, #C ; and  xd, xn, xc -> and  xd, xn, #C
//   mov xc, #C ; orr  xd, xn, xc -> orr  xd, xn, #C
//   mov xc, #C ; eor  xd, xn, xc -> eor  xd, xn, #C
//   mov xc, #C ; ands xd, xn, xc -> ands xd, xn, #C   (TST when Rd=ZR)
// The N = 1 ops (BIC/ORN/EON/BICS) compute Rn op NOT(Rm), so when the
// constant is the inverted operand the NOT folds into it -- the
// rewrite is the direct-form immediate with ~C:
//   mov xc, #C ; bic  xd, xn, xc -> and  xd, xn, #~C
//   mov xc, #C ; orn  xd, xn, xc -> orr  xd, xn, #~C
//   mov xc, #C ; eon  xd, xn, xc -> eor  xd, xn, #~C
//   mov xc, #C ; bics xd, xn, xc -> ands xd, xn, #~C  (TST when Rd=ZR)
// (BICS and ANDS-immediate set identical NZCV: N/Z from the result,
// C = V = 0.) is_bitmask_immediate is the encodability predicate;
// values 0 and the all-ones-at-width are not bitmask immediates, so
// the trivial-constant cases naturally skip on either side.
//
// AND/ORR/EOR/ANDS are commutative, so either Rn or Rm may be the MOV
// destination; BIC/ORN/EON/BICS invert Rm only, so the constant must
// be Rm (Rn from the MOV computes C op ~Rm, which has no immediate
// form). The surviving operand must not be the MOV destination itself
// (the rewrite would still read the constant register, so the chain
// could never be deleted); ZR as the non-MOV operand is excluded
// (degenerate). The two families report distinct finding names.
//
// Where no one immediate encodes the constant, two may, as LLVM's
// AArch64MIPeepholeOpt splits it: an AND/ANDS/TST constant into two
// masks whose intersection it is, an ORR/EOR constant into two disjoint
// runs of ones (~C for the inverting forms).
//   movz w16, #0x10 ; movk w16, #0x4, lsl #16 ; tst w17, w16
//       -> and w16, w17, #0x7fff0 ; tst w16, #0xfffc001f
// TST writes no register, so its first mask goes to the constant's.
// Not when one instruction builds the constant, nor when known bits
// make one mask do (check_mov_logic_known_bits). Reported as "... foldable
// to two logical immediates".
bool check_mov_logic_imm_fold(armlint_state *state, const cs_insn *insn,
                              size_t offset, armlint_finding *out);

// The same MOV + AND/ANDS (or BIC/BICS) shape when the constant is not
// a bitmask immediate but the known-value engine confines the other
// operand, so one is equivalent: a result bit where the input is known
// zero is zero whatever the mask says, so those mask bits are free.
//     and  w8, w8, #7        ; w8 is at most three bits
//     mov  w9, #5
//     and  w9, w8, w9        -> and w9, w8, #0xfffffffd
// The constant must agree with the chain's on every bit the input may
// have set; among the encodable immediates that do, the one with the
// fewest differing bits is suggested. ORR and EOR have no free bits
// (the input's zero bits pass the constant's through). A known value
// is check_const_fold's, a bitmask constant check_mov_logic_imm_fold's,
// and a result that is always zero a MOV #0. Reported as "MOV +
// AND/TST that known bits make a bitmask immediate", with the
// instruction that bounded the input first.
bool check_mov_logic_known_bits(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Detect a MOV chain materializing INT_MIN or INT_MAX at the
// compare's width, compared for equality and branched on:
//   MOV Xc, #INT_MIN ; CMP Xn, Xc ; B.EQ/B.NE target
//     -> CMP XZR, Xn ; B.VS/B.VC target
// The consumer may instead be a CSEL-family select on eq/ne (its
// condition becomes vs/vc; one that writes the constant register
// settles that proof itself), or a CCMP on eq/ne that also compares
// against the constant register: that one becomes CCMP XZR, Rn (or
// CCMN Rn, #1 for INT_MAX) with Z of its failure flags moved to V, and
// its own eq/ne consumer, the next instruction, closes the shape. A
// CCMP that only reads the flags is not taken: its reader, a branch
// as a rule, would end the register scan unproven.
//   MOV Xc, #INT_MAX ; CMP Xn, Xc ; B.EQ/B.NE target
//     -> CMN Xn, #1  ; B.VS/B.VC target
// No CMP immediate encodes either value, but signed overflow selects
// each exactly: 0 - x overflows only for x == INT_MIN and x + 1 only
// for x == INT_MAX, so the overflow flag of a compare against zero or
// against one is the equality test. The pair stays a flag-setting
// compare and a conditional branch, which fuse where cmp/b.cond fuse,
// and the constant is never materialized. The constant may sit in
// either CMP slot; the other operand is neither ZR nor the constant
// register, and the chain and CMP widths match. Only B.EQ/B.NE
// qualify; the ordered conditions need the subtraction. Every other
// constant is refused: the general eor Xc, Xn, #C ; cbz Xc form for
// any bitmask immediate is a size win that costs an issue slot on
// fusing cores, and stays a TODO.md candidate for an opt-in class.
// Emission is deferred on two proofs at once -- NZCV dead after the
// branch (the new compare sets N, Z and C from a different
// subtraction) and the constant register dead (the chain is deleted)
// -- on the fall-through by armlint_advance_pending_bvs, and at the
// branch's target first (nzcv_dead_at_target, reg_dead_at_target).
// Reported as
// "MOV + CMP + B.EQ/NE against INT_MIN/INT_MAX foldable to
// B.VS/B.VC". Runs before check_movz_movk_bitmask so the chain state
// is still active at the CMP.
bool check_mov_cmp_branch_bvs(armlint_state *state, const cs_insn *insn,
                              size_t offset, armlint_finding *out);

// Detect a field extracted with a mask and compared against a constant
// that does not fit the compare immediate, while the constant shifted
// down by the mask's trailing zeros does:
//   and  w9, w22, #0xfc00 ; mov w11, #0xd800 ; cmp w9, w11 ; b.eq L
//     -> ubfx w9, w22, #10, #6 ; cmp w9, #0x36 ; b.eq L
// The AND and the chain are found through the known-value engine as
// the CMP registers' last writers, in either order, with nothing
// between that touches either register or branches. Both compare
// operands are multiples of 2^tz, so Z and C are unchanged, and N and V
// too unless the mask reaches the sign bit, when the branch must use
// an equality or unsigned condition. The consumer may also be a
// CSEL-family select (its condition is unchanged) that reads neither
// register; one that writes either settles that proof itself.
// Deferred on three proofs (armlint_advance_pending_bvs): NZCV, the
// constant register and the masked register (which now holds the
// shifted field) dead after the consumer -- and at a B.cond's target,
// proven before the deferral opens. Reported as "AND +
// MOV + CMP of a masked field foldable to UBFX + CMP #imm".
bool check_and_mov_cmp_ubfx(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// V8-cage fold (feature-gated: ARMLINT_FEATURE_V8CAGE / -m v8).
// A MOV chain materialising a 32-bit constant C that is then merged
// into the pointer-compression cage base with a direct 64-bit
// ORR Rd, X28, X<C> folds to a single ADD Rd, X28, #C when C encodes
// as an ADD immediate (12 bits, optionally LSL #12) -- the dominant
// V8 JIT pattern for loading read-only roots (undefined = cage + 0x11
// and friends). ORR equals ADD here only because the cage base is 4GB
// aligned (operands share no set bits); nothing in the encoding proves
// that, so the check stays off without the feature bit. Bitmask-
// immediate constants are excluded (the sound MOV + ORR fold above
// already reports them); the MOV chain must die, proven by the same
// deferred liveness scan as the other MOV folds.
bool check_mov_cage_orr_add(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Detect a register MOV (ORR Rd, ZR, Rm) whose source was materialised
// by the immediately preceding one-instruction MOV chain (a lone MOVZ
// or MOVN, no MOVKs), where the moved value is itself materialisable
// by one instruction at the consumer's width:
//     movz w1, #0x1
//     orr  w2, wzr, w1     -> mov w2, #0x1
// The copy costs the same as rematerialising but adds a register
// dependency. Unlike the immediate folds above, both instructions
// remain -- the constant register typically stays live (e.g. both
// registers are outgoing call arguments homed by a compiler's move
// resolver) -- so no deadness condition applies and nothing defers:
// the rewrite is value-equivalent and dependency-free. A 64-bit copy
// of a W chain reads the zero-extended value (a W write zeroes the
// upper half); a 32-bit copy of an X chain reads the low half; in
// both cases the value is re-checked for one-instruction encodability
// (MOVZ, MOVN or logical immediate) at the consumer's width.
// Zero-valued chains are left to the MOV #0 check; multi-instruction
// chains keep the copy (rematerialising would cost more), which also
// excludes linker-patched MOVZ+MOVK address sequences whose lint-time
// value is not final.
bool check_cheap_const_copy(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Detect two adjacent register copies where the second reads the
// first's destination -- a chain that serialises otherwise-independent
// copies:
//     mov x1, x0
//     mov x24, x1          -> mov x24, x0
// A copy is the canonical GPR MOV (ORR Rd, ZR, Rm, LSL #0; copies from
// ZR are constant materialisations owned by other checks, self-copies
// by the self-MOV check) or an FP FMOV Sd, Sn / Dd, Dn. Both copies
// remain and only the second's source operand changes, so no deadness
// condition applies and nothing defers -- this is the dependency-
// quality shape a compiler's parallel move resolver emits when it
// redirects later copies of a fanned-out value at the copy just made.
// The second copy may read at most the width the first wrote (an X or
// D read of a W or S copy would observe the zeroed upper half, which
// the original source does not hold). The X copy-back
// MOV Rb, Ra ; MOV Ra, Rb is reported separately as a deletable no-op;
// its W and FP variants are skipped (the second copy also zeroes the
// register above what it writes -- FMOV Dd bits 64..127 of Vd -- and
// the chain rewrite degenerates to a self-MOV). A chain of three or
// more copies reports one finding per rewritable link.
bool check_reg_copy_chain(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect an integer load whose value a register copy moves elsewhere,
// the loaded register dead afterwards:
//     ldr w0, [sp, #0x2c]
//     mov x22, x0            -> ldr w22, [sp, #0x2c]
// The load writes the copy's destination itself and the copy goes. Any
// non-writeback, non-atomic LDR/LDRB/LDRH/LDRSB/LDRSH/LDRSW (unsigned
// or unscaled immediate, or register offset) qualifies; an X copy of
// any of them, a W copy only of one that writes Wt. Up to two
// instructions may sit between if they leave both registers alone and
// transfer no control. The loaded register's death defers through the
// forward register-liveness scan (defer_dead_mov).
bool check_load_copy_fold(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect an in-place ADD/SUB immediate on a register the previous
// instruction copied -- the consumer can read the copy's source
// instead and the copy deletes:
//     mov x19, x29
//     sub x19, x19, #0x48    -> sub x19, x29, #0x48
// The deadness argument is structural: the consumer overwrites the
// destination, adjacency rules out an intervening read, and the
// central side-entry gate covers a branch onto the consumer, so
// nothing defers. Producers are the canonical ORR copy and the
// SP-read alias ADD Rd, SP, #0 (`mov Rd, sp`), whose source drops
// into ADD/SUB's own Rn = 31-is-SP encoding; SP-writing movs stay out
// because the transient SP value is architecturally observable. An X
// consumer of a W copy is rejected (zeroed upper half); #0 consumers
// belong to the ADD/SUB #0 check; the S-variants are excluded with
// the shared non-flag-setting decoder.
bool check_copy_add_sub_fold(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect a MOV to SP whose value the very next instruction overwrites
// without reading it:
//     mov sp, x20
//     sub sp, x20, #0x10     -> delete the mov
// Dead at the data-flow level; reported as a single-instruction
// window, since deleting the first instruction of the pair is
// unaffected by a side entry onto the overwriter. The rewrite is
// advisory for SP: the kernel writes signal frames below SP, so the
// transient the deletion removes is load-bearing, and whether the
// older SP value still covers live data is the runtime's
// stack-discipline invariant -- the finding text carries that caveat.
// Producers are the MOV (to SP) alias ADD/SUB SP, Rn, #0; killers are
// ADD/SUB immediate writing SP without reading it. A killer with #0
// is itself the next producer, so duplicate-sync runs report one
// finding per dead link.
bool check_sp_mov_overwritten(armlint_state *state, const cs_insn *insn,
                              size_t offset, armlint_finding *out);

// Detect an instruction that writes a value its destination already
// holds -- local value numbering over straight-line code:
//     add  x16, x0, x2
//     ...checks that write none of the three...
//     add  x16, x0, x2       -> delete
//     cmp  x26, #5 ; b.lo L ; strb w19, [x8, #4]
//     cmp  x26, #5           -> delete (NZCV unchanged)
//     mov  x19, x0 ; ldr x1, [x1, #0x18] ; cbz x1, L
//     mov  x0, x19           -> delete (x0 still equals x19)
//     mov  x16, #0xfc30 ; add x4, x25, x16 ; ldr x2, [x29, x17]
//     mov  x16, #0xfc30      -> delete
// Every GPR, SP and NZCV carries a value number, equal numbers meaning
// equal values. A pure data-processing instruction -- ADD/SUB,
// logical, move-wide, bitfield, EXTR, CSEL family, ADC/SBC, the
// compares and CCMP, multiply, divide, variable shift, CRC32, the
// 1-source group, ADR/ADRP -- numbers its result from its operation
// word with the register fields cleared plus its inputs' numbers (and
// NZCV's, if it reads the flags); an X-form MOV or ADD/SUB #0 takes its
// source's number; a result constants determine (MOVZ/MOVN, MOVK, an
// immediate logical or ADD/SUB of a known value, ADR/ADRP) is numbered
// by its value, so any spelling of a constant matches any other. When
// the destination -- and NZCV, for a flag setter -- already carries the
// number the instruction would give it, the instruction changes nothing
// and deletes. ADR/ADRP values move with the image, so they are
// numbered apart from absolute constants; their findings are reported
// separately, as "ADR/ADRP of an address its register already holds",
// because they are the linker's or the assembler's doing rather than
// the compiler's: two symbols placed on one page (a relink fix, ld64's
// AdrpAdrp optimization hint), or go's assembler rematerializing a page
// into REGTMP for every access.
//
// A value-integrity scan: anything that may write a slot gives it a
// fresh number (insn_gpr_write_mask's conservative GPR writes, SP
// writes and writebacks, any NZCV writer the flag classifier or
// Capstone admits), and a region ends -- every number fresh -- at a
// branch target (a side entry arrives with values the region never
// produced; this check deletes the SECOND instruction, so side entries
// are the binding constraint), after B/BL/BR/BLR/RET, exceptions, UDF,
// and every system instruction but NOP, BTI, the barriers and MRS.
// Conditional branches do not end it: the fall-through keeps its
// registers. Keys are compared whole, never hashed, so two different
// computations never share a number; the region remembers 64, and one
// forgotten when its probe run fills costs only findings.
//
// Left to the checks that own them, so no instruction is reported
// twice: a self-MOV (check_mov_reg_self), an in-place ADD/SUB #0
// (check_add_sub_zero, which also knows the relink-only ADRP + ADD #0
// pair), an in-place low-mask AND or MOV Wd, Wd (check_redundant_zext,
// whose known bits and this check's constants often agree), an
// adjacent X copy-back (check_reg_copy_chain), an adjacent
// repeated MOV to SP (check_sp_mov_overwritten), a compare right after
// the flag setter it repeats (check_subs_cmp_redundant), and a
// repeated compare whose earlier twin nothing read (check_dead_compare
// deletes that one). A MOVK that changes nothing, and a MOVZ/MOVN the
// next word continues with a MOVK, are never reported: a JIT's patch
// site is a fixed-length move-wide sequence whose placeholder halfwords
// match until patched (JSC's moveWithPatch). For the same reason a
// whole MOVZ/MOVK chain rebuilding a constant its register holds is not
// a finding. FP and SIMD registers are not numbered.
//
// Reported as one instruction, with the instruction the destination got
// its value from as the first line. Co-fires with the folds that delete
// a MOV of a constant, the MOV #0 fold chief among them: a MOV that
// rematerializes a value its register holds can draw both this deletion
// and that fold (5,280 sites in the 166.6M-instruction corpus), and a
// fold's deadness proof may accept this check's recompute of the same
// constant as the overwrite that kills an earlier MOV. Each rewrite is
// sound alone, not both together. Reported as "register already holds
// the recomputed value".
bool check_value_recompute(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Detect a pure register write whose value is overwritten before any
// instruction reads it, on the straight-line path after it:
//     add  x4, x25, x16      ; JavaScriptCore Baseline
//     ldur x2, [x29, #-0xa8]
//     mov  x16, #0x3898
//     add  x4, x25, x16      -> delete the first ADD
//     sub  w4, w4, #8        ; SpiderMonkey Ion
//     ldr  w4, [x10, #4]     -> delete the SUB
// The producer is any GPR write check_value_recompute decodes -- the
// ADD/SUB, logical, move-wide, bitfield, EXTR, CSEL, ADC/SBC,
// multiply, divide, shift, CRC32 and 1-source classes, ADR/ADRP --
// except a flag setter (its NZCV would need its own proof), an SP
// write (check_sp_mov_overwritten's, with the signal-frame caveat), a
// write of x29 or x30 (the frame record: an asynchronous unwinder or
// profiler reads it between any two instructions, and gc's prologue
// sets x29 twice on purpose), a MOVK or the MOVZ/MOVN its next word
// continues (a JIT's patch site), a recompute of the value the
// register already holds (check_value_recompute deletes that one), and
// GCC's stack-protector clear -- the MOV #0 its canary templates end
// with (ldr xN, <guard> ; str xN, <slot> | subs xA, xA, xN ;
// mov xN, #0), which wipes the guard from the register on purpose.
// The scan behind it is the forward register-liveness scan the
// deferred folds use, per register: a read keeps the value live, an
// overwrite that does not read it proves it dead, and anything that
// leaves straight-line code -- any branch (BC.cond included), a call,
// a return, an exception instruction (a system call reads argument
// registers Capstone does not list), UDF, a system instruction but
// NOP/BTI/the barriers -- or LIVENESS_WINDOW instructions without an
// answer leaves it unproven.
// An overwrite that recomputes the value the register already holds
// leaves the pair to check_value_recompute, which deletes the second
// instead: one of the two can go, not both.
//
// Deleting the FIRST instruction needs no side-entry gate: a path that
// enters between the two never executed it, and the path through it
// reaches the overwrite with no read on the way, so the finding is one
// instruction wide (as check_sp_mov_overwritten's). A decoded
// instruction's reads and write are exact, so only the others reach
// the classifier. The finding is reported at the overwrite; when one
// instruction kills two pending writes (an LDP), the second follows on
// the next instruction, or from armlint_flush at the end of a region.
// Reported as "register write overwritten unread".
bool check_dead_write(armlint_state *state, const cs_insn *insn,
                      size_t offset, armlint_finding *out);

// Detect an ALU instruction every input of which is a known value
// (from the known-value engine behind check_branch_decided), so its
// result is a constant too:
//     mov  w8, #0           ; librustc_driver: a constant tail
//     and  w0, w8, #1       ; duplication put in front of the
//                           ; bool's zero-extension -> mov w0, #0x0
//     mov  w1, #0
//     lsl  w4, w1, #3       -> mov w4, #0x0
// When the constant is one instruction -- a MOVZ, a MOVN or a logical
// immediate at the instruction's width -- the instruction becomes that
// MOV: one for one, with no input to wait on, and often the last read
// of the register holding the constant, whose producer then dies (the
// dead-write check sees that once the rewrite is applied). When the
// register already holds the result, whatever its width, the
// instruction deletes. The classes folded are those the engine
// evaluates: ADD/SUB in every form, the logical forms, the bitfield
// moves (BFM with its destination known too), EXTR, the multiplies,
// divides and variable shifts, the CSSC min/max and the 1-source group;
// not flag setters or readers, ADR/ADRP, or move-wide instructions. A
// value known only from a MOVK sequence is never an input (a JIT's
// patch site), nor is SP.
//
// Left to the checks that own them: a recompute of the value the
// register holds (check_value_recompute), a copy (check_cheap_const_copy
// for a copy of a constant), ADD/SUB #0 (check_add_sub_zero), a Rs, Rs
// operation (check_self_op), Rm = ZR (check_zr_operand_alu), an
// in-place zero-extension (check_redundant_zext), and a logical
// immediate from ZR, which is how a constant is spelled. The folds of a
// MOV'd constant into one operand (MOV + ADD/SUB immediate, MOV + logic
// bitmask, MOV + shift, MUL strength reduction) can see the same
// instruction when all its inputs are known; each rewrite is sound
// alone. Reported as "operation on known values foldable to MOV #imm"
// and "operation on known values leaves its register unchanged", with
// the instructions that established the inputs' values first.
bool check_const_fold(armlint_state *state, const cs_insn *insn,
                      size_t offset, armlint_finding *out);

// Detect a CSET whose 0/1 result is re-compared against zero for a
// conditional select while the original comparison is still in the
// flags -- the zero-test's flags are then a pure function of the
// condition:
//     cset w8, lt
//     cmp  w8, #0
//     csel w0, w1, w2, eq   -> drop the cmp; csel w0, w1, w2, ge
// Z after the zero-test is (temp == 0) = NOT cond, so an EQ consumer
// remaps to the inverted CSET condition and NE to the condition
// itself; any other consumer condition reads the manufactured N/C/V
// bits and is not foldable. All zero-test forms qualify (CMP #0,
// CMP ZR, CMN #0, CMN ZR, TST Rn, Rn -- only Z feeds EQ/NE and it
// agrees across them), at either width (the temp is zero-extended).
// The consumer is the CSEL family (CSEL/CSINC/CSINV/CSNEG, which
// includes the CSET/CINC/CINV/CNEG aliases) adjacent to the
// zero-test; the zero-test itself may trail the CSET by a bounded gap
// of instructions that neither write NZCV nor overwrite the temp
// (reads of either are harmless), so the shape survives interleaved
// scheduling. Deleting the zero-test kills no register, so no
// register-deadness proof applies; instead the re-tested flags must
// die unread after the verified consumer, proven by the pending_crc
// NZCV scan, and the finding's span covers CSET through consumer so
// the central gate rejects side entries anywhere inside. The CSET itself always stays
// (its value fed the deleted compare and typically other uses). This
// is the shape a compiler emits when a materialized condition feeds a
// conditional select: it re-tests the boolean rather than reusing the
// comparison's flags.
bool check_cset_recompare(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect a MOV chain materialising a constant C in [0, 31], immediately
// followed by a register-form conditional compare whose Rm is the
// constant. The compare folds to its immediate form, making the MOV
// dead:
//   mov x8, #5 ; ccmp x0, x8, #0, ne -> ccmp x0, #5, #0, ne
// Same for CCMN; the nzcv literal and condition carry over verbatim.
//
// The conditional compare is not commutative: only Rm has an immediate
// slot, so Rn from the chain is not folded (a reversed compare has no
// encoding). The chain's width (W vs X) must match the compare's. The
// surviving Rn must not be the constant register (the rewrite would
// still read it) nor ZR (a degenerate compare-against-zero idiom).
// imm5 is unsigned, so a non-negative C folds only in [0, 31]; a
// NEGATIVE constant whose magnitude fits imm5 folds sign-crossed into
// the opposite compare (ccmp <-> ccmn), reported as "MOV + CCMP/CCMN
// foldable to sign-crossed immediate form" -- the NZCV agree exactly
// (when the condition holds, the compare of -C and the opposite
// compare of #C perform the identical 65-bit sum; when it fails both
// set the carried-over #nzcv literal).
//
// A conditional compare writes only NZCV and never kills the constant
// register, so the finding always defers through the forward
// register-liveness scan (defer_dead_mov) until mov_rd is provably
// dead. Runs before check_movz_movk_bitmask so the chain state is
// still active.
bool check_mov_ccmp_imm_fold(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect a MOV chain materialising exactly 1, immediately followed by
// a CSEL with the constant in either operand slot. CSINC's else-branch
// is Rm + 1, so the 1 is reproduced by incrementing ZR:
//   mov w8, #1 ; csel wd, w8, wn, cc -> csinc wd, wn, wzr, !cc
//   mov w8, #1 ; csel wd, wn, w8, cc -> csinc wd, wn, wzr, cc
// The then-slot form inverts the condition (the 1 moves to the else
// branch); the else-slot form keeps it. When the surviving operand is
// ZR the rewrite is the CSET alias (cset wd, cc / cset wd, !cc
// respectively -- the condition under which the result is 1), the
// common bool-materialisation shape spelled through a constant
// register.
//
// Only CSEL proper (op2 = 00) matches; CSINC/CSINV/CSNEG have
// different else-branches. AL/NV conditions are excluded
// (ConditionHolds treats both as always-true, so the select is a
// plain MOV and the then-slot inversion would still be taken), as are
// Rd = 31 (a discarded select) and a CSEL reading the constant in
// both slots (the same-operand identity, check_csel_self's shape).
// Widths must match (both W or both X), consistent with the other
// integer MOV-chain folds.
//
// The rewrite deletes the MOV. A select whose destination IS the
// constant register overwrites it at the consumer itself and reports
// immediately; otherwise the finding defers through the forward
// register-liveness scan (defer_dead_mov) until the constant register
// is provably dead. Runs before check_movz_movk_bitmask so the chain
// state is still active. Reported as "MOV #1 + CSEL foldable to
// CSINC/CSET".
//
// A materialised all-ones folds identically through CSINV (else
// branch ~Rm: mov w8, #-1 ; csel wd, wn, w8, cc ->
// csinv wd, wn, wzr, cc; ZR surviving operand -> the CSETM alias),
// reported as "MOV #-1 + CSEL foldable to CSINV/CSETM". All-ones is
// width-dependent (0xFFFFFFFF for a W chain), unlike the zero fold's
// width-agnostic value, so the width gate does real work here.
bool check_mov_csel_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// A CSEL of two constants where one is the other plus one, its
// complement or its negation: mov x16, #5 ; mov x17, #6 ;
// csel x0, x16, x17, eq -> csinc x0, x16, x16, eq (CSINV for the
// complement, CSNEG for the negation). The MOV chain is the constant
// that goes and the known-value engine proves the one that stays; a
// chain in the then slot inverts the condition. Zero, one and all-ones
// are left to the folds against ZR. Defers through defer_dead_mov
// unless the select overwrites the chain's register. Reported as "MOV
// + CSEL of two constants foldable to CSINC/CSINV/CSNEG".
bool check_mov_csel_const_pair(armlint_state *state, const cs_insn *insn,
                               size_t offset, armlint_finding *out);

// Detect a MOV chain materialising a shift amount, immediately
// followed by a variable shift (LSLV/LSRV/ASRV/RORV -- spelled
// lsl/lsr/asr/ror with a register amount) whose Rm is the constant
// register. Every variable shift has an immediate-form twin (the
// UBFM/SBFM aliases; EXTR for ROR), so the pair folds:
//   mov w8, #5 ; lsl wd, wn, w8 -> lsl wd, wn, #5
// The register form shifts by UInt(Rm) MOD datasize, so the folded
// immediate is the chain's value reduced modulo 32/64 (a chain of
// #67 feeding a 64-bit shift folds to #3); a residue of 0 shifts by
// nothing -- a register copy, not a shift -- and is left alone as
// degenerate. The shifted operand Rn must not be the constant
// register (the rewrite would still read it) nor ZR (a constant),
// Rd = 31 (a discarded shift) is excluded, and the chain's width
// must match the shift's, consistent with the other integer
// MOV-chain folds.
//
// The rewrite deletes the MOV; the immediate and register shift
// forms cost the same. A shift whose destination IS the constant
// register overwrites it at the consumer and reports immediately;
// otherwise the finding defers through the forward register-liveness
// scan (defer_dead_mov) until the constant register is provably
// dead. Runs before check_movz_movk_bitmask so the chain state is
// still active. Reported as "MOV + variable shift foldable to
// immediate shift".
bool check_mov_shift_fold(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect a MOV chain materialising a power of two, immediately
// followed by a MADD/MSUB whose multiplier (either multiply operand;
// the multiply commutes) is the constant register. The multiply
// becomes the consumer's shifted-register operand:
//   mov x8, #8 ; madd xd, xn, x8, xa -> add xd, xa, xn, lsl #3
//   mov x8, #8 ; msub xd, xn, x8, xa -> sub xd, xa, xn, lsl #3
// A multiplier of 1 (N = 0) folds to the plain ADD/SUB. This is the
// non-ZR-accumulator complement of the MUL/MNEG strength reductions:
// Ra = 31 is the MUL/MNEG alias and stays with those checks. Same
// win as theirs -- the multiply leaves the multiplier pipe (2-3
// cycle latency, limited throughput) for a single-cycle shifted ADD
// -- plus the deleted MOV.
//
// Exclusions: Rd = 31 (result discarded); the accumulator must not
// be the constant register (the rewrite still reads it); the
// surviving multiply operand must not be the constant (a
// constant-squared shape) nor ZR (a zero product -- the pair is a
// register copy). The chain's width must match the MAC's. Deadness
// follows the MOV-chain family: a MAC whose destination IS the
// constant register reports immediately, otherwise emission defers
// through the forward register-liveness scan (defer_dead_mov). Runs
// before check_movz_movk_bitmask so the chain state is still
// active. Reported as "MOV + MADD/MSUB foldable to shifted
// ADD/SUB".
bool check_mov_madd_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect the unsigned remainder-by-power-of-two idiom spelled through
// a divide: a MOV chain materialising 2^N, an adjacent UDIV taking it
// as divisor, and an adjacent MSUB reconstructing the remainder:
//   mov x8, #16 ; udiv x9, x1, x8 ; msub x9, x9, x8, x1
//     -> and x9, x1, #0xf
// dividend - (dividend / 2^N) * 2^N is dividend mod 2^N, and UDIV's
// truncation is the flooring the identity needs for unsigned values,
// so a single AND with 2^N - 1 (always a valid bitmask immediate)
// replaces all three instructions -- and retires one of the slowest
// A64 operations. The MSUB's multiply commutes (quotient and constant
// in either operand); its accumulator must be the original dividend,
// which the adjacent pair provably left unmodified. The signed
// (SDIV) idiom does NOT fold: for negative dividends the flooring
// AND disagrees with SDIV's truncation.
//
// Deadness: the rewrite deletes the MOV, the UDIV and the MSUB,
// leaving two temporaries -- the quotient and the constant. The
// MSUB's own destination kills one structurally (compilers reuse the
// quotient register); the forward register-liveness scan
// (defer_dead_mov) gates the other. A fresh destination would need
// two proofs at once and is conservatively skipped. The existing
// MOV + UDIV -> LSR check never double-reports on this shape: its
// own dead-constant scan sees the MSUB re-read the constant and
// discards.
//
// Exclusions at the UDIV: the quotient must be a fresh register
// (xq == dividend clobbers what the MSUB re-reads; xq == the
// constant clobbers the divisor; ZR operands are degenerate), the
// dividend must not be the constant or ZR, N = 0 (dividing by 1) is
// the identity, and all widths must match. Reported as "remainder by
// power of two foldable to AND".
bool check_udiv_msub_remainder(armlint_state *state, const cs_insn *insn,
                               size_t offset, armlint_finding *out);

// Detect a scalar FMUL (S or D) immediately followed by an in-place
// FNEG of its destination; the pair is a single FNMUL:
//   fmul d0, d1, d2 ; fneg d0, d0 -> fnmul d0, d1, d2
// FNMUL's pseudocode is FPMul followed by FPNeg of the ROUNDED
// product -- negation is a pure sign flip, applied after rounding and
// raising nothing -- so the fold is bit-exact in every FPCR rounding
// mode with identical FPSR exceptions, NaNs included: both spellings
// apply the same FPNeg to the same FPMul result. The unsound sibling
// is deliberately not matched: negating an OPERAND first computes
// round(-(a*b)), which differs from -(round(a*b)) under the directed
// rounding modes (FNMUL is the latter).
//
// The FNEG must read the FMUL's destination (Rn == the product
// register). An FNEG that overwrites it in place (Rd == Rn) proves
// the intermediate product dead structurally and reports
// immediately; a fresh destination defers through the FP/vector
// register liveness scan (armlint_advance_pending_fp) until the
// product register provably dies. All three scalar writes zero the
// vector register above the written lane, so the final 128-bit state
// is identical. Half precision (FEAT_FP16) is not matched, consistent
// with the FMOV folds. No aliasing exclusions are needed: the rewrite
// reads the FMUL's own sources at the FMUL's position, and even
// in-place multiplies (Rd among the sources) read before writing in
// both spellings. Reported as "FMUL + FNEG foldable to FNMUL".
bool check_fmul_fneg_fold(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect a scalar FSUB (S or D) immediately followed by an FABS of
// its destination; the pair is a single FABD:
//   fsub d0, d1, d2 ; fabs d0, d0 -> fabd d0, d1, d2
// FABD's pseudocode is FPSub followed by FPAbs of its result, which
// is what the pair computes, in that order: the same rounding, the
// same NaN and the same FPSR flags. All three write the whole vector
// register, zero above the lane. An FABS in place ends the
// difference's register on the spot; one into another register defers
// through the FP/vector register liveness scan until the difference's
// register is dead. Half precision is not matched. Reported as
// "FSUB + FABS foldable to FABD".
bool check_fsub_fabs_fold(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect an int-to-FP conversion routed through a GPR: a plain
// unsigned-offset LDR W/X immediately followed by a width-matched
// SCVTF/UCVTF of the loaded register. Loading into the FP register
// and converting in-SIMD performs the identical conversion without
// the cross-register-file transfer:
//   ldr w8, [x1] ; scvtf s0, w8 -> ldr s0, [x1] ; scvtf s0, s0
//   ldr x8, [x1, #8] ; ucvtf d0, x8 -> ldr d0, [x1, #8] ; ucvtf d0, d0
// Same instruction count; the win is the transfer. The GPR-source
// conversions pay a several-cycle GPR -> FP move on current cores
// (it rides the load pipes on Apple's, the M0 pipe on Neoverse), and
// Apple's CPU optimization guide recommends exactly this rewrite.
// The loaded GPR is freed too.
//
// Exactness: the rewrite performs the identical memory access (same
// address, same size), converts the same 32/64-bit integer value
// under the same FPCR rounding with the same FPSR exceptions, and
// both spellings zero the vector register above the written lane.
// Widths must match on both sides -- only int32 -> single and
// int64 -> double have in-SIMD twins; there is no cross-width scalar
// conversion -- so mixed pairs (scvtf d0, w8), the byte/halfword
// loads and the sign-extending loads never fold. Half precision
// (FEAT_FP16) is excluded by the shared decoder. Rt = 31 (a
// discarded load) does not open.
//
// The rewrite stops writing the GPR entirely, so the loaded register
// must be dead afterward; the conversion writes only an FP register
// and can never kill it, so the finding always defers through the
// forward register-liveness scan (defer_dead_mov). The load may have
// an immediate offset in either spelling or a register offset -- the
// FP load has the same address forms, so the address carries over as
// written; the writeback forms are left alone. Reported as "load + SCVTF/UCVTF via GPR foldable to FP load
// + convert".
bool check_ldr_cvtf_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect a PC-relative literal load (LDR Wt/Xt/St/Dt, <label>) whose
// pooled value has a single-instruction immediate materialisation:
//   ldr w0, <literal holding 0x2a>       -> mov w0, #0x2a
//   ldr d0, <literal holding 1.5>        -> fmov d0, #1.5
// GPR values fold when MOVZ/MOVN/bitmask-immediate encodable (the
// forms the assembler accepts for mov Rd, #imm); FP values when
// FMOV-imm8 encodable (VFPExpandImm in reverse, via fp8_encodable).
// An LDRSW literal materialises the SIGN-EXTENDED value and folds
// when that is mov-encodable at X width. A Q literal folds when the
// 128-bit pattern has an integer MOVI/MVNI spelling
// (q_movi_spelling: halves equal, then 16B/8H/4S LSL+MSL/2D
// byte-mask, smallest element first; the FP-vector immediates are
// not attempted). PRFM is not a load and never folds.
//
// The first binary-aware check: the literal is PC-relative, so the
// check reads the pooled bytes out of the scanned buffer itself
// (armlint_state_set_buffer). A target outside the buffer -- an
// out-of-section pool -- is silently skipped, as is everything when
// no buffer was provided.
//
// A one-for-one rewrite: same destination register, no other
// register or flag touched, and the loaded value is reproduced
// exactly, so the finding emits immediately with no liveness proof.
// What it saves: the memory access -- load-use latency and a cache
// line -- plus the pool slot when nothing else references it.
// Reported as "LDR literal foldable to MOV/FMOV immediate".
bool check_ldr_literal_const(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect an ADR whose materialised address is consumed once by the
// adjacent instruction, where the consumer has a direct PC-relative
// form of its own:
//   adr x8, L ; ldr x8, [x8]   -> ldr x8, L    (LDR (literal))
//   adr x16, L ; br x16        -> b L          (direct branch)
// The load form covers every literal-capable width -- LDR W/X,
// LDRSW, and SIMD&FP S/D/Q; byte/halfword loads have no literal
// form -- at zero offset, and performs the identical access without
// the address ever existing in a register. Encodability gates: the
// literal's word-scaled imm19 is anchored at the LOAD's PC (one
// instruction after the ADR's), so the target must be 4-byte
// aligned and the re-anchored displacement must still fit +/-1MB
// (it can fall off the low edge when the ADR named exactly -1MB).
// The rewrite deletes the ADR, so the address register must be dead:
// a load destination that IS the address register kills it
// structurally; otherwise the finding defers through the forward
// register-liveness scan. The target may lie outside the scanned
// buffer -- the fold never reads the pointed-to data, so no buffer
// is required at all.
//
// The branch form's rewrite range is a non-issue (B reaches
// +/-128MB, strictly covering ADR's +/-1MB), but BR never writes the
// address register and the linear liveness scan cannot follow the
// branch, so v1 folds only x16/x17 (IP0/IP1): the ABI reserves them
// as veneer scratch, and code at the target is not entitled to
// receive values in them across exactly this shape. The general-
// register case would need liveness at the TARGET, future work. BLR
// is excluded outright -- a callee legitimately receives registers,
// x8 (the indirect-result pointer) in particular. ADRP does not
// open (page arithmetic, a different fold); ADR to XZR is a dead
// write. Reported as "ADR + load of its target foldable to LDR
// (literal)" / "ADR + BR foldable to direct branch".
bool check_adr_fold(armlint_state *state, const cs_insn *insn,
                    size_t offset, armlint_finding *out);

// CSSC synthesis checks (gated on ARMLINT_FEATURE_CSSC; silent
// otherwise). Armv8.9/9.4 Common Short Sequence Compression gives
// single instructions for idioms the base ISA spells in two:
//
//   cmp x1, x2 ; csel x0, x1, x2, gt -> smax x0, x1, x2
//     (GE/GT pick the larger -- the equal case selects equal values,
//     so both work -- LT/LE the smaller, HS/HI and LO/LS the
//     unsigned twins; swapped CSEL operands flip the direction. Of
//     the register compares only the plain shifted-register LSL #0
//     one with distinct operands opens.)
//   cmp w1, #10 ; csel w0, w1, w9, lo -> umin w0, w1, #10
//     (a compare against an immediate, where the CSEL's other
//     register is known to hold that immediate, by the known-value
//     engine, or is ZR and the immediate 0. The immediate must fit
//     the CSSC form: -128..127 signed, 0..255 unsigned. CMN #n
//     compares against -n, for the signed forms. The register that
//     holds the constant is left as it is.)
//   cmp x1, #0 ; cneg x0, x1, mi -> abs x0, x1
//     (raw CSNEG with both sources the compared register and cond in
//     {PL, GE, GT}: the condition holds exactly for r >= 0, or r > 0
//     where the r = 0 else-branch still yields -0 = 0.)
//   rbit x0, x1 ; clz x0, x0 -> ctz x0, x1
//     (counting leading zeros of a bit reversal counts trailing
//     zeros of the original.)
//
// The MAX/MIN and ABS rewrites DELETE the compare and set no flags,
// so they defer through an NZCV-death scan (a dedicated shared slot,
// armlint_advance_pending_cssc; classify_liveness is exactly right
// because any later flag reader must discard). CTZ involves no flags
// and uses the standard register deferral: a CLZ destination that IS
// the reversed register kills it structurally.
//
// The fourth check folds the NEON popcount round trip:
//
//   fmov d0, x0 ; cnt v0.8b, v0.8b ; addv b0, v0.8b ; fmov w0, s0
//     -> cnt x0, x0
//
// (the W-source chain likewise, to cnt Wd, Wn). All vector stages
// must run in place on ONE register with strict adjacency; the 8B
// and 16B forms of CNT/ADDV both match (the opening FMOV zeroed the
// upper half, so the extra lanes contribute zero), and the closing
// transfer may read the S or D view (ADDV zeroed everything above
// byte 0) into any GPR. CSSC CNT counts at the source's width; the
// count fits any destination view and both spellings zero above it,
// so the final GPR state is identical. A ZR source never opens (the
// FP-zeroing idiom). The rewrite deletes all four instructions and
// never writes the vector register, and no stage can kill it
// structurally (the close writes a GPR), so emission always defers
// through the vector-register liveness scan
// (armlint_advance_pending_fp). Reported as "NEON popcount foldable
// to CNT (CSSC)".
bool check_cssc_minmax(armlint_state *state, const cs_insn *insn,
                       size_t offset, armlint_finding *out);
bool check_cssc_abs(armlint_state *state, const cs_insn *insn,
                    size_t offset, armlint_finding *out);
bool check_cssc_ctz(armlint_state *state, const cs_insn *insn,
                    size_t offset, armlint_finding *out);
bool check_cssc_popcount(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// NZCV-death advancer for the deferred CSSC findings, parallel to
// armlint_advance_pending_zs.
bool armlint_advance_pending_cssc(armlint_state *state,
                                  const cs_insn *insn,
                                  size_t offset, armlint_finding *out);

// NZCV-death advancer for the deferred sign-shift finding
// (check_cmp_cset_sign), parallel to armlint_advance_pending_cssc.
bool armlint_advance_pending_sgn(armlint_state *state,
                                 const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Compare-and-branch synthesis (gated on ARMLINT_FEATURE_CMPBR;
// silent otherwise). Armv9.6 FEAT_CMPBR -- optional from Armv9.5 --
// adds CB<cc>, which compares and branches in one instruction and
// writes no flags, so the compare in front of a conditional branch
// disappears:
//
//   cmp x1, x2 ; b.gt L   -> cbgt x1, x2, L
//   cmp w0, #10 ; b.ls L  -> cbls w0, #0xa, L
//
// ("CMP + B.cond foldable to compare-and-branch (CMPBR)"). CB<cc>
// spells its condition into the mnemonic, and the ten it can express
// -- EQ/NE, the signed GT/GE/LT/LE, and the unsigned HI/HS/LO/LS --
// are exactly the conditions a CMP's flags define as a comparison of
// the two operands, so each maps across unchanged. MI/PL/VS/VC read
// flags no comparison of values reproduces and AL/NV are not
// conditions; none opens.
//
// Only the two compare spellings CB mirrors open: shifted-register
// with LSL #0 (`cmp Rn, Rm`) and immediate with sh = 0
// (`cmp Rn, #imm12`). A shifted or extended-register compare, CMN,
// and TST have no CB counterpart. `cmp Rn, XZR` normalizes to the
// immediate form so no suggestion has to name a zero register, and
// Rn = 31 never opens (SP in the immediate form, which CB cannot
// encode; a degenerate XZR compare in the register form).
//
// Two encoding limits gate emission. CB's comparand is an unsigned
// 6-bit field: EQ/NE/GT/LT/HI/LO reach 0..63 directly, while GE/HS
// (assembled as CBGT/CBHI of imm-1) reach 1..64 and LE/LS (CBLT/CBLO
// of imm+1) reach 0..62. And CB's imm9 is a +-1KB reach where
// B.cond's imm19 had +-1MB: the CB sits at the compare's address, 4
// bytes ahead of the branch, so the displacement it must encode is
// imm19 + 1 words.
//
// A zero comparand is left to the baseline folds rather than reported
// twice: check_cmp_zero_branch already turns EQ/NE (and HI/LS, which
// reduce to them once the compare pins C = 1) into CBZ/CBNZ and GE/LT
// into TBZ/TBNZ of the sign bit, none of which needs an extension.
// After a zero compare HS is always taken and LO never, so neither is
// a fold. GT and LE are what remains, and they are genuinely new: no
// baseline instruction tests "> 0" or "<= 0" in one word.
//
// The rewrite deletes the compare and CB writes no flags at all, so
// the old NZCV must go unread on BOTH edges of the branch. The
// fall-through half is the usual deferred scan
// (armlint_advance_pending_cbr). The taken half is proven too, not
// assumed as the CBZ/CBNZ and TBZ/TBNZ folds assume it: this fold's
// producer is a general two-register compare, which is exactly what a
// compiler reuses across a branch -- clang's three-way comparator
// branches twice off one CMP, and its second branch sits at the
// first's target. So emission also requires a forward scan starting
// at the target to reach a flag overwrite (or a call or return, past
// which the PCS makes the flags caller-clobbered) before any reader.
// That scan reads the scanned buffer, so the check is silent without
// one -- check_instructions always supplies it.
bool check_cmpbr_fold(armlint_state *state, const cs_insn *insn,
                      size_t offset, armlint_finding *out);

// NZCV-death advancer for the deferred compare-and-branch finding,
// parallel to armlint_advance_pending_cssc.
bool armlint_advance_pending_cbr(armlint_state *state,
                                 const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect a CMP/CMN Rn, #imm12 (unshifted) followed by one or more
// CCMP/CCMN Rn, #imm5 on the same register at the same width -- up to
// ARMLINT_FINDING_LINES - 1 compares -- and then, directly, a B.cond or
// a CSEL/CSINC/CSINV/CSNEG, where one CMP/CMN Rn, #imm12 under some
// condition decides exactly what the chain decides under the reader's:
//     cmp w9, #0xfe ; ccmp w9, #0x15, #0x0, ne ; b.eq L
//         -> cmp w9, #0x15 ; b.eq L       (x != 254 && x == 21)
// The equivalence is decided exactly: each compare's flags change only
// at a few boundaries of the compared value, so evaluating the chain
// and a candidate at all of them, and their neighbours, compares the
// two predicates over the whole range. The candidate constant, its
// CMP/CMN spelling and the reader's condition may all change; a
// compare with zero under EQ/NE ahead of a branch renders as
// CBZ/CBNZ. A chain whose predicate is constant is left alone.
//
// Only the reader's condition survives the rewrite, so NZCV must die
// unread after the reader: on the fall-through by the deferred scan
// (armlint_advance_pending_ccc), and for a branch at its target too,
// by the scan nzcv_dead_at_target also runs for check_cmpbr_fold,
// before the deferral opens -- so, like that check, it is silent
// without a scanned buffer. The finding spans the chain and the
// reader. Reported as "CMP + CCMP chain decidable by one compare".
bool check_ccmp_chain(armlint_state *state, const cs_insn *insn,
                      size_t offset, armlint_finding *out);

// NZCV-death advancer for the deferred chain finding, parallel to
// armlint_advance_pending_cbr.
bool armlint_advance_pending_ccc(armlint_state *state,
                                 const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect two conditional branches a conditional compare can merge:
// a B.cond, directly after it a CMP/CMN that a CCMP/CCMN can repeat
// (an unshifted immediate up to 31, or a plain register), and directly
// after that a second B.cond, where either both branches go to one
// place (OR):
//     b.eq L ; cmp w8, #13 ; b.eq L   -> ccmp w8, #13, #4, ne ; b.eq L
// or the first skips the second's compare and branch (AND):
//     b.lt S ; cmp w1, #5 ; b.lt L ; S:
//         -> ccmp w1, #5, #0, ge ; b.lt L
// The CCMP takes the first branch's slot and compares under the
// complement of its condition; when the first branch would have been
// taken it supplies the flags under which the second branch's condition
// holds (OR) or fails (AND) instead, so the second branch goes where the
// first did. One instruction and one branch fewer per link, and a chain
// of n compares folds link by link: the branch that closes one finding
// opens the next.
//
// Only one exit sees the constant flags where the first branch's own
// flags used to arrive -- the shared target for OR, the fall-through
// for AND -- so NZCV must die unread there, by the scan at a target
// nzcv_dead_at_target runs for the CMPBR fold (the other exit is
// reached through the real compare alone, whose flags the CCMP
// reproduces exactly). The finding spans the two branches and the
// compare, so a branch onto the compare or the second branch rejects
// it at the side-entry gate; one onto the first branch is harmless,
// since the CCMP tests what it tested. A zero test in either slot is
// left to the checks that own it -- the CBZ/CBNZ and TBZ/TBNZ folds,
// or the decided-branch check -- under every condition but GT and LE.
// Silent without a scanned buffer. Reported as "B.cond + CMP + B.cond
// foldable into CCMP + B.cond".
bool check_bcond_cmp_bcond(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);
// Detect a conditional branch over a single instruction that a
// conditional select spells in one: B.cond to the instruction after
// next, then a MOV of a register or of #0, #1 or #-1, an ADD #1 of a
// register to itself, a NEG or an MVN in place:
//     cmp x10, x9 ; b.ge L ; mov x10, x9 ; L:
//         -> cmp x10, x9 ; csel x10, x10, x9, ge
//     fcmp s1, s0 ; b.ge L ; mov w0, #0 ; L:
//         -> fcmp s1, s0 ; csel w0, w0, wzr, ge
//     b.ls L ; add x7, x7, #1 ; L:   -> cinc x7, x7, hi
// The select keeps Rd under the branch's condition, as the taken branch
// did, and otherwise produces what the skipped instruction produced:
// CSEL of the register or ZR, CSINC/CSINV of ZR for #1 and #-1, and the
// CINC/CNEG/CINV aliases (CSINC/CSNEG/CSINV of Rd with itself) under
// the inverse condition. Two instructions become one and a branch
// disappears; nothing else changes, since none of the seven forms
// writes NZCV or can fault, so no liveness proof is needed -- with one
// exception: a W-form select writes Wd on the keep path too, zeroing
// the top half of Xd where the skipped instruction left it alone, so a
// W form folds only when check_redundant_zext's facts say that half is
// already zero (a W-form write or narrow load of Xd, nothing writing it
// since), which is why this check precedes that one in the registry.
// The finding spans the branch and the instruction, so a branch onto
// the instruction from elsewhere rejects it at the side-entry gate.
// Rd = 31 never folds (a MOV to ZR is a no-op, an ADD to SP has no
// select), nor does `mov Rd, Rd`, nor BC.cond. V8's Maglev return
// sequence and
// SpiderMonkey's wasm baseline `select` and float compares are the
// producers. Reported as "B.cond over one instruction foldable into a
// conditional select".
bool check_bcond_over_one(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);
// Detect a 64-bit compare of a value whose top half is known zero
// against a constant just below 2^32, materialized by the instruction
// before it -- `(uint64_t)x == UINT32_MAX` and its neighbours:
//     lsr  x1, x0, #32
//     mov  w8, #-1           ; x8 = 0xffffffff
//     cmp  x1, x8            -> cmn w1, #1 (drop the MOV)
// With both operands below 2^32, Xn - C at 64 bits and Wn + k at 32
// (k = 2^32 - C) agree on Z (Xn == C) and on C (no borrow iff Xn >= C),
// so the W-form CMN replaces the compare and the MOV deletes; N and V
// differ. The producer is a lone MOVZ/MOVN or ORR-from-ZR of C (W or X
// form) and the CMP must follow it directly; k must encode as an
// ADD/SUB immediate (imm12, or imm12 LSL #12). Xn's top half comes from
// check_redundant_zext's per-register facts -- a W-form write, a
// narrow or W load, an LSR/UBFX by at least 32, a low mask, across any
// gap those facts survive.
//
// The rewrite changes N and V, and it deletes the MOV, so two proofs
// defer the finding (armlint_advance_pending_cwc), both on every path
// out of the compare. The flags: every reader must test only Z and C
// (EQ/NE, HS/LO, HI/LS); a conditional compare with such a condition,
// a full flag write or a PCS boundary (BL/BLR/RET) ends the proof, and
// a branch's taken edge must meet flags that die at its target
// (nzcv_dead_at_target). The constant register: dead after the CMP on
// the fall-through (the register-liveness scan) and at every branch
// target, by reg_dead_at_target -- the register-side twin of the NZCV
// target scan, which walks the undecoded target through
// classify_word_reg_liveness. A call is a read here (x8, the usual
// constant register, is the indirect-result register).
//
// Constants reused by a second compare are not folded (the MOV stays
// live); the finding spans MOV and CMP, so the central gate refuses a
// branch onto the compare. Reported as "MOV + CMP of a 32-bit value
// against 2^32-k foldable to W-form CMN".
bool check_cmp_cmn_w(armlint_state *state, const cs_insn *insn,
                     size_t offset, armlint_finding *out);

// Advance check_cmp_cmn_w's deferred proofs by one instruction;
// registered with the other advancers, ahead of the checks.
bool armlint_advance_pending_cwc(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect the variable bit test, `(1 << n) & m != 0`, as a shift of a
// materialised 1, a TST of it and B.EQ/B.NE:
//   mov w9, #1 ; lsl w8, w9, w8 ; mov w9, #0x6009 ; tst w8, w9 ; b.ne L
//     -> mov w9, #0x6009 ; lsr w8, w9, w8 ; tbnz w8, #0, L
// TBZ/TBNZ name their bit in the encoding, so a bit chosen at run time
// has to be brought to a fixed one first: bit n of m is bit 0 of
// m >> n, the shift amounts agree (both modulo the width), and the 1
// is no longer needed. The MOV and the LSL go and the TST and the
// branch become LSR and TBZ/TBNZ, two instructions fewer. With an
// immediate mask (`tst w8, #0x3c`) the MOV loads the mask instead, one
// fewer. LLVM 23 emits LSR + TBZ itself (llvm-project commit
// 313a382161a9); GCC 14 and LLVM 22 do not.
//
// The MOV is MOVZ #1 of either width; the LSL (LSLV) shifts it by
// another register n into d; the TST, of the LSL's width, tests d
// against a register or an immediate; the branch follows it directly.
// Between MOV and LSL nothing touches the 1, and between LSL and TST
// nothing reads or writes d, writes n, or transfers control (the field
// folds' gap rule); the 1 must not be read there unless something
// overwrote it first. The branch must reach as far as a TBZ does.
//
// The TST's flags, d's new value and, unless overwritten, the deleted
// 1 must be dead on both edges: at the branch target by the target
// walks, on the fall-through by armlint_advance_pending_bts. The
// finding spans MOV through branch, so the side-entry gate refuses a
// branch into it. Reported as "MOV #1 + LSL + TST + B.EQ/NE foldable
// to LSR + TBZ/TBNZ".
bool check_bit_test_lsr(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);

// Advance check_bit_test_lsr's deferred proofs by one instruction;
// registered with the other advancers, ahead of the checks.
bool armlint_advance_pending_bts(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect MOVZ Rk, #C and a SUB Ra, Rk, Rb of it whose difference is
// read only as the amount of register shifts (LSLV/LSRV/ASRV/RORV)
// before it dies: a shift takes its amount modulo the width, so for C
// a multiple of the width C - b there is -b, and for C one less, ~b:
//   mov w8, #32 ; sub w8, w8, w13 ; lsl w8, w9, w8 -> neg w8, w13
//   mov w2, #63 ; sub w2, w2, w1 ; lsl x1, x1, x2  -> mvn w2, w1
// C must be a nonzero multiple of 32 or one less than one (GCC PR
// 123792); a 64-bit shift of the difference needs C modulo 64 to be 0
// or 63. Gaps between the MOV and the SUB follow the field folds' rule
// for the constant's register. The proof -- every read of the
// difference a shift amount, at least one, until it is overwritten,
// and the constant's register dead after the SUB unless the SUB wrote
// it -- runs in armlint_advance_pending_sam, both edges of a branch
// included. Reported as "MOV + SUB of a shift amount foldable to
// NEG/MVN".
bool check_shift_amount_neg(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);
bool armlint_advance_pending_sam(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect LSR or ASR Xt, Xs, #N, an AND Xi, Xt, #(C << s) of its result
// with C a run of w ones from bit 0 and 1 <= s <= 4, and a load or store
// of 2^s bytes indexed by it unscaled, [Xn, Xi]: the field extracted
// and scaled by the access instead (GCC PR 124625),
//   lsr x9, x24, #3 ; and x9, x9, #0x1ffc ; ldr w10, [x8, x9]
//     -> ubfx x9, x24, #5, #11 ; ldr w10, [x8, x9, lsl #2]
// when N + s + w <= 64 (the run within the source's bits, past any
// copy of an ASR's sign). Gaps: between the shift and the AND the field
// folds' rule; between the AND and the access nothing touches the
// index, nor, when the shift wrote another register, reads that one.
// The index changes value, so it must not be the base or a stored
// register and must die after the access unless the access loads into
// it; the shift's register, holding the source's old value once the
// shift goes, must die too unless the AND overwrote it. Those proofs
// run in armlint_advance_pending_smi. Reported as "shift + AND +
// register-offset access foldable to UBFX + scaled index".
bool check_shift_mask_index(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);
bool armlint_advance_pending_smi(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect an index extend or shift (check_index_ldr_fold's five
// producers) whose result is read by two or more register-offset
// accesses and by nothing else before it dies: each access takes the
// producer's source as its own extended or scaled index and the
// producer goes (GCC PR 114510),
//   lsl x2, x2, #2
//   ldr w3, [x0, x2]       -> ldr w3, [x0, x2, lsl #2]
//   ldr w4, [x1, x2]       -> ldr w4, [x1, x2, lsl #2]
// Every access must fold as the single one does there: the index read
// whole (LSL/UXTX or SXTX), a shift's access unscaled and of the
// shift's size, the result neither the base nor a stored register.
// An index scaled by 2 or 16 is not taken: LSL #1 and #4 in an address
// are slow on many cores (LLVM's addr-lsl-slow-14), a cost the
// producer pays once and the accesses would each pay.
// The producer's source must still hold its value at each access, and
// any other read of the result, on either edge of a branch, ends the
// match; the proof runs in armlint_advance_pending_shx. At most seven
// accesses. Reported as "index shift shared by register-offset
// accesses foldable into each", or "index extend shared by ..." for
// SXTW and the zero-extends.
bool check_shared_index(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);
bool armlint_advance_pending_shx(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect a mask or extend whose result is read only as the data of
// stores no wider than the bits it keeps, before it dies: a store
// writes the low bits of its register, which the producer passed
// through from its source (GCC PRs 104387, 95650, 96031),
//   and  w3, w3, #0xffff ; strh w3, [x0]   -> strh w3, [x0]
//   uxtb w1, w0 ; strb w1, [x2]            -> strb w0, [x2]
//   sxth w1, w0 ; strh w1, [x2]            -> strh w0, [x2]
// The producers: AND with an immediate whose low 8 bits or more are
// set, and UBFX or SBFX from bit 0 of 8 bits or more (UXTB, UXTH,
// SXTB, SXTH, SXTW). The stores: integer STRB/STRH/STR W by unsigned,
// unscaled or register offset, without writeback, whose address does
// not use the result. In place the producer deletes; out of place
// each store takes the source, which must still hold its value there.
// Any other read of the result, on either edge of a branch, ends the
// match; the proof runs in armlint_advance_pending_nsm. Reported as
// "mask or extend read only by narrower stores".
// Detect an ADD without flags, directly followed by a CMP of its sum
// with one of its operands, whose flags only carry tests read: an
// unsigned sum is below an operand exactly when the addition carried,
// which ADDS leaves in C (GCC PR 116815),
//   add x8, x9, x10 ; cmp x8, x9 ; b.lo L  -> adds x8, x9, x10 ; b.hs L
// The ADD is the plain register form or the immediate form; the CMP
// the plain register form at the same width, the operand not the
// sum's own register. Every reader of the compare until NZCV is
// overwritten is rewritten: LO to HS and HS to LO after `cmp sum,
// operand`, HI to HS and LS to LO after `cmp operand, sum` -- B.cond,
// the CSEL family and its aliases, FCSEL, CCMP/CCMN and FCCMP. A
// reader under any other condition, or of the flags themselves (ADC,
// MRS), ends the match, as does a branch whose target may read the
// flags; the proof runs in armlint_advance_pending_acf. Reported as
// "ADD + CMP of the sum with an operand foldable to ADDS".
bool check_add_carry_cmp(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);
bool armlint_advance_pending_acf(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

bool check_narrow_store_mask(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);
bool armlint_advance_pending_nsm(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Three-operand SHA3 logic synthesis (gated on ARMLINT_FEATURE_SHA3;
// silent otherwise). FEAT_SHA3 -- optional from Armv8.2, never
// mandatory -- carries four instructions that are general bit-mixing
// rather than Keccak-specific; two of them collapse an adjacent pair:
//
//   eor v0.16b, v1.16b, v2.16b ; eor v0.16b, v0.16b, v3.16b
//     -> eor3 v0.16b, v1.16b, v2.16b, v3.16b
//   bic v0.16b, v2.16b, v3.16b ; eor v0.16b, v1.16b, v0.16b
//     -> bcax v0.16b, v1.16b, v2.16b, v3.16b
//
// ("EOR + EOR foldable to EOR3 (SHA3)" and "BIC + EOR foldable to
// BCAX (SHA3)"). Both are exact bitwise identities -- EOR3 is
// Vn EOR Vm EOR Va and BCAX is Vn EOR (Vm AND NOT Va), which is what
// the pairs compute -- with no lane width, rounding, or flag
// behavior to preserve.
//
// Only the 16B forms open and close: EOR3 and BCAX have no 8B form,
// and an 8B pair zeroes the destination's upper half where the fused
// instruction would write real data. The consumer must read the
// temp in exactly ONE source slot; with both sources equal to it the
// EOR is a self-cancel to zero, which the three-operand form does not
// reproduce. The producer's own sources may be the temp -- deleting
// the producer leaves them holding the value the producer itself read
// -- so the in-place `eor Vt, Vt, Vb` spelling folds like any other.
//
// The rewrite deletes the producer, so its destination must be dead
// afterward. A consumer writing that same register kills it
// structurally and emits on the spot -- the shape compilers actually
// emit, and all 83 candidate pairs in OpenSSL's libcrypto take this
// path; a fresh destination defers through the vector-register
// liveness scan (armlint_advance_pending_fp).
//
// FEAT_SHA3 is never mandatory, so -m sha3 is a real assertion about
// the target rather than a version floor -- and a library that
// dispatches on it at runtime keeps the two-instruction path on
// purpose, the same actionability caveat -m pauth carries. XAR and
// RAX1, the other two FEAT_SHA3 instructions, fold three or more
// instructions rather than two and are not matched; see TODO.md.
bool check_sha3_fold(armlint_state *state, const cs_insn *insn,
                     size_t offset, armlint_finding *out);

// Forward FP/vector-register liveness scan, the FP twin of
// armlint_advance_pending_mz: emits a deferred finding once a later
// instruction provably overwrites the watched vector register before
// any read. All six views (B/H/S/D/Q/V) of the register count as
// touches. Because vector read-modify-writers are pervasive
// (accumulators, lane inserts, bitwise selects, the vector ORR/BIC
// immediates), a written vector operand is treated as also read
// unless its class is on the pure-overwrite whitelist (scalar FP data
// processing, FP 3-source, SIMD&FP loads, the vector MOVI/MVNI/FMOV
// immediates, DUP and SSHLL/USHLL, and the vector AND/BIC/ORR/ORN/EOR,
// ADD/SUB, SHL/SSHR/USHR, NOT, ABS/NEG and FABS/FNEG) -- unlisted
// writers merely fail to commit, keeping all error in the
// false-negative direction. A direct branch is followed as the
// general-register scan follows it: the register must be dead at the
// target, by a walk over the words there that takes only listed
// forms as overwrites and ends unproven at anything it cannot place
// (TBL/TBX, structure loads, SVE, SME, system instructions, calls,
// returns); an unconditional branch then settles the proof and a
// conditional one leaves the fall-through scan to go on. Any other
// control transfer ends the scan unproven. Used by the FMUL + FNEG fold's fresh-destination
// consumer; unlocks the MOVI + vector-compare fresh destination, the
// CSSC popcount chain, the FCVTZS + STR store fold, and the FMOV
// round trips as follow-ups.
bool armlint_advance_pending_fp(armlint_state *state,
                                const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// The same scan over the second deferral slot: two findings can wait
// on a vector register's death at once, each on its own register.
bool armlint_advance_pending_fp2(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Detect a MOV chain materialising an FP bit pattern or a small
// integer, immediately followed by the GPR -> FP transfer or
// conversion that consumes it, when FMOV (scalar, immediate) could
// produce the value directly, making the MOV (and the cross-file
// transfer's latency) avoidable:
//   mov w8, #0x3f800000 ; fmov s0, w8  -> fmov s0, #1.0
//   mov x8, #0x3ff0000000000000 ; fmov d0, x8 -> fmov d0, #1.0
//   mov w8, #5 ; scvtf d0, w8          -> fmov d0, #5.0
// Consumers: FMOV (general) in the GPR -> FPR direction (fmov Sd, Wn
// / fmov Dd, Xn) and the scalar conversions SCVTF/UCVTF from either
// GPR width. FMOV's imm8 expands to +/-(16..31)/16 * 2^n for n in
// [-3, 4] (so every integer of magnitude 1..31); zero is NOT
// expressible and never matches -- zeroing idioms are out of scope.
// The encodability test is an exact bit-pattern match. Half-precision
// destinations (FEAT_FP16) are not matched.
//
// A 64-bit source also accepts a W-form chain (the W write zeroed
// X[63:32], pinning the full read); a W source requires a W chain.
// Folding a conversion additionally requires the conversion be exact
// -- SCVTF/UCVTF round per the dynamic FPCR mode, and exactness makes
// the result mode-independent and exception-free. Encodability already
// implies it (an imm8 magnitude is at most 31.5), but a round-trip
// check enforces it explicitly.
//
// The consumer writes only an FP register and never kills the
// constant GPR, so the finding always defers through the forward
// register-liveness scan (defer_dead_mov) until mov_rd is provably
// dead. Runs before check_movz_movk_bitmask so the chain state is
// still active.
bool check_mov_fmov_imm_fold(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect an FP or vector register being zeroed through a
// general-purpose register, where MOVI #0 produces the identical
// all-zeros state on the FP side without the cross-register-file
// transfer:
//   fmov s0, wzr      -> movi d0, #0     (one-for-one, lower latency)
//   scvtf d0, wzr     -> movi d0, #0     (integer zero -> +0.0 in
//                                         every rounding mode)
//   dup v0.4s, wzr    -> movi v0.4s, #0
//   mov w8, #0 ; fmov s0, w8 -> movi d0, #0 (also deletes the MOV)
// Consumers: FMOV (general, GPR->FPR), SCVTF/UCVTF (scalar, from
// GPR) and DUP (general), from ZR directly or from a MOV-chain
// register pinned to zero (width admission as in the FMOV immediate
// fold). All three write semantics zero the vector register above
// the written portion, exactly as the suggested MOVI does, so the
// final state is bit-identical. Scalar consumers render the
// canonical 64-bit zeroing (movi dN, #0); DUP keeps its arrangement.
//
// The ZR forms delete no write and emit immediately. The chain form
// deletes the MOV #0 (this consumer is intentionally not in the
// MOV #0 -> ZR check's set -- WZR substitution would keep the
// transfer) and defers through the forward register-liveness scan
// until the constant register provably dies. Non-zero DUP broadcasts
// that MOVI's expanded immediate could encode are out of scope. Runs
// before check_movz_movk_bitmask so the chain state is still active.
bool check_fp_zero_to_movi(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Detect a widening extend -- SXTW Xd, Wn, or the zero-extending
// MOV Wd, Wm -- immediately followed by a 64-bit-source SCVTF/UCVTF
// of the extended register. The W-source conversion form performs the
// extension itself, so the pair folds to it and the extend dies:
//   sxtw x8, w0 ; scvtf d0, x8 -> scvtf d0, w0
//   mov w8, w0  ; ucvtf d0, x8 -> ucvtf d0, w0
//   mov w8, w0  ; scvtf d0, x8 -> ucvtf d0, w0   (the zero-extended
//     64-bit value IS the unsigned 32-bit value, so even the signed
//     wide conversion becomes the unsigned narrow one)
// A sign-extended source does NOT fold into UCVTF: the unsigned
// reading of sext(negative) is a huge value, not the 32-bit one.
// Both sides convert the same mathematical value, so the identity is
// exact in every FPCR rounding mode -- no exactness argument needed.
// ZR operands are excluded as degenerate (a constant-zero extend).
//
// The rewrite reads the extend's own source, which the adjacent pair
// leaves unchanged (even in-place: SXTW and MOV Wd, Wm keep the low
// 32 bits of their destination equal to the source). Deleting the
// extend requires its destination dead: the conversion writes only an
// FP register and never kills it, so the finding always defers
// through the forward register-liveness scan (defer_dead_mov).
bool check_extend_cvtf_fold(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Detect a MOV chain that materialises the constant 0, immediately
// followed by an instruction that reads that register. The read can
// be replaced by XZR/WZR (the architectural zero register), making
// the MOV dead. Five consumer families are covered:
//   - An integer STORE (B/H/W/X) with Rt == mov_rd, in either
//     spelling -- unsigned-offset STR or unscaled STUR
//       -> st(u)r <wzr/xzr>, [...]
//   - ADD/SUB/ADDS/SUBS (shifted-register, LSL #0) with Rn or Rm ==
//     mov_rd  -> the same op with that operand replaced by ZR. CMP /
//     CMN aliases (S-variant + Rd == ZR) are rendered as the alias.
//   - AND/ORR/EOR/ANDS (shifted-register, LSL #0, N == 0) with Rn or
//     Rm == mov_rd -> the same op with that operand replaced by ZR.
//     TST alias (ANDS + Rd == ZR) is rendered as the alias.
//   - CSEL/CSINC/CSINV/CSNEG with Rn or Rm == mov_rd -> the same
//     select with that slot as ZR (legal in either slot for all
//     four). Both slots zero is left to check_csel_self, whose
//     same-operand identity is the strictly better rewrite.
//   - Register-form CCMP/CCMN with Rn == mov_rd -> the compare with
//     ZR as the left operand. Only Rn: an Rm-slot zero already folds
//     to the #0 immediate form via check_mov_ccmp_imm_fold, which
//     deletes the register read outright.
//
// The consumer's instruction count does not change; the savings come
// from the now-dead MOV (assuming Xd is not read elsewhere). The
// rewrite suggestion shows the literal "use ZR" form; further
// simplification (e.g. ADD Rd, Rn, XZR -> MOV Rd, Rn, or
// SUB Rd, XZR, Rm -> NEG Rd, Rm) is left to the reader.
//
// Only the STR Rt data slot is rewritten to ZR, never the base Rn:
// Rn = 31 in addressing means SP (not ZR), and Rn = mov_rd would leave
// the store reading the zeroed register as an address, so the MOV is
// not dead and must not be dropped -- both base cases are excluded.
// For arithmetic/logical shifted-register forms, Rn = Rm = 31 both
// denote ZR, so either operand is foldable.
//
// That the store arm reads both spellings is a correction, not a
// feature: it decoded the unsigned-offset form alone until 2026-08,
// which made a zero store the assembler had spelled STUR invisible.
// Nothing about this rewrite turns on the spelling -- only the data
// register changes, and the address is copied through untouched --
// and the missing half is where the offset is negative or off the
// transfer-size grid, which is what LLVM emits clearing trailing
// bytes off a frame pointer. The unscaled decoder covers loads too;
// only stores are taken, since a load into mov_rd overwrites the
// zero rather than reading it. Still unread are the writeback and
// register-offset store forms, where the ZR substitution would also
// be sound: 15 candidate sites across the mining corpus, measured
// and left in TODO.md rather than implemented.
//
// A copy of the zero (MOV Rd, Rm) stashes a fallback for a failed
// deadness proof: the copy alone reads ZR and the MOV stays ("MOV of
// live zero constant foldable to MOV from ZR"), the zero case of
// check_cheap_const_copy.
bool check_mov_zero_to_xzr(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Detect a MOV chain materialising a constant C, immediately followed
// by a register-offset load or store whose index register Rm
// is the constant. The access folds to the immediate-offset form,
// making the MOV dead:
//   mov x8, #256 ; ldr x0, [x1, x8]         -> ldr x0, [x1, #256]
//   mov x8, #4   ; ldr x0, [x1, x8, lsl #3] -> ldr x0, [x1, #32]
//   mov x8, #-8  ; ldr x0, [x1, x8]         -> ldur x0, [x1, #-8]
// The effective byte offset is C shifted by the S bit's log2(access
// size); the rewrite is the scaled unsigned-offset form when that
// offset is non-negative, size-aligned, and within 12 bits, else the
// unscaled LDUR/STUR form when within [-256, 255]. All integer sizes
// fold, both the zero- and sign-extending loads (classify_int_load's
// set; PRFM excluded) and the STRB/STRH/STR stores, and the SIMD&FP
// LDR/STR of every register size (a Q scales by 16).
//
// The index is read as the option reads it: the full X register for
// LSL/UXTX and SXTX -- a W-form chain qualifies because its W write
// zeroed X[63:32] -- and the low word zero- or sign-extended for UXTW
// and SXTW; the chain pins all of them. The base Rn must not be the constant register (the
// rewrite would still read it), nor may a store's data register be
// (same reason); Rn = 31 means SP in both the register-offset and
// immediate forms, so SP bases fold soundly.
//
// The saving is the deleted MOV, so like the MOV #0 fold the finding
// is deferred via defer_dead_mov until the constant register is
// provably dead -- except when the consumer is a load whose Rt IS the
// constant register, which overwrites it at the consumer itself and
// emits immediately.
bool check_mov_reg_offset_fold(armlint_state *state, const cs_insn *insn,
                               size_t offset, armlint_finding *out);

// The same shape when the byte offset is beyond one immediate but a
// chain of two or more links built it: split it into a shifted ADD
// immediate on the base and a scaled (or unscaled) access offset,
//   mov w9, #0xa3e8 ; movk w9, #7, lsl #16 ; ldr x8, [x8, x9]
//     -> add x9, x8, #0x7a, lsl #12 ; ldr x8, [x9, #0x3e8]
// three instructions to two. The constant register carries the
// address, so the proof is the sibling's (the register dead after the
// access, or the load writing it). Offsets one immediate reaches are
// the sibling's; a bitmask or over-long chain is check_movz_movk_
// bitmask's. Reported as "MOV chain + register-offset LDR/STR foldable
// to ADD + immediate offset".
//
// A negative offset splits the same way through a SUB,
//   mov x16, #-0xf000 ; movk x16, #0xff00, lsl #16 ; ldr x0, [x1, x16]
//     -> sub x16, x1, #0xfff, lsl #12 ; ldr x0, [x16]
// subtracting past the address and reaching back up with a scaled
// offset, or short of it and down with an unscaled one; reported as
// "... foldable to SUB + immediate offset".
bool check_mov_reg_offset_split(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// The chain kept for several accesses off the same base and index --
// a far field read, changed and written back -- which the split above
// refuses at the second read of the constant:
//   mov w9, #0xa3e8 ; movk w9, #7, lsl #16 ; ldr x8, [x0, x9] ;
//   add x8, x8, #1 ; str x8, [x0, x9]
//     -> add x9, x0, #0x7a, lsl #12 ; ldr x8, [x9, #0x3e8] ;
//        add x8, x8, #1 ; str x8, [x9, #0x3e8]
// One ADD/SUB replaces the chain and every access takes an immediate
// offset from the register. Between the accesses the code must be
// straight-line, leave the constant register alone and not write the
// base; after the last, the register must be dead. The finding spans
// the chain through the last access. Reported as "MOV chain +
// register-offset accesses foldable to one ADD/SUB + immediate
// offsets".
bool check_mov_reg_offset_shared(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// An absolute address built by a chain of two or more links and
// dereferenced through its own register, with a zero-register index or
// an immediate offset:
//   mov x17, #0x28 ; movk x17, #0x1c40, lsl #16 ;
//   movk x17, #0x1, lsl #32 ; ldr x0, [x17, xzr]
//     -> movz x17, #0x1c40, lsl #16 ; movk x17, #0x1, lsl #32 ;
//        ldr x0, [x17, #0x28]
// The access's immediate takes the address's low bits and the chain
// that builds the rest is shorter. The register holds a different
// value afterwards, so it must be dead after the access (or be the
// load's destination). A bitmask or over-long chain is
// check_movz_movk_bitmask's. Reported as "MOV chain + LDR/STR at the
// address foldable to a shorter chain + immediate offset".
bool check_mov_abs_access_fold(armlint_state *state, const cs_insn *insn,
                               size_t offset, armlint_finding *out);

// The pair form. LDP/STP have no register offset, so the constant is
// added to the base first, in its own register (VIXL's MacroAssembler):
//   mov x16, #0x8 ; movk x16, #0x1, lsl #16 ; add x16, x2, x16 ;
//   ldp x0, x1, [x16]
//     -> add x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #0x8]
// The high part stays in a shifted ADD/SUB immediate and the pair's
// own offset takes the rest, a multiple of its scale within the signed
// seven bits. The register holds a different address afterwards, so it
// must be dead after the pair or loaded by it. A constant one ADD/SUB
// immediate encodes is check_mov_add_sub_imm_fold's. Where the proof
// fails, check_mov_add_sub_split's two-ADD rewrite of the chain and
// ADD is reported instead. Reported as "MOV + ADD + LDP/STP foldable
// to ADD/SUB + immediate-offset LDP/STP".
//
// A single LDR/STR through the sum, in either immediate spelling,
// folds the same way -- the remainder a scaled offset where the access
// size divides it, else an unscaled one -- as "MOV + ADD + LDR/STR
// foldable to ADD/SUB + immediate-offset LDR/STR";
// check_add_ldr_register_offset leaves that sequence to it.
bool check_mov_add_pair_split(armlint_state *state, const cs_insn *insn,
                              size_t offset, armlint_finding *out);

// Detect MUL Rt, Ra, Rb immediately followed by an ADD/SUB
// (shifted-register, LSL #0, non-S-variant) that consumes Rt. The
// pair folds to a single MADD/MSUB:
//   mul xt, xa, xb ; add xd, xt, xc -> madd xd, xa, xb, xc
//   mul xt, xa, xb ; add xd, xc, xt -> madd xd, xa, xb, xc  (ADD
//                                                            commutes)
//   mul xt, xa, xb ; sub xd, xc, xt -> msub xd, xa, xb, xc
// The form `sub xd, xt, xc` is NOT foldable: MSUB computes
// Ra - Rn*Rm, not Rn*Rm - Ra. S-variants (ADDS/SUBS) are skipped
// because MADD/MSUB have no flag-setting form.
//
// Soundness: the rewrite deletes the MUL, so the product register
// must be dead afterward. An ADD/SUB that overwrites it (Rd == Rt,
// the textbook array-indexing pattern) proves that on the spot and
// reports immediately; one writing a fresh register defers through
// the forward register-liveness scan (Rd = 31 is a dead write and
// excluded). The "accumulator" operand (the one that is not Rt) must
// NOT equal Rt -- otherwise the ADD/SUB reads the MUL's result twice
// while the MADD rewrite reads pre-MUL values, diverging -- and an
// ADD whose accumulator is XZR is a multiply + register copy, not an
// accumulate (a ZR-accumulator MADD just respells the MUL); both are
// rejected. Widths must match: both W or both X. MUL writing to ZR
// is excluded (the pending slot is not opened for MUL Xd=XZR since
// the result is discarded). The degenerate SUB case
// `sub xd, xzr, xt` (i.e. NEG xd, xt) folds to the MSUB-with-ZR
// alias MNEG and is reported as such ("MUL + NEG foldable to MNEG").
bool check_mul_add_sub_fold(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Detect a 64-bit MUL/MADD/MSUB (MNEG) whose operands are 32-bit values
// extended to 64 bits, one of them by an SXTW (UXTW / MOV Wd, Wn) whose
// only use is the multiply:
//     sxtw x0, w1 ; sxtw x1, w2 ; mul x0, x0, x1 -> sxtw x0, w1 ;
//                                                  smull x0, w0, w2
// The widening forms extend their W operands themselves, so the
// extension goes. The other operand's range comes from the known-value
// engine; the extension's result must be dead after the multiply
// (structurally, or through defer_dead_mov). Up to 15 instructions may
// sit between if they leave the extension's registers alone.
bool check_ext_mul_widening(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Detect an extension (SBFM/UBFM with immr = 0) whose bits a later
// logical op's LSL shifts out entirely, so the op can read the source:
//     sxtw x0, w1 ; orr x0, x2, x0, lsl #32 -> orr x0, x2, x1, lsl #32
// Up to 15 instructions may sit between if they leave the extension's
// registers alone; its result must be dead after the op (structurally,
// or through defer_dead_mov, else the extension stays).
bool check_ext_shift_discard(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Widening-multiply analogue of check_mul_add_sub_fold. Detect
// SMULL/UMULL Xt, Wa, Wb (the Ra == XZR aliases of SMADDL/UMADDL)
// immediately followed by an X-form ADD/SUB (shifted-register, LSL #0,
// non-S-variant) that consumes Xt. The pair folds to a single
// long multiply-accumulate:
//   smull xt, wa, wb ; add xt, xt, xc -> smaddl xt, wa, wb, xc
//   smull xt, wa, wb ; add xt, xc, xt -> smaddl xt, wa, wb, xc  (ADD
//                                                            commutes)
//   smull xt, wa, wb ; sub xt, xc, xt -> smsubl xt, wa, wb, xc
// and the UMULL forms fold to UMADDL/UMSUBL. The form `sub xt, xt, xc`
// is NOT foldable (SMSUBL computes Xa - Wn*Wm, not Wn*Wm - Xa).
//
// The 32x32->64 product is always 64-bit, so the consumer MUST be
// X-form; a W-form ADD/SUB would operate on only the low half and is
// rejected. Signedness must match the producer (SMULL -> SMADDL/SMSUBL,
// UMULL -> UMADDL/UMSUBL). The multiply operands stay W-form in the
// rewrite while the destination and accumulator are X-form.
//
// Soundness: identical to check_mul_add_sub_fold -- an ADD/SUB that
// overwrites Xt reports immediately, one writing a fresh register
// defers through the forward register-liveness scan (Rd = 31
// excluded), the accumulator operand must not equal Xt, and an
// XZR-accumulator ADD (a multiply + register copy) is rejected.
// S-variants (ADDS/SUBS) are skipped because the long MAC has no
// flag-setting form. SMULL/UMULL writing to ZR is excluded (result
// discarded). The degenerate SUB case `sub xd, xzr, xt` (NEG) folds
// to the long MSUB-with-ZR alias SMNEGL / UMNEGL and is reported as
// such.
bool check_widening_mul_add_sub_fold(armlint_state *state,
                                     const cs_insn *insn,
                                     size_t offset, armlint_finding *out);

// Detect NEG Rt, Rs (the SUB Rt, XZR, Rs alias, no shift, non-S)
// immediately followed by an ADD/SUB (shifted-register, LSL #0,
// non-S-variant) or a CSEL that consumes Rt. The pair folds to a
// single instruction by absorbing the negation into the consumer:
//   neg xt, xs ; add xd, xt, xc -> sub xd, xc, xs  (ADD commutative)
//   neg xt, xs ; add xd, xc, xt -> sub xd, xc, xs
//   neg xt, xs ; sub xd, xc, xt -> add xd, xc, xs
//   neg xt, xs ; csel xd, xn, xt, cc -> csneg xd, xn, xs, cc
//   neg xt, xs ; csel xd, xt, xm, cc -> csneg xd, xm, xs, !cc
// The form `sub xd, xt, xc` is NOT foldable: there is no single
// AArch64 instruction computing `-xs - xc`. S-variants (ADDS/SUBS)
// are skipped because the fold changes the flag-set definition
// (V/C in particular). NEGS is similarly excluded as a producer.
//
// The CSEL consumer (op2 = 00 only; CSINC/CSINV/CSNEG have different
// else-branches) folds because CSNEG's else-branch is a negation:
// Rd = cond ? Rn : -Rm. A NEG consumed in the else slot keeps the
// condition; one in the then slot swaps the operands and inverts it.
// The rewrite reads the same NZCV the CSEL did (a NEG writes no
// flags). AL/NV conditions are excluded -- ConditionHolds treats
// both as always-true, so the select is a plain MOV and the inverted
// spelling would still be taken -- as is a CSEL reading Rt in both
// slots (the same-operand identity, check_csel_self's shape).
// Reported as "NEG + CSEL foldable to CSNEG".
//
// Soundness: the rewrite deletes the NEG, so its destination must be
// dead afterward. A consumer that overwrites it proves that on the
// spot and reports immediately; one writing a fresh register defers
// through the forward register-liveness scan (Rd = 31 -- a dead
// write, or a discarded select -- is excluded). The ADD/SUB
// "accumulator" operand (the one that is not Rt) must NOT equal Rt
// -- otherwise both ADD/SUB sources are -xs, computing -2*xs or 0
// instead of the additive identity the fold assumes -- nor XZR,
// whose shapes are double negations (a copy of the negation, or the
// negation of it), not accumulates; a CSEL's surviving operand may
// be XZR (csneg xd, xzr, xs, cc has no shorter form). Widths must
// match: both W or both X. NEG writing to ZR is excluded (the
// result is discarded), as is NEG of ZR (which computes 0 -- a
// different idiom, not strength reduction).
bool check_neg_add_sub_fold(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Logical-op analogue of check_neg_add_sub_fold. Detect MVN Rt, Rs (the
// ORN Rt, XZR, Rs alias, no shift) immediately followed by an
// AND/ORR/EOR/ANDS (shifted-register, LSL #0, N=0) that consumes Rt.
// The pair folds the bitwise-NOT into the consumer's built-in
// negated-operand form:
//   mvn wt, ws ; and  wd, wn, wt -> bic  wd, wn, ws
//   mvn wt, ws ; orr  wd, wn, wt -> orn  wd, wn, ws
//   mvn wt, ws ; eor  wd, wn, wt -> eon  wd, wn, ws
//   mvn wt, ws ; ands wd, wn, wt -> bics wd, wn, ws
// All four consumers commute, so Rt may sit in either source slot; the
// fold puts the other ("independent") operand in Rn and Rs in the
// negated Rm slot.
//
// Soundness (mirrors check_neg_add_sub_fold): the rewrite deletes the
// MVN, so its destination must be dead afterward -- a consumer that
// overwrites it reports immediately, one writing a fresh register
// defers through the forward register-liveness scan. Rd = 31
// consumers are excluded (a dead write, or the TST alias for ANDS).
// The independent operand must not also be Rt (the both-equal case
// is a self-op, handled by check_self_op) nor XZR ("orr rd, xzr, t"
// is the MOV alias, whose fold is MVN itself; the AND/EOR forms are
// constants). The shifted MVN form is not handled -- the consumer
// would shift the complemented value, not Rs. MVN writing ZR, and
// MVN of ZR (the all-ones constant), are excluded.
//
// A CSEL consumer folds to CSINV, whose else-branch is a complement
// (Rd = cond ? Rn : ~Rm) -- the exact mirror of the NEG + CSEL ->
// CSNEG fold in check_neg_add_sub_fold:
//   mvn wt, ws ; csel wd, wn, wt, cc -> csinv wd, wn, ws, cc
//   mvn wt, ws ; csel wd, wt, wm, cc -> csinv wd, wm, ws, !cc
// (then slot: operands swap, condition inverts). AL/NV, Rd = 31,
// both-slots (check_csel_self's shape) and width mismatches are
// excluded. Reported as "MVN + CSEL foldable to CSINV".
bool check_mvn_logic_fold(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect ADD Rt, Rs, #1 (immediate, no shift, non-S) immediately
// followed by a CSEL reading Rt: CSINC's else-branch is an increment
// (Rd = cond ? Rn : Rm + 1), so the pair folds -- the exact mirror
// of the NEG -> CSNEG and MVN -> CSINV consumers:
//   add wt, ws, #1 ; csel wd, wn, wt, cc -> csinc wd, wn, ws, cc
//   add wt, ws, #1 ; csel wd, wt, wm, cc -> csinc wd, wm, ws, !cc
// (then slot: operands swap, condition inverts). The rewrite reads
// the same NZCV the CSEL did and reads Rs, which still holds its
// original value at the consumer once the ADD is deleted, even
// in-place. AL/NV, Rd = 31 (discarded select), both-slots
// (check_csel_self's shape) and width mismatches are excluded.
// Register 31 in ADD-immediate means SP for both Rd and Rn, while
// CSINC's slots are ZR-flavoured, so SP source/destination never
// open. A destination overwriting Rt reports immediately; a fresh
// destination defers through the forward register-liveness scan.
// Reported as "ADD #1 + CSEL foldable to CSINC".
bool check_add_one_csel_fold(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Extend-analogue of the shift fold. Detect a standalone extend
// (UXTB/UXTH (W-form), SXTB/SXTH (W or X), SXTW (X)) immediately
// followed by an ADD/SUB (shifted-register, LSL #0) that consumes its
// destination. The pair folds into the consumer's extended-register
// form, where the extend rides on the consumer's Rm:
//   sxtw x0, w1 ; add x0, x3, x0 -> add x0, x3, w1, sxtw
//   uxtb w0, w1 ; sub w0, w3, w0 -> sub w0, w3, w1, uxtb
// ADD/ADDS commute, so the extend result may be in Rn or Rm; SUB/SUBS
// need it in Rm. The extended operand is always rendered as a W
// register (these extends source 32 bits or fewer).
//
// Soundness (mirrors the shift fold): the rewrite deletes the extend,
// so its destination must be dead afterward -- a consumer that
// overwrites it reports immediately, one writing a fresh register
// defers through the forward register-liveness scan. The other source
// operand must not also be the extend's Rd -- nor register 31, which
// the shifted-register consumer read as ZR but the extended-register
// rewrite would read as SP. Flagless Rd = 31 consumers are excluded
// for the same reason, and more sharply: the shifted-register
// consumer's Rd = 31 is a discarded ZR write, but the
// extended-register rewrite's Rd = 31 is SP -- the fold would turn
// dead code into a stack-pointer update. With flags Rd = 31 is ZR in
// both encodings, so CMP and CMN fold, rendered under those names
// (sxtw x9, w1 ; cmp x2, x9 -> cmp x2, w1, sxtw); they overwrite
// nothing and always take the deferred tier. The producer form (W vs X) must match the
// consumer's, with one relaxation: a W-form zero-extend (UXTB/UXTH)
// also folds into an X-form consumer, because the W write zeroed bits
// 63..32 and that is exactly what the X-form extended-register
// UXTB/UXTH option computes. The W-form sign-extends do not get the
// relaxation (they too zero the high half, where the X-form SXT
// option would replicate the sign). Extend of/into ZR is excluded.
// The 32->64 zero-extend is a producer in both spellings, MOV Wd, Wm
// and UBFX Xd, Xn, #0, #32, folding as UXTW into an X-form consumer
// (mov w11, w11 ; add x12, x8, x11 -> add x12, x8, w11, uxtw).
//
// The consumer may also carry an LSL of up to 4 on Rm -- the
// extended-register operand encodes extend plus shift together
// (add x0, x3, x0, lsl #1 after sxtw x0, w1 -> add x0, x3, w1,
// sxtw #1); a shifted Rm cannot commute, so only the Rm slot
// qualifies then. An LSL of at least (register width - extension
// width) instead shifts every extended bit out: the consumer can read
// the raw source register unchanged and the extend is irrelevant
// ("extension discarded by ADD/SUB shift is redundant"). In both
// shapes, when the deleting proof fails the pair downgrades to
// rewriting only the consumer -- it reads the source directly and the
// extend stays ("ADD/SUB of a live extend foldable to
// extended-register form"), valid regardless of liveness; a 32-bit
// zero-extend gets no such downgrade, since reading through a
// register copy costs nothing. This is the
// shape a compiler emits for `base + ((long) i << k)` addressing when
// it merges the shift but not the widening conversion into the
// operand.
bool check_extend_add_sub_fold(armlint_state *state, const cs_insn *insn,
                               size_t offset, armlint_finding *out);

// Detect an X-form ADD (shifted-register, LSL #s, non-S-variant)
// immediately followed by an unsigned-offset LDR or STR with
// imm12 = 0 whose base register equals Rd of the ADD. The pair folds
// to a single register-offset access:
//   add xt, xn, xm           ; ldr xt, [xt]   -> ldr xt, [xn, xm]
//   add xt, xn, xm, lsl #s   ; ldr xt, [xt]   -> ldr xt, [xn, xm, lsl #s]
//   add xt, xn, xm           ; str x0, [xt]   -> str x0, [xn, xm]
// The load's destination width may be W or X (same register number
// as Xt): writing Wt zeros bits 63..32 of Xt, overwriting the
// address regardless of size.
//
// The sign-extending loads (LDRSB/LDRSH, Wt or Xt; LDRSW) fold
// identically -- they too overwrite the full X register named by Rt
// and have register-offset forms -- as do the STRB/STRH/STR stores.
// PRFM, which shares the encoding family but whose Rt is a prefetch
// operation, is excluded: the address register can never be proven
// dead through it structurally, and prefetch-driving code keeps it
// live.
//
// Shift constraint: the register-offset forms accept only LSL #0 or
// LSL #log2(access_size). access_size in bytes: 1 for B, 2 for H,
// 4 for W/LDRSW, 8 for X.
//
// Soundness: the rewrite deletes the ADD, so its Rd must be dead
// afterward. A load whose Rt equals the ADD's Rd proves that
// structurally (the write to Wt/Xt destroys the address value) and
// reports immediately. Every other consumer -- a store, or a load
// into a different register -- defers through the forward
// register-liveness scan and reports only once a later instruction
// overwrites the address register before any read or control
// transfer. A store whose data register is the ADD's Rd never folds:
// the rewritten store would read the deleted sum. Store findings are
// reported under the separate name "ADD + STR foldable to
// register-offset STR".
//
// An extended-register ADD opens the same fold when its extend is
// UXTW or SXTW (-> "[xn, wm, uxtw|sxtw {#s}]") or UXTX/SXTX, which
// take the full register and are how an SP base is spelled
// (-> "[sp, xm{, lsl #s}]"); Rn = 31 is SP in that form, as it is in
// the access. Byte and halfword extends have no addressing form.
//
// The ADD's Rn = 31 case is excluded because Rn = 31 in
// shifted-register ADD means XZR, but Rn = 31 in the register-offset
// addressing form means SP -- the semantic mismatch would make
// the rewrite incorrect. Rm = 31 (XZR) in the ADD makes the ADD a
// MOV-and-rename, an unusual pattern excluded for cleanliness.
bool check_add_ldr_register_offset(armlint_state *state,
                                   const cs_insn *insn,
                                   size_t offset, armlint_finding *out);

// Detect SXTW Xt, Ws immediately followed by a register-offset LDR
// or STR whose index register equals Xt. The pair folds the
// sign-extension into the access's addressing mode:
//   sxtw xt, ws ; ldr xt, [xn, xt]          -> ldr xt, [xn, ws, sxtw]
//   sxtw xt, ws ; ldr xt, [xn, xt, lsl #s]  -> ldr xt, [xn, ws, sxtw #s]
//   sxtw xt, ws ; str x0, [xn, xt]          -> str x0, [xn, ws, sxtw]
// This is the array-indexing idiom (a 32-bit signed index into a 64-bit
// base). All four zero-extending sizes (LDRB/LDRH/LDR W/LDR X), the
// sign-extending loads (LDRSB/LDRSH, Wt or Xt; LDRSW), and the
// STRB/STRH/STR stores are handled; the scale bit carries over
// unchanged.
//
// Soundness (mirrors check_add_ldr_register_offset): the consumer
// must use the LSL/UXTX index option (a full 64-bit register offset,
// equivalent to the SXTW's result) with Rm == Xt. The rewrite
// deletes the SXTW, so Xt must be dead afterward: a load whose
// Rt == Xt proves that structurally and reports immediately; a
// store, or a load into a different register, defers through the
// forward register-liveness scan and reports only once Xt is
// provably overwritten before any read or control transfer. A store
// whose data register is Xt never folds (the rewritten store would
// read the deleted extend), and PRFM is excluded (its Rt is a
// prefetch operation, not a destination). The base Rn must NOT be
// Xt: with the SXTW folded away the base would read its pre-SXTW
// value, changing the address. SXTW into ZR is excluded. Store
// findings are reported under the separate name "SXTW +
// register-offset STR foldable into the store".
//
// Four more producers fold the same way, under the same conditions,
// and FP/SIMD accesses (which never kill Xt) count as consumers for
// all five:
//   mov wt, ws ; ldr xt, [xn, xt]            -> [xn, ws, uxtw]
//   ubfx xt, xs, #0, #32 ; ...               -> [xn, ws, uxtw]
//   lsl xt, xs, #k ; ldr xt, [xn, xt]        -> [xn, xs, lsl #k]
//   ubfiz xt, xs, #k, #32 ; ...              -> [xn, ws, uxtw #k]
//   sbfiz xt, xs, #k, #32 ; ...              -> [xn, ws, sxtw #k]
// The zero-extends ("zero-extend + register-offset LDR foldable into
// the load") carry the access's scale bit over, as SXTW does. The
// shifts ("index shift + register-offset LDR foldable into the load")
// need an unscaled access whose own scale is k, so k is 1 to 4 and a
// byte access never matches; a 32-bit LSL wraps and is not taken.
// Each has a "... STR foldable into the store" twin. The consumer's
// index option may be SXTX as well as LSL/UXTX.
bool check_index_ldr_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect a scaled index, an offset added to it in place, and a
// register-offset load or store that reads the sum:
//   ubfiz Xt, Xs, #k, #32 ; add Xt, Xt, #imm ; ldr Rd, [Xn, Xt]
//     -> add Xt, Xn, #imm ; ldr Rd, [Xt, Ws, uxtw #k]
// The offset moves to the base and the access scales the index itself,
// extending a word index with UXTW (UBFIZ) or SXTW (SBFIZ); an LSL of
// a full register becomes "[Xt, Xs, lsl #k]". The shift must be the
// one the access scales by (the log2 of its size, so byte accesses
// never match), the ADD or SUB an immediate one in place without
// flags, and the access an unscaled LSL/UXTX register offset of Xt:
// an integer or FP/SIMD LDR or STR, not PRFM. The three must be
// adjacent. Xt ends holding Xn + imm rather than the scaled index
// plus imm, so it must be dead afterwards: an integer load into Xt
// reports at once and anything else defers through the forward
// register-liveness scan. Xs is not Xt (the rewrite's ADD would
// overwrite the index before the access reads it), the base is not Xt,
// and a store does not write Xt.
bool check_index_offset_fold(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Detect an unsigned-offset load immediately followed by an in-place
// sign-extend (SXTB/SXTH/SXTW) of the loaded register; the pair folds
// to the matching sign-extending load. Two producer families:
//
// Zero-extending loads (LDRB/LDRH/LDR Wt), where the consumer's sign
// threshold must EQUAL the load's access width (W- or X-form
// consumer):
//   ldrb wt, [xn]     ; sxtb wt, wt -> ldrsb wt, [xn]
//   ldrb wt, [xn]     ; sxtb xt, wt -> ldrsb xt, [xn]
//   ldrh wt, [xn, #2] ; sxth wt, wt -> ldrsh wt, [xn, #2]
//   ldr  wt, [xn, #4] ; sxtw xt, wt -> ldrsw xt, [xn, #4]
//
// W-form sign-extending loads (LDRSB/LDRSH Wt), re-widened to 64 bits
// by an X-form consumer whose threshold is AT OR ABOVE the access
// width -- every bit from the width up is a copy of the loaded sign,
// so SXTB, SXTH and SXTW all reproduce exactly the X-form load:
//   ldrsb wt, [xn]     ; sxtb xt, wt -> ldrsb xt, [xn]
//   ldrsb wt, [xn]     ; sxtw xt, wt -> ldrsb xt, [xn]
//   ldrsh wt, [xn, #2] ; sxth xt, wt -> ldrsh xt, [xn, #2]
//
// Soundness (structural): the consumer reads and overwrites the
// load's Rt, so the intermediate is dead, and the rewrite performs
// the identical memory access (same address, same size) with the
// extension moved into the load. A threshold below the access width
// is NOT folded for either family -- the LDRS rewrite would shrink
// the memory access (not architecturally identical), and below-width
// bits of a wider load are data, not its sign. A threshold above the
// width of a ZERO-extending load sign-extends from a bit the load
// provably zeroed (a no-op, but not this rewrite); the W-form
// consumer after a SIGN-extending load is likewise a no-op -- both
// belong to the redundant-extension checks, as do all re-extensions
// of the X-form sign-extending loads (already extended through bit
// 63). Rt = 31 (load discarded) is excluded. The load may have an
// immediate offset in either spelling (an LDUR becomes LDURSB/LDURSH/
// LDURSW) or a register offset, the address carried over as written;
// the pre-/post-indexed forms have LDRS equivalents too and are left
// alone.
bool check_ldr_sext_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect a zero-extending LDR or LDRH from the stack (SP plus an
// unsigned-offset or unscaled immediate) immediately followed by an
// instruction that keeps one byte-aligned byte, halfword or word of
// the loaded value; the pair folds to the narrower load at the
// field's byte offset:
//   ldr w0, [sp, #136] ; and w0, w0, #0xff   -> ldrb w0, [sp, #136]
//   ldr w19, [sp, #24] ; lsr w19, w19, #16   -> ldrh w19, [sp, #26]
//   ldr x8, [sp] ; ubfx x9, x8, #32, #16     -> ldrh w9, [sp, #4]
//   ldr w8, [sp] ; asr w8, w8, #24           -> ldrsb w8, [sp, #3]
// Extracts taken: AND with a low mask, UBFX/SBFX and their aliases
// (LSR, ASR, UXTB/UXTH, SXTB/SXTH/SXTW), and MOV Wd, Wt. The field
// must be 8, 16 or 32 bits at a multiple of 8, narrower than the load;
// an unsigned field that runs past the loaded bits ends at them (the
// load zero-extended), a signed one that does is refused. The new
// offset must fit the unsigned-offset form or LDUR's signed 9 bits.
// The wide load is deleted, so its register must be dead afterwards:
// an extract in place reports at once, one into another register
// defers through the forward register-liveness scan. Little-endian
// data is assumed, as everywhere in armlint.
//
// Only an SP base is taken. Shrinking an access is not architecturally
// identical (check_ldr_sext_fold refuses it for that reason): the
// narrow load touches a subset of the wide one's bytes, so it cannot
// fault where that did not, but it can pass where the wide one would
// fault, and through a general base that fault may be the point -- a
// wasm heap access at the guard page, an access to a device register.
// A function's own frame has neither.
bool check_load_narrow(armlint_state *state, const cs_insn *insn,
                       size_t offset, armlint_finding *out);

// Detect a register copy whose only use is the adjacent instruction,
// which can read the copy's source instead:
//   mov w1, w3 ; cbnz w1, L       -> cbnz w3, L
//   mov x1, x3 ; tbz x1, #40, L   -> tbz x3, #40, L
// The copy is MOV Wt, Ws or MOV Xt, Xs between two different
// registers, neither ZR. A W copy cleared the top half, so an X-form
// CBZ/CBNZ of it becomes a W-form test of the source, and a TBZ/TBNZ
// folds only for a bit below 32 (a higher bit of the copy is a
// constant zero). The copy is deleted, so it must be dead on both
// edges: at the branch's target (reg_dead_at_target) before anything
// is reported, and on the fall-through through the forward
// register-liveness scan.
//
// A store of the copy folds the same way, under the name "register
// copy + STR foldable to a store of the source":
//   mov w3, w0 ; str w3, [sp, #108]   -> str w0, [sp, #108]
// STRB/STRH/STR by unsigned, unscaled or register offset, without
// writeback, the copy not in the address. A W copy feeds only stores
// of 32 bits or fewer (an X store of it writes the zeros the copy put
// in the top half). The copy must be dead afterwards, by the forward
// scan.
bool check_copy_use_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect an LDR Wt or LDR Xt immediately followed by the FMOV that
// moves the loaded value to an FP register of the same width; the
// pair is the FP load:
//   ldr x0, [sp, #80] ; fmov d0, x0   -> ldr d0, [sp, #80]
//   ldr w8, [x1, x2]  ; fmov s1, w8   -> ldr s1, [x1, x2]
// The load is by unsigned, unscaled (LDUR) or register offset, with
// no writeback, and keeps its addressing mode: the FP register forms
// encode the same offsets for the same size. The memory access is
// identical. The general register is no longer written, so it must be
// dead afterwards, which only the forward register-liveness scan can
// show.
bool check_ldr_fmov_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect an FP register's value moved to a general register and
// stored by the next instruction; the pair is the FP register's own
// store:
//   fmov x0, d0 ; str x0, [sp, #72]        -> str d0, [sp, #72]
//   fmov x0, d0 ; str w0, [x1]             -> str s0, [x1]
//   mov w0, v0.s[0] ; str w0, [sp, #108]   -> str s0, [sp, #108]
// Producers: FMOV Wt, Sn; FMOV Xt, Dn; and lane 0 moved out (UMOV Wt,
// Vn.B[0] / .H[0] / .S[0], MOV Xt, Vn.D[0]). The store is STRB, STRH
// or STR by unsigned, unscaled or register offset, without
// writeback, the general register not in its address, and of no more
// bits than the producer moved: it then writes the FP register's low
// bytes, which STR Bn/Hn/Sn/Dn of that size writes at the same
// address. The general register is no longer written, so it must be
// dead afterwards, by the forward register-liveness scan.
bool check_fmov_str_fold(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect a vector lane moved to a general register zero-extended and
// sign-extended by the next instruction; the pair is SMOV, which
// moves the lane out sign-extended:
//   umov w9, v0.b[3] ; sxtb w10, w9    -> smov w10, v0.b[3]
//   mov  w9, v0.s[1] ; sxtw x10, w9    -> smov x10, v0.s[1]
//   mov  x9, v0.d[1] ; sxtw x9, w9     -> smov x9, v0.s[2]
//   fmov w9, s0 ; sxtw x9, w9          -> smov x9, v0.s[0]
// Producers: UMOV Wt, Vn.B[i] / .H[i] / .S[i] and MOV Xt, Vn.D[i];
// and FMOV Wt, Sn and FMOV Xt, Dn, which move lane 0 of their size.
// The consumer is SXTB or SXTH to W or X, or SXTW, of the register
// the lane went to, extending no more bits than the lane has. An
// extension of fewer reads the lane's low bytes, which are a
// narrower lane of the same register: lane i of size s holds lanes
// i << (s - e) and up of size e, lowest first, so the SMOV names
// that one. A wider extension than the lane only copies the zero
// extension and does not fold. The general register the lane went to
// is no longer written: an extension in place overwrites it, and
// otherwise it must be dead afterwards, by the forward
// register-liveness scan. Reported as "lane move + sign extension
// foldable to SMOV".
bool check_lane_sext_fold(armlint_state *state, const cs_insn *insn,
                          size_t offset, armlint_finding *out);

// Detect a vector NOT whose result the next instruction ANDs or ORs
// with another register; the pair is BIC or ORN, which complement
// their second operand themselves:
//   mvn v1.16b, v2.16b ; and v0.16b, v3.16b, v1.16b
//     -> bic v0.16b, v3.16b, v2.16b
//   mvn v1.16b, v2.16b ; orr v1.16b, v1.16b, v3.16b
//     -> orn v1.16b, v3.16b, v2.16b
// The complement is exactly one of the consumer's two sources (AND
// and ORR commute; with both it is a copy of the complement). The
// NOT is deleted, so the rewrite finds its source intact at the
// consumer, a NOT in place included. The consumer may be the NOT's
// width or narrower -- a 64-bit consumer reads and writes the low
// half alone, as BIC or ORN of that width does -- but not wider: a
// 64-bit NOT leaves zeros in the top half, where a 128-bit BIC would
// see the complement. The complement's register is no longer
// written: the consumer overwrites it, or it must be dead afterwards
// by the FP/vector register liveness scan. Reported as "vector MVN +
// AND/ORR foldable to BIC/ORN".
bool check_vector_not_fold(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Detect a vector shift right by immediate whose result the next
// instruction adds onto its own destination; the pair is the
// shift-right-accumulate form of the shift:
//   ushr v1.4s, v2.4s, #3 ; add v0.4s, v0.4s, v1.4s
//     -> usra v0.4s, v2.4s, #3
// USHR folds to USRA, SSHR to SSRA, and the rounding URSHR and SRSHR
// to URSRA and SRSRA: each shifts a lane as its producer does and
// adds it to the destination's lane modulo the lane size, as ADD
// does. The ADD has the shift's lane size, reads the shifted value
// as exactly one source, and writes its other source, since the
// accumulate forms are in place. It may be narrower than the shift
// (both then work on the low half and zero the top) but not wider: a
// 64-bit shift leaves zeros in the top half. The shift is deleted,
// so its source is intact at the ADD even when it shifted in place.
// The shifted value's register is no longer written and must be dead
// afterwards, by the FP/vector register liveness scan. The scalar D
// forms are not matched. Reported as "vector shift right + ADD
// foldable to shift-right-accumulate".
bool check_vector_sra_fold(armlint_state *state, const cs_insn *insn,
                           size_t offset, armlint_finding *out);

// Detect a widening vector shift left (USHLL or SSHLL, UXTL or SXTL
// when it shifts by 0, and their upper-half forms) whose result the
// next instruction shifts left again; the pair is one widening
// shift by the sum:
//   uxtl v1.8h, v2.8b ; shl v1.8h, v1.8h, #3   -> ushll v1.8h, v2.8b, #3
//   ushll v1.8h, v2.8b, #7 ; shl v1.8h, v1.8h, #1
//                                              -> shll v1.8h, v2.8b, #8
// The SHL is the 128-bit form on the wide lanes and reads the
// widened value. With m the widening shift and n the SHL's, a sum
// below the narrow lane's size is USHLL or SSHLL by m + n. A sum of
// exactly that size shifts the whole extension out of the wide lane,
// so the signed and unsigned forms agree and SHLL, whose only shift
// is that size, is the instruction. A larger sum loses the narrow
// lane's own top bits and does not fold. The widening shift is
// deleted, so its source is intact at the SHL. The widened value's
// register is no longer written: the SHL overwrites it, or it must
// be dead afterwards by the FP/vector register liveness scan.
// Reported as "vector USHLL/SSHLL + SHL foldable to one widening
// shift".
bool check_vector_shll_fold(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Detect an X-form ADD-immediate (non-S-variant) immediately followed
// by an unsigned-offset LDR or STR whose base register equals Rd of
// the ADD. The pair folds to a single immediate-offset access,
// summing the two displacements:
//   add xt, xn, #a  ; ldr xt, [xt]      -> ldr xt, [xn, #a]
//   add xt, sp, #a  ; ldr xt, [xt]      -> ldr xt, [sp, #a]
//   add xt, xn, #a  ; ldr xt, [xt, #b]  -> ldr xt, [xn, #(a+b)]
//   add xt, sp, #a  ; str x0, [xt]      -> str x0, [sp, #a]
// The load's destination width may be W or X (same register number as
// Xt): writing Wt zeros bits 63..32 of Xt, overwriting the address
// regardless of size. LDRB/LDRH, the sign-extending
// LDRSB/LDRSH/LDRSW, and the STRB/STRH/STR store consumers fold the
// same way (PRFM is excluded: its Rt is a prefetch operation, not a
// destination).
//
// Both spellings of the access are decoded. AArch64 encodes a
// base-plus-offset access either with an imm12 scaled by the transfer
// size (non-negative) or with the unscaled LDUR/STUR form's signed
// imm9 byte count, and an assembler picks per instruction. Which one
// it picked says nothing about whether the sum folds, so both decode
// to a signed byte displacement and mix freely:
//   add xt, xn, #16 ; ldur xt, [xt, #-8]  -> ldr  xt, [xn, #8]
//   add xt, xn, #16 ; ldur xt, [xt, #-32] -> ldur xt, [xn, #-16]
//
// Encoding constraint: the combined byte offset must encode in one
// spelling or the other -- non-negative, on the access-size grid and
// under 4095 * size for the scaled form, or within -256..255 for the
// unscaled one. An unscaled input carries no alignment guarantee, so
// neither property can be inferred from the ADD's immediate and the
// sum itself is tested. That also admits sums the old scaled-only
// test refused: a misaligned ADD immediate under a scaled access
// lands outside imm12 but inside imm9, so "add x3, x1, #4 ;
// ldr x3, [x3]" folds to "ldur x3, [x1, #4]". The output spelling is
// chosen from the sum alone, and the ADD's sh=1 form (imm12 << 12) is
// supported. The -256 floor is unreachable from this producer --
// ADD-immediate is non-negative and imm9 bottoms out at -256 -- but
// the guard states the encoding's range, not this caller's reach.
//
// The pre-indexed, post-indexed and register-offset members of the
// unscaled encoding group are excluded: the first two write the sum
// back to the base, so deleting the ADD would drop an observable
// update, and the third has no immediate slot to fold into.
//
// Soundness: the rewrite deletes the ADD, so its Rd must be dead
// afterward. A load whose Rt equals the ADD's Rd proves that
// structurally (the write to Wt/Xt destroys the address value) and
// reports immediately. Every other consumer -- a store, or a load
// into a different register -- defers through the forward
// register-liveness scan and reports only once a later instruction
// overwrites the address register before any read or control
// transfer. A store whose data register is the ADD's Rd never folds:
// the rewritten store would read the deleted sum. Store findings are
// reported under the separate name "ADD + STR foldable to
// immediate-offset STR".
//
// Rn = 31 in the ADD-immediate form means SP (not XZR), and Rn = 31
// in the LDR unsigned-offset form also means SP -- so this is the
// canonical stack-relative load pattern (`add xt, sp, #imm; ldr xt,
// [xt]`) and is intentionally flagged. That includes imm = 0, the
// MOV-from-SP alias: `mov xt, sp; ldr xt, [xt]` -> `ldr xt, [sp]`.
// Rd = 31 in ADD-immediate also means SP; folding would write a
// discarded LDR (Rt=XZR), losing the SP update, so Rd = 31 is
// excluded. imm = 0 with a GPR source is the redundant ADD that
// check_add_sub_zero owns and is excluded here.
//
// Side entries: a memory op that is itself a direct-branch target is
// never folded -- the entering path skips the ADD (list walks re-enter
// at the load), so the merged instruction would apply the immediate on
// a path that never added it. The gate needs the branch-target map
// built by armlint_state_set_buffer; without a buffer it is off.
// Indirect branches (BR, jump tables) remain invisible to it.
//
// Both register files are matched. An access's data register has no
// bearing on its address arithmetic, so the SIMD&FP forms fold on the
// same terms as the integer ones -- in both spellings, with the log2
// transfer size coming from the encoding (16 bytes for a Q, 8 for a
// D) and setting the grid the combined offset must land on. Two
// things do turn on the register file, and both cut the same way: a
// SIMD&FP data register can never alias the integer base, so it is
// neither the read-the-deleted-sum case that blocks a store fold nor
// the load-into-its-own-base that proves the sum dead on the spot.
// Every SIMD&FP site therefore defers to the forward liveness scan.
// The pair arm has always read both files, because the pair forms
// share one encoding class with a V bit; this arm reached its
// consumer through integer-only decoders until it was taught
// otherwise, which had cost 1,830 sites in the mining corpus.
bool check_add_ldr_imm_offset(armlint_state *state,
                              const cs_insn *insn,
                              size_t offset, armlint_finding *out);

// An ADD-immediate whose EVERY use is an access that can absorb the
// immediate. check_add_ldr_imm_offset folds such an ADD into the one
// access next to it and gives up as soon as the base is read again --
// correctly, since the ADD would have to survive for the second
// consumer and the rewrite would save nothing. This check takes the
// other half of that population: when every consumer in the base's
// live range can be rebased, all of them are, and the ADD goes away.
//
//     add  x8, x0, #0x120
//     ldur w1, [x8, #-4]     ->  ldur w1, [x0, #0x11c]
//     ldr  w2, [x8, #4]      ->  ldr  w2, [x0, #0x124]
//
// Three instructions become two -- the same saving the single-access
// fold reports, off a shape it cannot see.
//
// A SOLE use also reports here, provided it is not the instruction
// directly after the ADD. That one position is the whole of
// check_add_ldr_imm_offset's reach: it clears its pending slot on
// anything that is not the consumer, so a use even one instruction
// further on is invisible to it.
//
//     add  x8, sp, #0x1e0
//     mov  w0, #0x1                  (unrelated)
//     str  q0, [x8]          ->  str q0, [sp, #0x1e0]
//
// The window this check already runs is what reaches it; nothing
// about the rewrite changes. The two checks stay disjoint by
// position: this one refuses the adjacent sole use, and at two or
// more uses the other one's deferred scan sees the base read again
// and discards.
//
// "Every use" is what has to be proven, and it is why this needs a
// forward scan where the other folds need only adjacency. The scan
// runs to whichever comes first: the base overwritten (the fold is
// safe, every use is behind us), any other read of it (a use that
// does not fold), a control transfer, or the window expiring. It also
// watches the ADD's SOURCE register, which the rewritten accesses
// read at their own offsets instead of at the ADD -- anything that
// moves it in between, a stack adjustment under an SP base included,
// invalidates the rebase.
//
// Rebasable means an access whose displacement is a plain immediate:
// the integer and SIMD&FP single accesses in both the unsigned-offset
// and the unscaled spelling, and the signed-offset pairs. Covering
// all of them matters more here than it does for a single-access
// fold, because ONE unrecognized use fails the whole site.
//
// One tracked ADD at a time: a second arriving while one is live
// replaces it, so interleaved bases report only the inner one -- a
// false negative, never a wrong finding.
bool check_add_ldr_str_multi_fold(armlint_state *state,
                                  const cs_insn *insn,
                                  size_t offset,
                                  armlint_finding *out);

// Detect an X-form ADD-immediate immediately followed by a
// zero-offset STLR/STLRB/STLRH whose base register is the ADD's Rd.
// With FEAT_LRCPC2's unscaled store-release the pair folds to a
// single instruction carrying the ADD's byte immediate:
//   add x16, x1, #8  ; stlr w0, [x16]  -> stlur w0, [x1, #8]
//   add x16, x0, #1  ; stlrb w1, [x16] -> stlurb w1, [x0, #1]
//   add x16, sp, #16 ; stlr w1, [x16]  -> stlur w1, [sp, #16]
// STLUR is a store-release of the same ordering strength as STLR:
// the rewrite moves the address computation, not the ordering. The
// acquire side is deliberately NOT flagged -- FEAT_LRCPC2's only
// offset-form acquire is LDAPUR, an acquire-RCpc that admits the
// STLR -> load reordering LDAR's RCsc forbids, so LDAR -> LDAPUR
// would break the sequentially-consistent mappings built on the
// STLR/LDAR pair (a Java volatile, a C++ seq_cst atomic).
// LDAPR -> LDAPUR would be sound but no scanned compiler output
// emits base-register LDAPR.
//
// Encoding constraint: the unscaled slot is a signed 9-bit byte
// offset with no alignment requirement, so the ADD immediate must
// be 0..255 after sh expansion. An ADD contributes only positive
// offsets; the SUB form (negative offsets down to -256) is omitted
// for lack of evidence. imm == 0 arises only through the MOV-from-SP
// alias, mirroring the unsigned-offset fold's opener.
//
// Soundness: the rewrite deletes the ADD, so its Rd must be dead
// after the store. Rd is the address, never the data (a store whose
// data register is Rd is excluded: the folded form would read the
// deleted sum), and a store never overwrites Rd on the spot, so the
// proof always defers through the forward register-liveness scan
// until Rd is overwritten before any read. A store that is itself a
// direct-branch target cannot fold: the side entry skips the ADD.
// Gated on ARMLINT_FEATURE_LRCPC2 (-m lrcpc2); silent otherwise.
bool check_add_stlr_fold(armlint_state *state,
                         const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Detect a zero-offset load/store -- an unsigned-offset LDR/STR or a
// signed-offset LDP/STP/LDPSW pair -- immediately followed by an
// X-form ADD-immediate that self-updates the base register. The two
// fold into a single post-indexed form with the ADD's byte immediate
// moved into the post-index slot:
//   ldr xt, [xn]        ; add xn, xn, #imm -> ldr xt, [xn], #imm
//   str xt, [xn]        ; add xn, xn, #imm -> str xt, [xn], #imm
//   ldr xt, [sp]        ; add sp, sp, #imm -> ldr xt, [sp], #imm
//   ldr xt, [xn]        ; sub xn, xn, #imm -> ldr xt, [xn], #-imm
//   ldp xt, xu, [sp]    ; add sp, sp, #imm -> ldp xt, xu, [sp], #imm
//     (the canonical frame epilogue)
// All four integer access sizes (B/H/W/X) and every SIMD&FP size
// (B/H/S/D/Q) are supported for singles; pairs cover W/X, LDPSW, and
// the SIMD&FP S/D/Q forms. An FP Rt never aliases the integer base,
// so the Rt == Rn writeback restriction is integer-only.
//
// Encoding constraint: single post-index uses a 9-bit signed byte
// immediate (-256..255): an ADD-imm self-update with imm in 1..255
// folds to a positive writeback, a SUB-imm self-update with imm in
// 1..256 to a negative one (-256 is the signed-9-bit minimum). Pair
// post-index uses a scaled signed 7-bit immediate: the ADD/SUB amount
// must be a multiple of the per-register transfer size (4/8/16) with
// quotient 1..63 for ADD or 1..64 for SUB. The sh=1 ADD form
// (imm >= 4096) is out of every slot's range and rejected.
//
// Soundness: ADD's Rd and Rn must both equal the access's Rn so that
// the base receives a self-update (the only form expressible as
// post-index). Rt == Rn writeback is UNPREDICTABLE for loads and
// CONSTRAINED UNPREDICTABLE for stores -- for pairs that applies to
// either data register -- so those are rejected, except when
// Rn == 31: 31 means SP for the base and XZR for a data register, so
// the two encode distinct registers and no conflict arises. A load
// pair with Rt == Rt2 is CONSTRAINED UNPREDICTABLE even without
// writeback and is never opened; a store pair with a repeated source
// (stp xzr, xzr) is well-defined and folds. LDR with Rt = 31 (load
// to XZR) is allowed for symmetry with STR of XZR. The access's
// offset must be 0; a non-zero offset combined with a post-index
// update has no single-instruction rewrite (that pattern matches
// pre-index, not post-index).
bool check_ldr_str_add_post_indexed(armlint_state *state,
                                    const cs_insn *insn,
                                    size_t offset, armlint_finding *out);

// Detect an X-form ADD-immediate self-update (Rd == Rn) immediately
// followed by a zero-offset LDR/STR or LDP/STP/LDPSW whose base
// register equals the ADD's Rd. The two fold into a single
// pre-indexed form with the ADD's byte immediate moved into the
// pre-index slot:
//   add xn, xn, #imm  ; ldr xt, [xn]      -> ldr xt, [xn, #imm]!
//   add xn, xn, #imm  ; str xt, [xn]      -> str xt, [xn, #imm]!
//   add sp, sp, #imm  ; ldr xt, [sp]      -> ldr xt, [sp, #imm]!
//   sub xn, xn, #imm  ; ldr xt, [xn]      -> ldr xt, [xn, #-imm]!
//   sub sp, sp, #imm  ; stp xt, xu, [sp]  -> stp xt, xu, [sp, #-imm]!
//     (the canonical frame prologue)
// All four integer access sizes (B/H/W/X) and every SIMD&FP size
// (B/H/S/D/Q) are supported for singles; pairs cover W/X, LDPSW, and
// the SIMD&FP S/D/Q forms. An FP Rt never aliases the integer base,
// so the Rt == Rn writeback restriction is integer-only.
//
// Encoding constraint: same slots as post-index -- 9-bit signed bytes
// for singles (ADD imm in 1..255 / SUB imm in 1..256), scaled signed
// 7-bit for pairs (a multiple of the 4/8/16-byte transfer size with
// quotient 1..63 for ADD / 1..64 for SUB). The pending ADD/SUB is
// admitted up to the largest pair writeback (1008/1024) and the
// consumer's actual range is re-checked at close.
//
// Soundness: overlaps check_add_ldr_imm_offset, which catches the
// same ADD + access shape and folds to the unsigned-offset form with
// no writeback. When Rt == Rd, only that check fires -- pre-index is
// rejected here because Rt == Rn writeback is UNPREDICTABLE
// (CONSTRAINED for stores); for pairs that applies to either data
// register, and a load pair with Rt == Rt2 (CONSTRAINED
// UNPREDICTABLE on its own) is never folded. When Rt != Rd both can
// fire: pre-index reports immediately, and the immediate-offset fold
// additionally reports once the forward scan proves the updated base
// dead -- there the writeback is pointless and its no-writeback
// rewrite is strictly better, so the two findings offer alternative
// outcomes, like the CMP-drop/CBZ-fold overlap. The Rn == 31 case is
// allowed: Rn means SP and Rt means XZR, so the two encode distinct
// registers. The access's offset must be 0; a non-zero offset
// combined with a base bump has no pre-index expression that
// preserves both the access address and the final base value. Same
// code-size/decode-slot win as post-index; no backend throughput
// change on most OoO cores.
//
// Relocation pairs: an ADD self-update immediately preceded by an
// ADR/ADRP of the same Rd never opens the pattern. That shape is the
// linker-materialized "ADRP Rd, page ; ADD Rd, Rd, #pageoff" pair
// (ELF R_AARCH64_ADD_ABS_LO12_NC, Mach-O ARM64_RELOC_PAGEOFF12, Go's
// R_ADDRARM64): the ADD immediate is a relocation field, and no
// relocation type targets the pre-indexed imm9 or pair imm7 slot, so
// no toolchain can express the fold. SUB opens are unaffected -- no
// relocation uses SUB. Same rationale as check_add_sub_zero's
// ADRP + ADD #0 suppression, tracked privately because that check
// clears the shared adr_recent flag before this one runs.
//
// Side entries: a memory op that is itself a direct-branch target is
// never folded. The rotated-loop idiom -- while (isspace(*p)) p++ --
// puts the increment at the loop top and enters at the load, so the
// pre-indexed rewrite would bump the base on the entering path too.
// The gate needs the branch-target map built by
// armlint_state_set_buffer; without a buffer it is off. Indirect
// branches (BR, jump tables) remain invisible to it.
bool check_add_ldr_str_pre_indexed(armlint_state *state,
                                   const cs_insn *insn,
                                   size_t offset, armlint_finding *out);

// Detect two adjacent unsigned-offset LDR/STR (both W or both X, or
// both the same SIMD&FP size S/D/Q -- the FP B and H sizes have no
// pair form -- same direction, same base, consecutive offsets)
// foldable into a single LDP/STP; also two adjacent unsigned-offset
// LDRSW pairs foldable into a single LDPSW (always Xt destinations,
// 4-byte transfer, load-only). The integer base-clobber guard (first
// load's Rt != Rn) does not apply to SIMD&FP pairs: an FP Rt can
// never alias the integer base. v1 supports only the unsigned-offset
// form,
// which guarantees natural alignment by construction (imm12 is
// scaled); LDUR / pre- and post-indexed forms are deferred to avoid
// the implementation-defined behaviour around unaligned LDP/STP.
// A pending LDR/STR will not pair with an LDRSW (different opcode).
//
// A repeated register pairs only for STORES: STP Rt, Rt simply
// stores the value twice (str x5, [sp] ; str x5, [sp, #8] ->
// stp x5, x5, [sp]), while LDP/LDPSW with Rt1 == Rt2 is CONSTRAINED
// UNPREDICTABLE and never folds. The W-form zero-register store pair
// keeps its narrower rewrite (STR XZR covers the same eight bytes);
// the X-form pair folds to STP XZR, XZR like any repeated source.
bool check_ldp_stp_coalesce(armlint_state *state, const cs_insn *insn,
                            size_t offset, armlint_finding *out);

// Two adjacent single accesses through one base that each move it by
// the width they transfer -- a pop or a push one register at a time --
// fold into the pair with the same writeback:
//   ldr a, [n], #s ; ldr b, [n], #s        -> ldp a, b, [n], #2s
//   str a, [n, #-s]! ; str b, [n, #-s]!    -> stp b, a, [n, #-2s]!
// W, X, LDRSW (into LDPSW) and S/D/Q, the same kind, base and
// direction both times; a load pair needs two different registers.
// Post-indexed down and pre-indexed up have no single pair. Where a
// slot is in flight the detail adds the Apple forwarding note that
// check_ldp_stp_coalesce gives.
bool check_ldp_stp_writeback_coalesce(armlint_state *state,
                                      const cs_insn *insn, size_t offset,
                                      armlint_finding *out);

// STP WZR, WZR (W-form, signed offset, no writeback) zeroes the same
// eight bytes as a single STR XZR. Report the wider single store. Only
// the 32-bit pair collapses; the 64-bit STP XZR, XZR is already the
// canonical 16-byte zero store. Writeback and STNP forms are excluded.
bool check_stp_wzr_to_str_xzr(armlint_state *state, const cs_insn *insn,
                              size_t offset, armlint_finding *out);

// A zeroing MOVI (all-zero vector) feeding an adjacent SIMD compare in
// register form folds into the compare-with-#0 form, dropping the MOVI.
// Matched compares are the signed integer CMEQ/CMGE/CMGT and the FP
// FCMEQ/FCMGE/FCMGT. The MOVI is deleted, so the zero must be dead: a
// compare that overwrites the zero register (Vd == the MOVI's
// destination) proves that and reports at once, and one into another
// register defers through the vector liveness scan. A zero left
// operand flips the ordered sense (0 >= X => X <= 0, etc.).
bool check_simd_cmp_zero(armlint_state *state, const cs_insn *insn,
                         size_t offset, armlint_finding *out);

// Advance any deferred CMP+B.cond / TST+B.cond finding's flag-liveness
// scan by one instruction. Returns true and fills *out when a stopper
// makes prior NZCV state unobservable (or false on a flag read / unsafe
// terminator / window expiry, suppressing the pending finding). Call
// once per instruction BEFORE running the per-instruction checks; if
// it were called after, a check setting a new pending in its step (1)
// would be immediately advanced against the same instruction and
// likely suppressed. The offset parameter exists for compatibility
// with the shared armlint_check_fn signature; it is unused.
bool armlint_advance_pending(armlint_state *state, const cs_insn *insn,
                             size_t offset, armlint_finding *out);

// Advance the deferred dead-compare finding (check_dead_compare) by
// one instruction. Parallel to armlint_advance_pending with a single
// difference: LIV_TERM_SAFE -- a call or a return -- suppresses the
// finding here instead of proving it. Same calling contract: once per
// instruction, before the per-instruction checks; offset unused.
bool armlint_advance_pending_dc(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Detect an S-variant ALU (ADDS/SUBS/ANDS/BICS/ADCS/SBCS) writing Rd,
// followed immediately by a CMP/CMN/TST zero test of Rd (any of the
// decode_zero_test spellings), followed immediately by B.EQ/B.NE. All
// S-variants set Z = (Rd == 0), so the zero test is recomputing the
// same Z bit. The zero test is flagged redundant once the same two
// NZCV proofs as check_cmp_zero_branch confirm dropping it is sound:
// no N/C/V observation at the branch target or on the fall-through.
// Combines with the existing CMP+B.cond -> CBZ check: both fire for
// the matching pattern, presenting alternative rewrites.
bool check_redundant_cmp_after_s_variant(armlint_state *state,
                                         const cs_insn *insn,
                                         size_t offset,
                                         armlint_finding *out);

// Mirror of check_redundant_cmp_after_s_variant one S bit over: a
// NON-flag-setting ALU whose S-variant twin exists -- ADD/SUB
// (immediate, shifted-register, extended-register) or AND/BIC --
// writing Rd, followed by a CMP/CMN/TST zero test of Rd, with up to
// ZS_GAP_MAX flag-neutral, non-branching instructions that leave
// Rd's value alone in between. Converting the ALU to its S-variant
// makes the zero test droppable:
//   add w0, w1, w2 ; cmp w0, #0 ; b.eq L -> adds w0, w1, w2 ; b.eq L
//   and w0, w0, #0x200 ; ldr w1, [x2] ; cmp w0, #0 ; csel ..., eq
//     -> ands w0, w0, #0x200 ; ldr w1, [x2] ; csel ..., eq
// Z is bit-identical (Rd == 0 either way) and so is N (the sign of
// Rd under every zero-test spelling), but the pinned carry/overflow
// differ from the computed ones: CMP pins C = 1, V = 0 and CMN/TST
// pin C = 0, V = 0, while the arithmetic S-variants produce the
// operation's real carry and overflow (changed bits: C and V). The
// logical S-forms pin C = V = 0 themselves, so only C diverges after
// a CMP spelling, and nothing at all after CMN/TST -- that flag-exact
// case emits immediately. Any other divergence defers through the
// condition-aware NZCV scan (armlint_advance_pending_zs): readers
// whose condition provably ignores every changed bit -- B.EQ/B.NE,
// B.MI/B.PL and the same conditions on the CSEL family, plus
// GE/LT/GT/LE/VS/VC after a logical producer -- keep the scan alive,
// a conditional compare with a safe condition completes the proof
// (it rewrites all of NZCV), and a full flags write or a PCS
// boundary (BL/BLR/RET) emits. C-condition readers (CS/CC/HI/LS),
// ADC/SBC, opaque flag readers, other branches, and window expiry
// discard. A passing B.cond's taken edge leaves with the changed bits
// live, so they must die there too: nzcv_bits_dead_at_target walks
// from the target under the same condition-aware rules.
//
// The S-variant spelling is the producer's mnemonic plus "s" for
// every member, including the NEG alias (SUB from ZR), whose twin is
// NEGS. Rd = 31 producers are excluded (SP for the immediate and
// extended forms, a dead ZR write for the shifted ones), as is
// ADD/SUB immediate with imm == 0 (check_add_sub_zero's shape, whose
// MOV-from-SP alias must not gain an "s"). ADC/SBC are left out of
// v1, and a newer producer takes over the single pending slot. The
// gap refuses the SVE/SME spaces and MSR-NZCV wholesale: hidden flag
// writers there would sit between the relocated flag-setting and the
// dropped test. Combines with the CMP+B.cond -> CBZ check: both
// fire, presenting alternative rewrites. Reported as "ADD/SUB/AND/
// BIC + zero-CMP foldable to S-variant"; the shape is common in
// compiler output that materializes a value and separately tests it
// (ART emits it for every masked-bit condition feeding a select).
bool check_zero_cmp_to_s_variant(armlint_state *state,
                                 const cs_insn *insn,
                                 size_t offset,
                                 armlint_finding *out);

// Detect a non-S ADD/SUB and its compare twin of the same two
// operands adjacent in either order; the pair folds to a single
// S-variant:
//   sub wd, wn, wm ; cmp wn, wm -> subs wd, wn, wm
//   cmp wn, wm ; sub wd, wn, wm -> subs wd, wn, wm
//   add wd, wn, wm ; cmn wn, wm -> adds wd, wn, wm
// CMP Rn, Rm is SUBS ZR, Rn, Rm and CMN Rn, Rm is ADDS ZR, Rn, Rm --
// the identical computation -- and NZCV is a function of the
// operands only, never Rd, so the folded S-variant's flags are
// bit-identical to the compare's in all four bits. No flag-liveness
// scan is needed: downstream may read any condition. This is the
// rare fully flag-exact rewrite, unlike the zero-CMP fold above,
// whose C/V diverge.
//
// The operand match is by encoding: the compare must be exactly the
// ALU's word with the S bit set and Rd = 31, which covers the
// immediate, shifted-register and extended-register forms, forces
// equal widths, shift types/amounts and extend options, and pairs
// the families automatically (an ADD's compare spelling is CMN, a
// SUB's is CMP; ADD + CMP never matches). ADD commutes, so the
// swapped-operand CMN (cmn x2, x1 against add x0, x1, x2) also
// folds for the plain unshifted register form -- it sums the same
// values, so all four NZCV bits match. Only that form swaps: a
// nonzero shift amount breaks the symmetry, the immediate form has
// no second register, the extended form extends Rm only, and
// subtraction does not commute (the reversed cmp wm, wn never
// matches).
//
// In the ALU-first order the compare runs after the ALU wrote Rd, so
// Rd must not be one of the compared registers (the compare read the
// result there, and the folded S-variant would use pre-ALU values);
// the compare-first order writes nothing before the ALU and needs no
// such restriction. Rd = 31 producers are excluded: SP for the
// immediate and extended forms -- the S-variant's Rd = 31 is ZR, so
// the fold would drop an observable SP update -- and a dead ZR write
// for the shifted form. An immediate of 0 is excluded across the
// family (degenerate pairs; the ADD side's MOV-from-SP alias
// spelling must not gain an "s"). The S spelling is the ALU's
// mnemonic plus "s" (NEGS for the NEG alias). Reported per family as
// "SUB + CMP of identical operands foldable to SUBS" / "ADD + CMN of
// identical operands foldable to ADDS"; the shape appears when code
// computes a sum or difference and separately compares the same
// operands (hand-written bounds checks, naive codegen).
bool check_sub_cmp_fold(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);

// Detect a flag-setting ADD/SUB (ADDS/SUBS in any of the three
// forms, including the CMP/CMN aliases) immediately followed by a
// compare of its OWN operands:
//   subs x0, x1, x2 ; cmp x1, x2   -> drop the cmp
//   adds x0, x1, x2 ; cmn x1, x2   -> drop the cmn
// The producer already computed exactly these flags, so the compare
// recomputes the same NZCV and is simply dropped -- nothing else is
// rewritten (unlike the non-S sibling check_sub_cmp_fold, no
// mnemonic gains an "s", so even the imm = 0 spellings need no
// exclusion). The swapped-operand CMN also matches for the plain
// unshifted ADDS (commutative sum, same guard rules as the sibling),
// and a producer with Rd = 31 is itself a compare, making the pair
// an adjacent duplicate compare -- equally droppable.
//
// The compare must not read the producer's destination (Rd among
// the compared registers reads the result, not the original
// operand). Distinct from check_redundant_cmp_after_s_variant,
// which flags the compare of the RESULT against zero; this check
// flags the compare of the operands. Reported per family as
// "SUBS + CMP of identical operands: redundant compare" /
// "ADDS + CMN of identical operands: redundant compare".
bool check_subs_cmp_redundant(armlint_state *state, const cs_insn *insn,
                              size_t offset, armlint_finding *out);

// Detect a compare whose NZCV no instruction reads before the flags
// are overwritten wholesale. A compare writes no register -- CMP/CMN
// are ADDS/SUBS discarding into the zero register, TST is ANDS doing
// the same, and CCMP/CCMN have no destination field -- so flags that
// nothing reads leave the instruction with no effect at all. The
// rewrite is a deletion, which makes this the one member of the
// dead-flag family worth reporting: dropping the S bit off an
// ADDS/SUBS whose destination is still live costs the same byte count
// and the same cycle, while deleting a compare returns a whole
// instruction slot.
//
// The deadness proof accepts exactly one stopper, a later full write
// of NZCV. The shared advancer would also accept a call or a return,
// on the strength of the PCS leaving the condition flags undefined
// across both -- LLVM states that rule in as many words and its
// machine outliner leans on it, outlining only ranges where NZCV is
// dead (which is why an outlined function's tail is a place these
// turn up). But that is an argument about a callee rather than about
// code in front of the scanner, and hand-written assembly does not
// have to honor it: a context restore ending `msr nzcv, x8 ; ret`
// reads perfectly dead to a PCS-trusting scan. Deleting an
// instruction is not where that argument gets spent, so
// armlint_advance_pending_dc refuses both terminators.
//
// No side-entry gate is needed even though the window spans several
// instructions. Only the head is deleted and nothing else in the
// window changes, so a path entering in the middle never executed the
// compare and cannot observe the flags it did not write. The finding
// is one instruction wide, which is how it is reported.
//
// FCMP/FCMPE and FCCMP/FCCMPE are excluded despite being equally
// destination-free: they also set the FPSR cumulative exception bits
// and, with the matching FPCR trap enabled, may trap on a NaN, so a
// deletion drops architectural state an NZCV scan cannot see. ADCS
// and SBCS to ZR are omitted for population rather than soundness --
// the corpus has none. Neither exclusion costs a finding.
//
// Overlaps check_subs_cmp_redundant only on an adjacent pair of
// identical compares, where that check reports the second as
// redundant and this one the first as dead. Both rewrites are
// correct; the corpus contains no such pair.
bool check_dead_compare(armlint_state *state, const cs_insn *insn,
                        size_t offset, armlint_finding *out);

// Advance the deferred "redundant CMP after S-variant" finding's
// flag-liveness scan by one instruction. Parallel to
// armlint_advance_pending; call before per-instruction checks each
// step. The offset parameter exists for compatibility with the shared
// armlint_check_fn signature; it is unused.
bool armlint_advance_pending_sv(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Advance the deferred "ALU + zero-CMP -> S-variant" finding's
// condition-aware flag-liveness scan by one instruction (see
// check_zero_cmp_to_s_variant: readers whose condition ignores the
// rewrite's changed NZCV bits pass instead of discarding). Parallel
// to armlint_advance_pending; call before per-instruction checks
// each step. The offset parameter exists for compatibility with the
// shared armlint_check_fn signature; it is unused.
bool armlint_advance_pending_zs(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Advance the shared dead-register deferral's forward register-liveness
// scan by one instruction. This slot gates every fold whose rewrite
// deletes the producer of a register that no consumer overwrite proves
// dead: the MOV-chain folds (MOV #0 -> ZR, the strength reductions,
// the immediate/offset/FMOV folds), the BFXIL/BFI synthesis, the CSET
// inversion folds, the address folds' store and fresh-destination
// load consumers, and the producer folds' (shift, funnel, extend,
// MUL/SMULL, NEG, MVN) fresh-destination consumers. Parallel to
// armlint_advance_pending; call before per-instruction checks each
// step. The offset parameter exists for compatibility with the shared
// armlint_check_fn signature; it is unused.
bool armlint_advance_pending_mz(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// The same scan over the second deferral slot: two findings can wait
// on a register's death at once, and a check function yields one
// finding a call, so each slot has its own registry entry.
bool armlint_advance_pending_mz2(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Advance the deferred B.VS/B.VC finding (check_mov_cmp_branch_bvs)
// by one instruction: the NZCV scan of armlint_advance_pending and
// the register scan of armlint_advance_pending_mz run side by side,
// and the finding emits once both have proven their value dead (an
// overwrite; for NZCV also a RET/BL/BLR). Either scan's read or
// unsafe terminator discards it. One instruction may settle both
// (ADDS into the constant register) or settle one while breaking the
// other (CSET into it reads the flags); the break wins. Sixteen
// undecided instructions expire it.
bool armlint_advance_pending_bvs(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Advance the deferred single-bit-test TBZ/TBNZ finding's two-edge
// register-liveness scan by one instruction (see check_single_bit_cbz).
// Emits the stashed finding when an instruction overwrites the masked
// temp before any read or control transfer AND the folded branch's
// target lies within the clean scanned span, so the taken edge shares
// the proof. Unlike the other advancers this one uses its offset
// parameter -- the containment gate compares the kill's offset against
// the branch target's.
bool armlint_advance_pending_tb(armlint_state *state, const cs_insn *insn,
                                size_t offset, armlint_finding *out);

// Resolve the pending CSET-recompare finding: the NZCV scan proving
// the re-tested flags die unread after their single verified EQ/NE
// consumer (emit at the next flag write or safe terminator, discard
// on any further reader).
bool armlint_advance_pending_crc(armlint_state *state, const cs_insn *insn,
                                 size_t offset, armlint_finding *out);

// Close any open sequence at end-of-region. Returns true and fills *out
// if the closed sequence is reportable.
bool armlint_flush(armlint_state *state, armlint_finding *out);

// Tallies optimization opportunities by type (finding name) across one
// or more check_instructions runs, so the driver can print a
// by-prevalence summary. Opaque; created/destroyed by the caller.
typedef struct armlint_summary armlint_summary;

armlint_summary *armlint_summary_create(void);
void armlint_summary_destroy(armlint_summary *summary);

// Print the accumulated counts as "Optimization opportunities by type",
// one line per finding name sorted by descending count (ties broken by
// name); then, when a scan with a symbol table has emitted findings,
// "Optimization opportunities by function" -- the ten functions
// holding the most, the rest summed into a residue line, and the
// findings placed under no anchor as their own row; then the bytes
// skipped unlinted when there were any (see armlint_summary_skipped).
// Each block emits a trailing blank line; a no-op when all are empty.
void armlint_summary_print(const armlint_summary *summary);

// Total instructions decoded across the check_instructions runs tallied
// into this summary (data-in-text slots are not counted). Returns 0 for
// a NULL summary.
size_t armlint_summary_instructions(const armlint_summary *summary);

// Bytes the lint scan stepped over without linting, across all runs:
// words this Capstone build cannot decode (resynchronized past one
// word at a time) and, under ARMLINT_FEATURE_V8POOL, the constant
// pools it skips whole. Non-zero means partial coverage of the range,
// so a clean count is not a clean sweep. 0 for a NULL summary.
size_t armlint_summary_skipped(const armlint_summary *summary);

// What a word admits as a BTI landing pad, for the driver's -b
// verification of an ELF binary's indirect branch targets. With
// FEAT_BTI enforced (the GNU property note's BTI bit, which the loader
// maps the pages PROT_BTI from) an indirect branch must land on a BTI
// whose targets field admits it -- BTI c takes BLR and the BR x16/x17
// of a PLT entry, BTI j takes any BR, BTI jc both -- and PACIASP and
// PACIBSP count as BTI c, since every function that signs its return
// address opens with one. Any other word, or a target too close to the
// end of the buffer for a whole word, admits nothing. The flags are
// ARMLINT_BTI_CALL (BLR, and BR through x16 or x17) and ARMLINT_BTI_JUMP
// (BR through any register).
enum {
    ARMLINT_BTI_CALL = 1,
    ARMLINT_BTI_JUMP = 2,
};
unsigned armlint_bti_landing(const uint8_t *buf, size_t len, size_t offset);

// A code anchor for attributing findings to their containing
// function: a defined text symbol, or a bare function start
// (LC_FUNCTION_STARTS in a stripped Mach-O), in which case name is
// NULL and the anchor renders by its address. The container-format
// parsing that produces these lives in the caller (main.c reads
// Mach-O nlist/function starts and ELF .symtab); the library only
// consumes the finished table.
typedef struct {
    uint64_t vaddr;
    const char *name;
    // Extent in bytes when the container records one (ELF st_size);
    // 0 when it does not (Mach-O nlist, bare function starts), in
    // which case the anchor reaches to the next one.
    uint64_t size;
} armlint_symbol;

// Format the annotation naming the function containing vaddr:
// "<_foo+0x18>", "<_foo>" when vaddr is the anchor itself, or
// "<0x100003f80+0x18>" for a nameless function start. symbols must be
// sorted by ascending vaddr with no duplicates; the greatest anchor
// at or below vaddr wins, unless it carries a size and vaddr lies at
// or past its end. Writes "" when the table is empty, when vaddr
// precedes every anchor (code before the first symbol of a section,
// e.g. Mach-O stub islands), or when it falls past the end of a sized
// anchor (a stripped ELF keeps only its exports, and the last export
// before a multi-megabyte run of unnamed code must not claim all of
// it). Very long names (mangled C++/Rust) are truncated; the
// annotation stays well formed. Returns buf.
#define ARMLINT_SYMBOL_ANNOTATION_LEN 160
const char *armlint_symbol_annotation(char *buf, size_t cap,
                                      const armlint_symbol *symbols,
                                      size_t nsymbols, uint64_t vaddr);

// The anchor the annotation above would name for vaddr, or NULL when
// it would write "": the same rules (greatest anchor at or below
// vaddr, unless sized and vaddr lies at or past its end), as data
// rather than text, for a consumer that attributes findings itself.
const armlint_symbol *armlint_symbol_lookup(const armlint_symbol *symbols,
                                            size_t nsymbols, uint64_t vaddr);

// Per-finding callback for check_instructions. vaddr is the absolute
// address of the finding's first instruction (base_addr plus its
// offset) and bytes points at that instruction's encoding inside the
// scanned buffer: insn_count * 4 bytes, the window the finding spans.
// A deferred finding is reported when its proof completes, several
// instructions past the window it names, so findings do not arrive in
// strictly increasing address order, and two checks can report the
// same address.
typedef void (*armlint_finding_fn)(void *ctx, const armlint_finding *finding,
                                   uint64_t vaddr, const uint8_t *bytes);

// Top-level driver: disassemble inst[0..len) at base_addr, run all
// checks, and return the number of findings (or -1 on a decoding
// error). In verbose mode each finding is printed -- its one-line
// summary followed by the offending instructions (indented). Otherwise
// nothing is printed per finding (a large binary may have tens of
// thousands); the caller's by-type summary is the whole report. If
// summary is non-NULL, every finding is tallied into it by type and the
// decoded-instruction total is accumulated, regardless of verbosity.
//
// symbols/nsymbols (see armlint_symbol; NULL/0 for none) annotate each
// verbose finding header with the containing function, resolved at
// base_addr + start_offset, and tally each finding by that function
// in the summary's by-function table. Symbolization changes rendering
// only: findings, counts, and by-type tallies are identical with and
// without a table.
//
// If on_finding is non-NULL it is invoked once per finding with ctx as
// its first argument (see armlint_finding_fn). It is independent of
// both summary and verbose, so a consumer wanting only the per-finding
// stream passes NULL for the summary and false for verbose. The
// driver's --json mode is built on it.
int check_instructions(csh handle, const uint8_t *inst, size_t len,
                       uint64_t base_addr, bool verbose,
                       armlint_summary *summary, unsigned features,
                       const armlint_symbol *symbols, size_t nsymbols,
                       armlint_finding_fn on_finding, void *ctx);

// A by-extension tally of every instruction decoded, the AArch64 analog
// of a psABI-level census: each instruction is attributed to the FEAT_*
// group it requires, and each group carries the architecture version it
// became MANDATORY at (LSE at Armv8.1, LRCPC at 8.3, DotProd at 8.4,
// ...), yielding a "compiled at least for Armv8.x" ladder. Features that
// never become mandatory (crypto, FP16, SVE, MTE) are tallied as
// optional and never raise the ladder, since any of them can be bolted
// onto an older target with a single +feature flag.
//
// Two AArch64-specific soundness rules. Hint-space PAC/BTI (PACIASP,
// AUTIASP, BTI, XPACLRI, ...) execute as NOPs on cores without the
// extension -- -mbranch-protection=standard emits them precisely so the
// binary stays v8.0-compatible -- so they are reported on their own
// branch-protection line and never raise the ladder; only the register
// forms (PACIA, AUTDA, RETAA, BRAA, ...) evidence a real Armv8.3
// target. And an undecodable word may be data in text OR an extension
// this Capstone build cannot decode, so the skipped count bounds what
// the census could have missed.
//
// The census reports presence, not requirement, with one exception the
// instruction stream itself proves: an LSE atomic behind a run-time
// test for LSE runs only on a core that has it, so it is tallied
// apart, on a line of its own, and raises nothing. Two spellings of
// the test are recognized. The outline-atomics helpers' (adrp xT ;
// ldrb wT, [xT, #lo12] ; cbz wT, right before the LSE instruction --
// the libgcc, compiler-rt and Rust compiler_builtins helpers' shared
// macro): every -moutline-atomics build links them, and on Fedora 45
// and Ubuntu 26.10 they alone put 53 and 49 Armv8.0 binaries at
// Armv8.1. And Go's, before every atomic its compiler or runtime
// writes: a flag byte's LDRB, a TBZ #0 or CBZ of it to an LL/SC loop,
// and up to four words of set-up before the LSE instruction -- an
// exclusive load opening the branch target, so that both arms do the
// operation. Other run-time dispatch -- an ifunc choosing a function
// -- counts all the same.
// Opaque; NULL is accepted everywhere.
typedef struct armlint_census armlint_census;

armlint_census *armlint_census_create(void);
void armlint_census_destroy(armlint_census *census);

// Linear-sweep decode of len bytes at base_addr, tallying each
// instruction's feature group. An undecodable word skips 4 bytes and
// resyncs, counted as skipped. features is the ARMLINT_FEATURE_* mask:
// under ARMLINT_FEATURE_V8POOL, V8 constant pools (marker plus data
// words) are stepped over without being tallied, decoded, or scanned
// for pac-ret signing words -- they are data, not skipped code.
//
// symbols/nsymbols (see armlint_symbol; NULL/0 for none) additionally
// tally per-function pac-ret coverage: each boundary inside the range
// delimits a function reaching to the next boundary (or the range
// end), and a function counts as signed when any word in its span is
// PACIASP/PACIBSP or the register-form PACIA/PACIB x30, sp.
// "Contains" rather than "opens with" tolerates shrink-wrapped
// prologues that sign only on the spilling path. The denominator is
// the boundary count -- function starts in a stripped Mach-O, FDE
// starts in a stripped ELF binary, defined text symbols otherwise --
// and the ratio is a fingerprint, not a target: leaf functions never
// spill the return address and legitimately never sign, so even
// complete pac-ret coverage sits below 100%. The same functions feed
// the rest of the hardening fingerprint (armlint_census_hardening).
void armlint_census_scan(armlint_census *census, csh handle,
                         const uint8_t *inst, size_t len,
                         uint64_t base_addr, unsigned features,
                         const armlint_symbol *symbols, size_t nsymbols);

// Print the census: totals, the mandatory-from ladder by version, the
// optional-feature and branch-protection lines, and the highest
// mandatory-from version seen. Verbose adds up to four sample addresses
// per feature, to tell real use from data decoded as code.
void armlint_census_print(const armlint_census *census, bool verbose);

size_t armlint_census_instructions(const armlint_census *census);
size_t armlint_census_skipped(const armlint_census *census);

// Per-function pac-ret coverage accumulated across scans: boundaries
// seen, and how many of those functions sign the return address. Both
// 0 when no scan supplied boundaries (the print omits the coverage
// line in that case, since 0-of-0 and "unknown" must not look alike).
size_t armlint_census_functions(const armlint_census *census);
size_t armlint_census_functions_signed(const armlint_census *census);

// The rest of the per-function hardening fingerprint, over the same
// functions, each counted from its words alone:
//
//   frame: sets x29 from sp (MOV x29, sp, or an ADD or SUB of an
//     immediate -- Go's prologue writes SUB x29, sp, #8) within its
//     first eight instructions. A leaf often keeps no frame record
//     even under -fno-omit-frame-pointer, so calling and
//     calling_frame give the share among the functions that contain
//     a BL or BLR, the ones a frame-pointer unwinder walks through.
//   canary: calls the stack protector's failure routine, which the
//     driver names (armlint_census_stack_chk). canary_gcc and
//     canary_clang count the ones whose failure call a B.NE reaches
//     straight from the compiler's canary test: GCC's
//       subs xA, xB, xN ; mov xN, #0 ; b.ne <call>
//     (the template that also clears the guard; see
//     check_dead_write) and clang's
//       cmp xA, xB ; b.ne <call>
//     -- a way to tell the two apart in a binary whose .comment is
//     stripped, as Fedora's and Ubuntu's are.
//   shadow_stack: pushes the return address onto the shadow call
//     stack (STR x30, [x18], #8) within its first eight instructions,
//     as -fsanitize=shadow-call-stack prologues do.
typedef struct {
    size_t frame;
    size_t calling;
    size_t calling_frame;
    size_t canary;
    size_t canary_gcc;
    size_t canary_clang;
    size_t shadow_stack;
} armlint_census_hardening;

// All zero for a NULL census or one no scan supplied boundaries to.
void armlint_census_hardening_get(const armlint_census *census,
                                  armlint_census_hardening *out);

// Name the stack protector's failure routine (__stack_chk_fail) for
// the scans that follow, in the two ways a container can: targets,
// the addresses a BL or B reaching it lands on in a linked binary (its
// PLT or __stubs entries, or its own definition), and sites, the
// addresses of the calls a relocation binds to it in an unlinked
// object, whose call words hold no destination yet. Both must be
// sorted ascending; the census keeps the pointers, so they must stay
// valid until the next call or the last scan using them. Calling this
// at all (even with nothing) tells the census the routine could be
// resolved, and the print then states the canary count; a binary the
// driver cannot resolve it in (a stripped static one) gets no line,
// since a 0 there would be a guess.
void armlint_census_stack_chk(armlint_census *census,
                              const uint64_t *targets, size_t ntargets,
                              const uint64_t *sites, size_t nsites);

// The share of a binary's code, in percent, that the FDEs of its
// .eh_frame must cover before their starts stand in for its functions.
// A stripped ELF binary's FDEs are the best function starts it carries
// when every function has unwind information, as compiled C, C++ and
// Rust do; a build that drops most of it leaves a few hundred starts
// over megabytes of code, and every per-function count is then of a
// sample nobody chose. Fedora 45 and Ubuntu 26.10 split wide: Go
// programs (whose own code has no FDEs) and both distributions'
// Chromium cover 0.0-5.2% -- the Ubuntu snap keeps 782 FDEs in 52.7M
// instructions -- and every other binary 36% or more, libffi's
// CFI-less trampoline table being the lowest, nearly all over 90%.
#define ARMLINT_FDE_MIN_COVERAGE 20

// Tell the census that the boundaries the scans supply are a stripped
// ELF binary's FDE starts, whose ranges cover `covered` of its `code`
// bytes. The print then names that source and its coverage, and below
// ARMLINT_FDE_MIN_COVERAGE percent prints that line in place of the
// per-function ones (armlint_census_functions and the rest still
// count).
void armlint_census_fde_coverage(armlint_census *census, uint64_t covered,
                                 uint64_t code);

// LSE atomics found behind a run-time test for LSE (see above):
// counted here, and in neither the LSE tally nor the ladder.
size_t armlint_census_lse_dispatched(const armlint_census *census);

// Tally for one feature by its display name ("LSE", "DotProd", "BTI",
// ...); 0 for an unknown name or NULL census.
size_t armlint_census_feature_count(const armlint_census *census,
                                    const char *name);

// Highest mandatory-from version with a nonzero tally, as minor-scaled
// decimal (81 = Armv8.1, 84 = Armv8.4); 80 when only baseline, optional
// or hint-space features were seen.
int armlint_census_highest_mandatory(const armlint_census *census);

// Duplicate code (-d): which functions of the scanned code are copies
// of one another. A function is a span the armlint_symbol boundaries
// delimit, as armlint_census_scan reads them (a sized anchor ends at
// its size, code before a range's first anchor belongs to none), or
// the whole range when no boundary lies inside it -- a JIT dump's
// blob per section. Trailing NOP and zero padding is trimmed. Each
// function is keyed twice:
//
//   identical: the words as they execute. A PC-relative field that
//     reaches outside the function (B/BL, B.cond/BC.cond, CBZ/CBNZ,
//     TBZ/TBNZ, ADR, a literal load) is keyed by the absolute address
//     it resolves to, and ADRP by its page; one inside keeps its raw,
//     position-independent encoding. Functions with one identical key
//     compute the same thing wherever they load, so a linker's
//     identical-code folding could keep one of them.
//   up to constants: the identical key with the fields that tell
//     instances of one piece of code apart masked: MOVZ/MOVN/MOVK
//     immediates, the words the function's own literal loads read
//     (and, under ARMLINT_FEATURE_V8POOL, V8 constant-pool data),
//     every target outside the function, and the low 12 bits an ADD
//     or unsigned-offset load/store adds to an ADRP page. This merges
//     a JIT's copies of one stub that differ only in the runtime
//     pointers they embed and a generic's instances that differ only
//     in what they call or address -- and, equally, two stubs that
//     differ only in a constant they guard.
//
// In scan order, the first function with a key is the original and
// later ones are its copies. Keys are 64-bit hashes plus the byte
// length, so a false merge is possible but improbable. In an unlinked
// object file every relocated field reads as zero, so functions that
// differ only in a relocated target key alike. Opaque; NULL is
// accepted everywhere.
typedef struct armlint_dedup armlint_dedup;

armlint_dedup *armlint_dedup_create(void);
void armlint_dedup_destroy(armlint_dedup *dedup);

// Key the functions of inst[0..len) at base_addr, delimited by
// symbols/nsymbols (sorted by ascending vaddr with no duplicates, as
// check_instructions takes them; NULL/0 for none). features is the
// ARMLINT_FEATURE_* mask (V8POOL marks constant pools as data). Call
// it once per code range, in scan order, before check_instructions
// runs over the same range: the range's functions stay current until
// the next call, and a summary with this dedup installed attributes
// that run's findings to them. Returns false when an allocation
// failed; the tallies of earlier ranges survive.
bool armlint_dedup_scan(armlint_dedup *dedup, const uint8_t *inst,
                        size_t len, uint64_t base_addr, unsigned features,
                        const armlint_symbol *symbols, size_t nsymbols);

// Print the report: the functions and their bytes, how many are copies
// under each key, how many distinct functions appear how often, and --
// once a summary has fed it findings -- how many findings repeat one
// an earlier copy already has, overall and by type. Verbose adds the
// most duplicated functions.
void armlint_dedup_print(const armlint_dedup *dedup, bool verbose);

size_t armlint_dedup_functions(const armlint_dedup *dedup);
uint64_t armlint_dedup_bytes(const armlint_dedup *dedup);

// Functions that copy an earlier one, and their bytes: under the
// identical key when parametric is false, up to constants when true.
size_t armlint_dedup_copies(const armlint_dedup *dedup, bool parametric);
uint64_t armlint_dedup_copy_bytes(const armlint_dedup *dedup,
                                  bool parametric);

// Findings a summary attributed to the dedup, and how many of them
// repeat an earlier copy's finding (see armlint_summary_set_dedup).
size_t armlint_dedup_findings(const armlint_dedup *dedup);
size_t armlint_dedup_repeats(const armlint_dedup *dedup);

// Install a dedup on a summary. Every finding check_instructions
// tallies into the summary is then also attributed to the function
// containing it, and it repeats when an earlier copy of that function,
// up to constants, had a finding of the same type at the same offset:
// the same advice, as the emitter sees it, counted once per shape of
// code rather than once per copy. Verbose findings that repeat end in
// " [repeat]". The by-type counts, the total and the exit status still
// count every finding. NULL uninstalls.
void armlint_summary_set_dedup(armlint_summary *summary,
                               armlint_dedup *dedup);

// One row of a function's unwind table, as the driver reads it out of
// .eh_frame: from vaddr until the next row, the canonical frame
// address is cfa_reg + cfa_offset and x30 is found as ra_rule says.
// fde is the initial location of the FDE the row belongs to; a row
// with fde 0 ends an FDE's range and describes nothing.
#define ARMLINT_UNWIND_CFA_OTHER 0xFFu  // an expression, or unreadable
enum {
    ARMLINT_UNWIND_RA_SAME,     // still in x30
    ARMLINT_UNWIND_RA_OFFSET,   // stored at CFA + ra_offset
    ARMLINT_UNWIND_RA_OTHER,    // undefined, another register, an expression
    // Stored at sp + ra_offset, sp being read when the frame is
    // unwound: DW_CFA_expression with DW_OP_breg31.
    ARMLINT_UNWIND_RA_SP_OFFSET,
};
typedef struct {
    uint64_t vaddr;
    uint64_t fde;
    int32_t cfa_offset;
    int32_t ra_offset;
    uint8_t cfa_reg;            // 31 is sp
    uint8_t ra_rule;
    uint8_t ra_signed;          // DW_CFA_AARCH64_negate_ra_state is in effect
    // The rules for the callee-saved x19..x29: two bits each of
    // reg_rules, an ARMLINT_UNWIND_RA_* value for x(19 + i) in bits
    // 2i and 2i + 1, and its offset where the rule has one.
    int16_t reg_offset[11];
    uint32_t reg_rules;
} armlint_unwind_row;

// Install unwind rows on a summary for the correctness audit's
// comparison of unwind information against the code
// (check_frame_consistency). rows are sorted by vaddr, a row that
// ends a range before one that starts at the same address, and are
// not owned: they must outlive the scans. NULL/0 uninstalls.
void armlint_summary_set_unwind(armlint_summary *summary,
                                const armlint_unwind_row *rows, size_t n);

// Constant chains (-c): the constants the scanned code builds with a
// move-wide chain of two or more instructions -- a MOVZ or MOVN and the
// MOVKs after it into the same register at the same width, the runs
// check_movz_movk_bitmask judges -- tallied by width and value and
// ranked by the instructions spent on them. The -a imm audit reports
// a constant whose consumer's immediate form it misses; this census
// counts what every constant too wide for one instruction costs.
//
// Within a function, a chain that builds a value an earlier chain of
// the same function already built is a rebuild: the code spent the
// instructions again rather than keep the value in a register. Not
// every rebuild is a miss -- builds on disjoint paths are both needed,
// and one after a call may be a spill traded away -- so the rebuild
// tallies bound what keeping or hoisting the values could save.
//
// Every word of a range is scanned, as check_instructions decodes
// them (V8 constant pools are stepped over under
// ARMLINT_FEATURE_V8POOL). The functions are the spans
// armlint_dedup_scan keys: a chain before a range's first anchor, or
// past a sized anchor's end, counts in the totals but in no function.
// A range with no anchor inside it is one function. Opaque; NULL is
// accepted everywhere.
typedef struct armlint_constants armlint_constants;

armlint_constants *armlint_constants_create(void);
void armlint_constants_destroy(armlint_constants *constants);

// Tally the chains of inst[0..len) at base_addr, and the rebuilds
// within each function symbols/nsymbols delimit (sorted by ascending
// vaddr with no duplicates, as armlint_dedup_scan takes them; NULL/0
// for none). features is the ARMLINT_FEATURE_* mask. Returns false
// when an allocation failed: the tallies of earlier ranges survive,
// this range's may be incomplete.
bool armlint_constants_scan(armlint_constants *constants,
                            const uint8_t *inst, size_t len,
                            uint64_t base_addr, unsigned features,
                            const armlint_symbol *symbols,
                            size_t nsymbols);

// Print the report: the words scanned, the chains and what they cost,
// the same for the rebuilds, and the values that cost the most
// instructions to build and to rebuild. Verbose adds sample addresses
// to each row: the value's first chains, and the function that built
// it most often, with its first builds there.
void armlint_constants_print(const armlint_constants *constants,
                             bool verbose);

// Words scanned (V8 constant pools excluded), and the functions among
// them: spans holding a word that is neither zero nor NOP, which is
// how armlint_dedup_functions counts them.
uint64_t armlint_constants_words(const armlint_constants *constants);
size_t armlint_constants_functions(const armlint_constants *constants);

// Chains and the instructions in them: every chain when rebuilds is
// false, only the rebuilds when true.
size_t armlint_constants_chains(const armlint_constants *constants,
                                bool rebuilds);
uint64_t armlint_constants_instructions(const armlint_constants *constants,
                                        bool rebuilds);

// Distinct (width, value) pairs built, and the functions that rebuild
// at least one of them.
size_t armlint_constants_values(const armlint_constants *constants);
size_t armlint_constants_rebuilding_functions(
    const armlint_constants *constants);

// What one value cost, as armlint_constants_lookup reports it.
typedef struct {
    size_t chains;
    uint64_t instructions;
    size_t rebuilds;                // chains that rebuilt it
    uint64_t rebuild_instructions;
    size_t functions;               // functions that rebuilt it
} armlint_constant_tally;

// The tally of value built at width 32 or 64. False, with *out
// zeroed, when no chain built it at that width.
bool armlint_constants_lookup(const armlint_constants *constants,
                              unsigned width, uint64_t value,
                              armlint_constant_tally *out);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif
