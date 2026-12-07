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

#include <assert.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#ifdef __APPLE__
#include <xlocale.h>    // uselocale: private per-sweep-worker locales
#endif
#include <stdlib.h>
#include <string.h>

#include <capstone/capstone.h>

#include "armlint.h"

static csh g_handle;

// A finding name the counting harnesses (run_check, run_buffer_check,
// run_features_check) leave out while set. Several negatives hand a check
// a fragment whose second instruction overwrites the first's register
// unread -- a dead write in its own right, check_dead_write's finding --
// and those tests are about the other check.
static const char *g_uncounted;
static const char *const kDeadWrite = "register write overwritten unread";


// Likewise check_branch_decided's findings, while set: several
// fragments end in a branch their own instructions decide -- a compare
// of ZR, a TST whose mask cannot reach N, a CBZ of a register a MOV or
// an AND just set -- and those tests are about the other check.
static bool g_branches_uncounted;

// And check_const_fold's, while set: a fragment computing from a
// constant it just materialized (`mov x0, #8 ; mul x3, x0, x0`) is a
// constant fold in its own right, which several strength-reduction
// negatives hold up as the better rewrite.
static bool g_folds_uncounted;

static bool g_selects_uncounted;

// Every finding a harness sees has its rewrite checked here: at most
// ARMLINT_FINDING_EDITS edits (a poisoned rewrite trips), each on its
// own word inside the window, and each replacement spelled in the
// detail or the lines, so the edits are the advice a reader sees --
// but for the findings that show the advice in another form: a
// constant the one-instruction MOV of which is the rewrite, and the
// new address of each access a multi-use ADD fold rebases.
// Tallied by name for edit_coverage().
static const char *const kEditsUnshown[] = {
    "suboptimal MOVZ/MOVK sequence",
    "ADD foldable into every access it feeds",
    NULL,
};

typedef struct {
    const char *name;
    unsigned with, without;
} edit_tally;

#define EDIT_TALLY_MAX 256
static edit_tally g_edit_tally[EDIT_TALLY_MAX];
static size_t g_edit_tallies;

// Whether TEXT names general register 31 by number: x31 or w31 as an
// operand, which is no register in A64 -- it is xzr or sp by context --
// and which GNU as refuses (clang takes it as zr).
static bool spells_r31(const char *text)
{
    for (const char *p = text; (p = strstr(p, "31")) != NULL; p++) {
        if (p - text >= 1 && (p[-1] == 'x' || p[-1] == 'w')
                && (p - text == 1 || p[-2] == ' ' || p[-2] == ','
                    || p[-2] == '[')
                && !(p[2] >= '0' && p[2] <= '9')) {
            return true;
        }
    }
    return false;
}

static bool observed(const armlint_finding *f)
{
    if (f->nedits > ARMLINT_FINDING_EDITS) {
        fprintf(stderr, "%s at 0x%zx: rewrite poisoned (%s)\n", f->name,
                f->start_offset, f->detail);
        abort();
    }
    for (unsigned i = 0; i < f->nedits; i++) {
        const armlint_edit *e = &f->edits[i];
        bool bad = e->offset < f->start_offset || e->offset % 4u != 0
            || e->offset >= f->start_offset + 4u * (size_t)f->insn_count;
        for (unsigned j = 0; j < i; j++) {
            bad |= f->edits[j].offset == e->offset;
        }
        bad |= spells_r31(e->text);
        bool shown = e->text[0] == '\0' || strstr(f->detail, e->text) != NULL;
        for (size_t u = 0; kEditsUnshown[u] != NULL && !shown; u++) {
            shown = strcmp(kEditsUnshown[u], f->name) == 0;
        }
        for (unsigned l = 0; l < ARMLINT_FINDING_LINES && !shown; l++) {
            shown = strstr(f->lines[l], e->text) != NULL;
        }
        if (bad || !shown) {
            fprintf(stderr, "%s at 0x%zx (%u instructions): edit %u at 0x%zx "
                    "\"%s\" %s (%s)\n", f->name, f->start_offset,
                    f->insn_count, i, e->offset, e->text,
                    bad ? "outside the window, repeated, or naming x31/w31"
                        : "not shown",
                    f->detail);
            abort();
        }
    }
    size_t t = 0;
    while (t < g_edit_tallies && strcmp(g_edit_tally[t].name, f->name) != 0) {
        t++;
    }
    if (t == g_edit_tallies) {
        assert(g_edit_tallies < EDIT_TALLY_MAX);
        g_edit_tally[g_edit_tallies++] = (edit_tally){ .name = f->name };
    }
    if (f->nedits > 0) {
        g_edit_tally[t].with++;
    } else {
        g_edit_tally[t].without++;
    }
    return true;
}

static void observe_cb(void *ctx, const armlint_finding *f, uint64_t vaddr,
                       const uint8_t *bytes)
{
    (void)ctx;
    (void)vaddr;
    (void)bytes;
    observed(f);
}

static bool counted(const armlint_finding *f)
{
    if (g_branches_uncounted
            && strncmp(f->name, "conditional branch that is ", 27) == 0) {
        return false;
    }
    if (g_selects_uncounted
            && strcmp(f->name, "conditional select decided by known flags")
               == 0) {
        return false;
    }
    if (g_folds_uncounted
            && strncmp(f->name, "operation on known values ", 26) == 0) {
        return false;
    }
    return g_uncounted == NULL || strcmp(f->name, g_uncounted) != 0;
}

#define DEAD_WRITES_UNCOUNTED(stmt) \
    do { g_uncounted = kDeadWrite; stmt; g_uncounted = NULL; } while (0)

#define DECIDED_BRANCHES_UNCOUNTED(stmt) \
    do { g_branches_uncounted = true; stmt; g_branches_uncounted = false; } \
    while (0)

#define DECIDED_SELECTS_UNCOUNTED(stmt) \
    do { g_selects_uncounted = true; stmt; g_selects_uncounted = false; } \
    while (0)

#define CONST_FOLDS_UNCOUNTED(stmt) \
    do { g_folds_uncounted = true; stmt; g_folds_uncounted = false; } \
    while (0)

static int run_check(const uint8_t *code, size_t code_size)
{
    cs_insn *insns = NULL;
    size_t count = cs_disasm(g_handle, code, code_size, 0, 0, &insns);
    if (count != code_size / 4) {
        if (insns != NULL) {
            cs_free(insns, count);
        }
        return -1;
    }

    armlint_state *state = armlint_state_create();
    assert(state != NULL);

    int findings = 0;
    for (size_t i = 0; i < count; i++) {
        size_t offset = (size_t)insns[i].address;
        for (size_t k = 0; k < armlint_check_registry_count; k++) {
            armlint_finding f;
            if (armlint_check_registry[k](state, &insns[i], offset, &f)
                    && observed(&f)
                    && !armlint_finding_has_side_entry(state, &f)
                    && counted(&f)) {
                findings++;
            }
        }
    }

    armlint_finding f;
    if (armlint_flush(state, &f)
            && observed(&f)
            && !armlint_finding_has_side_entry(state, &f)
            && counted(&f)) {
        findings++;
    }

    armlint_state_destroy(state);
    cs_free(insns, count);
    return findings;
}

// Like run_check, but mirrors the real driver: iterates with
// cs_disasm_iter (skipping undecodable data-in-text words) and hands
// the checks the full buffer for binary-aware literal chasing.
// run_check restricted to findings carrying a given name. Needed
// where two checks legitimately see the same window and a bare count
// would no longer say which one fired: an ADD feeding a pair load
// whose destination covers the base rejects the pre-indexed rewrite
// (the writeback would collide with a loaded register) but folds
// cleanly into an immediate-offset pair.
static int run_named_check(const uint8_t *code, size_t code_size,
                           const char *name)
{
    cs_insn *insns = NULL;
    size_t count = cs_disasm(g_handle, code, code_size, 0, 0, &insns);
    if (count != code_size / 4) {
        if (insns != NULL) {
            cs_free(insns, count);
        }
        return -1;
    }

    armlint_state *state = armlint_state_create();
    assert(state != NULL);

    int findings = 0;
    for (size_t i = 0; i < count; i++) {
        size_t offset = (size_t)insns[i].address;
        for (size_t k = 0; k < armlint_check_registry_count; k++) {
            armlint_finding f;
            if (armlint_check_registry[k](state, &insns[i], offset, &f)
                    && observed(&f)
                    && !armlint_finding_has_side_entry(state, &f)
                    && strcmp(f.name, name) == 0) {
                findings++;
            }
        }
    }

    armlint_finding f;
    if (armlint_flush(state, &f)
            && observed(&f)
            && !armlint_finding_has_side_entry(state, &f)
            && strcmp(f.name, name) == 0) {
        findings++;
    }

    armlint_state_destroy(state);
    cs_free(insns, count);
    return findings;
}

static int run_buffer_check(const uint8_t *code, size_t code_size)
{
    cs_insn *insn = cs_malloc(g_handle);
    assert(insn != NULL);
    armlint_state *state = armlint_state_create();
    assert(state != NULL);
    armlint_state_set_buffer(state, code, code_size);

    int findings = 0;
    const uint8_t *p = code;
    size_t size = code_size;
    uint64_t address = 0;
    while (size >= 4) {
        uint64_t insn_addr = address;
        if (cs_disasm_iter(g_handle, &p, &size, &address, insn)) {
            for (size_t k = 0; k < armlint_check_registry_count; k++) {
                armlint_finding f;
                if (armlint_check_registry[k](state, insn,
                                              (size_t)insn_addr, &f)
                        && observed(&f)
                        && !armlint_finding_has_side_entry(state, &f)
                        && counted(&f)) {
                    findings++;
                }
            }
        } else {
            armlint_finding f;
            if (armlint_flush(state, &f)
                    && observed(&f)
                    && !armlint_finding_has_side_entry(state, &f)
                    && counted(&f)) {
                findings++;
            }
            p += 4;
            size -= 4;
            address += 4;
        }
    }
    armlint_finding f;
    if (armlint_flush(state, &f)
            && observed(&f)
            && !armlint_finding_has_side_entry(state, &f)
            && counted(&f)) {
        findings++;
    }

    armlint_state_destroy(state);
    cs_free(insn, 1);
    return findings;
}

// run_buffer_check with the given feature bits set, for the checks
// that both read the scanned buffer and consult a knowledge bit.
static int run_features_buffer_check(const uint8_t *code, size_t code_size,
                                     unsigned features)
{
    cs_insn *insn = cs_malloc(g_handle);
    assert(insn != NULL);
    armlint_state *state = armlint_state_create();
    assert(state != NULL);
    armlint_state_set_buffer(state, code, code_size);
    armlint_state_set_features(state, features);

    int findings = 0;
    const uint8_t *p = code;
    size_t size = code_size;
    uint64_t address = 0;
    while (size >= 4) {
        uint64_t insn_addr = address;
        if (cs_disasm_iter(g_handle, &p, &size, &address, insn)) {
            for (size_t k = 0; k < armlint_check_registry_count; k++) {
                armlint_finding f;
                if (armlint_check_registry[k](state, insn,
                                              (size_t)insn_addr, &f)
                        && observed(&f)
                        && !armlint_finding_has_side_entry(state, &f)
                        && counted(&f)) {
                    findings++;
                }
            }
        } else {
            armlint_finding f;
            if (armlint_flush(state, &f)
                    && observed(&f)
                    && !armlint_finding_has_side_entry(state, &f)
                    && counted(&f)) {
                findings++;
            }
            p += 4;
            size -= 4;
            address += 4;
        }
    }
    armlint_finding f;
    if (armlint_flush(state, &f)
            && observed(&f)
            && !armlint_finding_has_side_entry(state, &f)
            && counted(&f)) {
        findings++;
    }

    armlint_state_destroy(state);
    cs_free(insn, 1);
    return findings;
}

// run_buffer_check restricted to one finding name, copying the first
// matching finding's detail into `detail` when it is not NULL: for
// the checks whose proofs read the scanned buffer (a branch target's
// NZCV) and whose rendering is the point of the test.
static int run_named_buffer_features(const uint8_t *code, size_t code_size,
                                     unsigned features, const char *name,
                                     char *detail, size_t detail_size)
{
    cs_insn *insn = cs_malloc(g_handle);
    assert(insn != NULL);
    armlint_state *state = armlint_state_create();
    assert(state != NULL);
    armlint_state_set_buffer(state, code, code_size);
    armlint_state_set_features(state, features);

    int findings = 0;
    const uint8_t *p = code;
    size_t size = code_size;
    uint64_t address = 0;
    while (size >= 4) {
        uint64_t insn_addr = address;
        if (!cs_disasm_iter(g_handle, &p, &size, &address, insn)) {
            p += 4;
            size -= 4;
            address += 4;
            continue;
        }
        for (size_t k = 0; k < armlint_check_registry_count; k++) {
            armlint_finding f;
            if (armlint_check_registry[k](state, insn, (size_t)insn_addr,
                                          &f)
                    && observed(&f)
                    && !armlint_finding_has_side_entry(state, &f)
                    && strcmp(f.name, name) == 0) {
                if (findings == 0 && detail != NULL) {
                    snprintf(detail, detail_size, "%s", f.detail);
                }
                findings++;
            }
        }
    }
    armlint_state_destroy(state);
    cs_free(insn, 1);
    return findings;
}

static int run_named_buffer_check(const uint8_t *code, size_t code_size,
                                  const char *name, char *detail,
                                  size_t detail_size)
{
    return run_named_buffer_features(code, code_size, 0, name, detail,
                                     detail_size);
}

// The same with feature bits set and no detail wanted.
static void write_le32(uint8_t out[4], uint32_t word);

// One word-level case of a table-driven test: run the registry over
// WORDS with the buffer set, count the findings named NAME, and
// require EXPECT of them -- with the first one's detail equal to
// DETAIL_WANT where that is given. WHAT and I name the case in the
// failure message.
static void check_word_case(const char *what, size_t i, const char *name,
                            const uint32_t *words, size_t n, int expect,
                            const char *detail_want)
{
    uint8_t code[64];
    assert(n * 4u <= sizeof(code));
    for (size_t k = 0; k < n; k++) {
        write_le32(&code[4 * k], words[k]);
    }
    char detail[ARMLINT_FINDING_DETAIL_LEN] = "";
    int got = run_named_buffer_check(code, n * 4u, name, detail,
                                     sizeof(detail));
    if (got != expect
            || (detail_want != NULL && strcmp(detail, detail_want) != 0)) {
        fprintf(stderr, "%s case %zu: %d findings (want %d), detail "
                "\"%s\"\n", what, i, got, expect, detail);
        if (detail_want != NULL) {
            fprintf(stderr, "  wanted detail \"%s\"\n", detail_want);
        }
        assert(0);
    }
}

static int run_named_features_buffer_check(const uint8_t *code,
                                           size_t code_size,
                                           unsigned features,
                                           const char *name)
{
    return run_named_buffer_features(code, code_size, features, name, NULL,
                                     0);
}

// Like run_check, but with the given ISA-extension features enabled.
static int run_features_check(const uint8_t *code, size_t code_size,
                              unsigned features)
{
    cs_insn *insns = NULL;
    size_t count = cs_disasm(g_handle, code, code_size, 0, 0, &insns);
    if (count != code_size / 4) {
        if (insns != NULL) {
            cs_free(insns, count);
        }
        return -1;
    }

    armlint_state *state = armlint_state_create();
    assert(state != NULL);
    armlint_state_set_features(state, features);

    int findings = 0;
    for (size_t i = 0; i < count; i++) {
        size_t offset = (size_t)insns[i].address;
        for (size_t k = 0; k < armlint_check_registry_count; k++) {
            armlint_finding f;
            if (armlint_check_registry[k](state, &insns[i], offset, &f)
                    && observed(&f)
                    && !armlint_finding_has_side_entry(state, &f)
                    && counted(&f)) {
                findings++;
            }
        }
    }

    armlint_finding f;
    if (armlint_flush(state, &f)
            && observed(&f)
            && !armlint_finding_has_side_entry(state, &f)
            && counted(&f)) {
        findings++;
    }

    armlint_state_destroy(state);
    cs_free(insns, count);
    return findings;
}

// Drive the real check_instructions loop -- the only place the V8POOL
// constant-pool skip lives -- over a raw buffer.
// run_features_check restricted to one finding name. Needed where a
// fragment built for one feature-gated check also, legitimately, trips
// another: a `eor vd, vn, vn` written to show the SHA3 fold declining
// is itself a vector self-op.
static int run_named_features_check(const uint8_t *code, size_t code_size,
                                    unsigned features, const char *name)
{
    cs_insn *insns = NULL;
    size_t count = cs_disasm(g_handle, code, code_size, 0, 0, &insns);
    if (count != code_size / 4) {
        if (insns != NULL) {
            cs_free(insns, count);
        }
        return -1;
    }

    armlint_state *state = armlint_state_create();
    assert(state != NULL);
    armlint_state_set_features(state, features);

    int findings = 0;
    for (size_t i = 0; i < count; i++) {
        size_t offset = (size_t)insns[i].address;
        for (size_t k = 0; k < armlint_check_registry_count; k++) {
            armlint_finding f;
            if (armlint_check_registry[k](state, &insns[i], offset, &f)
                    && observed(&f)
                    && !armlint_finding_has_side_entry(state, &f)
                    && strcmp(f.name, name) == 0) {
                findings++;
            }
        }
    }

    armlint_finding f;
    if (armlint_flush(state, &f)
            && observed(&f)
            && !armlint_finding_has_side_entry(state, &f)
            && strcmp(f.name, name) == 0) {
        findings++;
    }

    armlint_state_destroy(state);
    cs_free(insns, count);
    return findings;
}

static int run_driver_check(const uint8_t *code, size_t code_size,
                            unsigned features)
{
    return check_instructions(g_handle, code, code_size, 0, false, NULL,
                              features, NULL, 0, observe_cb, NULL);
}

static int run_cssc_check(const uint8_t *code, size_t code_size)
{
    return run_features_check(code, code_size, ARMLINT_FEATURE_CSSC);
}

static int run_lrcpc2_check(const uint8_t *code, size_t code_size)
{
    return run_features_check(code, code_size, ARMLINT_FEATURE_LRCPC2);
}

static int run_pauth_check(const uint8_t *code, size_t code_size)
{
    return run_features_check(code, code_size, ARMLINT_FEATURE_PAUTH);
}

static int run_pac_audit_check(const uint8_t *code, size_t code_size)
{
    return run_features_check(code, code_size, ARMLINT_AUDIT_PAC);
}

static int run_lse_check(const uint8_t *code, size_t code_size)
{
    return run_features_check(code, code_size, ARMLINT_FEATURE_LSE);
}

static int run_fp16_check(const uint8_t *code, size_t code_size)
{
    return run_features_check(code, code_size, ARMLINT_FEATURE_FP16);
}

// The compare-and-branch check proves NZCV dead at the branch target,
// which needs the scanned buffer -- so these run through the real
// driver loop (which sets it) rather than run_features_check.
static int run_cmpbr_check(const uint8_t *code, size_t code_size)
{
    return run_driver_check(code, code_size, ARMLINT_FEATURE_CMPBR);
}

static int run_cmpbr_unarmed(const uint8_t *code, size_t code_size)
{
    return run_driver_check(code, code_size, 0);
}

// The SHA3 folds are gated by the central side-entry check, so these
// also run through the driver loop (which builds the branch-target
// map from the scanned buffer).
static int run_sha3_check(const uint8_t *code, size_t code_size)
{
    return run_driver_check(code, code_size, ARMLINT_FEATURE_SHA3);
}

// The ADD/SUB chain fold needs no feature bit, but the side-entry case
// wants the branch-target map, so drive the real loop here too.
static int run_chain_check(const uint8_t *code, size_t code_size)
{
    return run_driver_check(code, code_size, 0);
}

#define EXPECT_FINDINGS(expected, ...) \
do { \
    static const uint8_t bytes[] = { __VA_ARGS__ }; \
    int findings = run_check(bytes, sizeof(bytes)); \
    if (findings != (expected)) { \
        fprintf(stderr, "%s:%d: expected %d findings, got %d for:", \
            __FILE__, __LINE__, (expected), findings); \
        for (size_t _i = 0; _i < sizeof(bytes); _i++) { \
            fprintf(stderr, " %02x", bytes[_i]); \
        } \
        fprintf(stderr, "\n"); \
    } \
    assert(findings == (expected)); \
} while (0)


static void test_is_bitmask_immediate_32(void)
{
    // Excluded values.
    assert(!is_bitmask_immediate(0, 32));
    assert(!is_bitmask_immediate(0xffffffffu, 32));

    // Single-bit and small runs.
    assert(is_bitmask_immediate(1, 32));
    assert(is_bitmask_immediate(2, 32));
    assert(is_bitmask_immediate(3, 32));
    assert(is_bitmask_immediate(0x80000000u, 32));
    assert(is_bitmask_immediate(0xc0000000u, 32));

    // Replicating patterns.
    assert(is_bitmask_immediate(0x55555555u, 32));  // esize=2
    assert(is_bitmask_immediate(0xaaaaaaaau, 32));  // esize=2
    assert(is_bitmask_immediate(0x66666666u, 32));  // esize=4
    assert(is_bitmask_immediate(0x99999999u, 32));  // esize=4
    assert(is_bitmask_immediate(0xf0f0f0f0u, 32));  // esize=8
    assert(is_bitmask_immediate(0x0f0f0f0fu, 32));  // esize=8
    assert(is_bitmask_immediate(0xff00ff00u, 32));  // esize=16
    assert(is_bitmask_immediate(0xffff0000u, 32));  // esize=32, rotated run

    // Common masks.
    assert(is_bitmask_immediate(0xffu, 32));
    assert(is_bitmask_immediate(0xffffu, 32));

    // Non-rotated-run patterns at smallest replicating esize.
    assert(!is_bitmask_immediate(0x12345678u, 32));
    assert(!is_bitmask_immediate(0xdeadbeefu, 32));
    assert(!is_bitmask_immediate(0x10010010u, 32));
}

static void test_is_bitmask_immediate_64(void)
{
    assert(!is_bitmask_immediate(0, 64));
    assert(!is_bitmask_immediate(~(uint64_t)0, 64));

    // 0xffffffff is all-ones in 32-bit but a valid bitmask in 64-bit
    // (a rotated 32-bit run within the 64-bit register).
    assert(is_bitmask_immediate(0xffffffffu, 64));

    assert(is_bitmask_immediate(0x5555555555555555ULL, 64));
    assert(is_bitmask_immediate(0xaaaaaaaaaaaaaaaaULL, 64));
    assert(is_bitmask_immediate(0xf0f0f0f0f0f0f0f0ULL, 64));
    assert(is_bitmask_immediate(0x0000000100000001ULL, 64));  // esize=32

    // NOT(1): one zero bit. Rotated run of 63 ones at esize=64.
    assert(is_bitmask_immediate(0xfffffffffffffffeULL, 64));

    assert(!is_bitmask_immediate(0x123456789abcdef0ULL, 64));
    assert(!is_bitmask_immediate(0x1000001000000000ULL, 64));
}

// Write a 32-bit instruction word as little-endian bytes -- AArch64
// is always little-endian for code. Every encoder below ends with
// this 4-byte split.
static inline void write_le32(uint8_t out[4], uint32_t op)
{
    out[0] = op & 0xff;
    out[1] = (op >> 8) & 0xff;
    out[2] = (op >> 16) & 0xff;
    out[3] = (op >> 24) & 0xff;
}

// MOVZ Wd, #imm16
// sf=0, opc=10, fixed=100101, hw=00, imm16, Rd
// Encoding base: 0x52800000
static void movz_w(uint8_t out[4], unsigned rd, uint16_t imm16)
{
    uint32_t op = 0x52800000u
        | ((uint32_t)(imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// MOVZ Wd, #imm16, LSL #(hw*16)
static void movz_w_hw(uint8_t out[4], unsigned rd, uint16_t imm16,
                      unsigned hw)
{
    uint32_t op = 0x52800000u
        | ((uint32_t)(hw & 0x3u) << 21)
        | ((uint32_t)(imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// MOVK Wd, #imm16, LSL #(hw*16)
// Encoding base: 0x72800000
static void movk_w(uint8_t out[4], unsigned rd, uint16_t imm16, unsigned hw)
{
    uint32_t op = 0x72800000u
        | ((uint32_t)(hw & 0x3u) << 21)
        | ((uint32_t)(imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// MOVZ Xd, #imm16, LSL #(hw*16). Encoding base: 0xd2800000
static void movz_x(uint8_t out[4], unsigned rd, uint16_t imm16, unsigned hw)
{
    uint32_t op = 0xd2800000u
        | ((uint32_t)(hw & 0x3u) << 21)
        | ((uint32_t)(imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// MOVK Xd. Encoding base: 0xf2800000
static void movk_x(uint8_t out[4], unsigned rd, uint16_t imm16, unsigned hw)
{
    uint32_t op = 0xf2800000u
        | ((uint32_t)(hw & 0x3u) << 21)
        | ((uint32_t)(imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// MOVN Xd. Encoding base: 0x92800000
static void movn_x(uint8_t out[4], unsigned rd, uint16_t imm16, unsigned hw)
{
    uint32_t op = 0x92800000u
        | ((uint32_t)(hw & 0x3u) << 21)
        | ((uint32_t)(imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// MOVN Wd, #imm16 (hw=0). Encoding base: 0x12800000
static void movn_w(uint8_t out[4], unsigned rd, uint16_t imm16)
{
    uint32_t op = 0x12800000u
        | ((uint32_t)(imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// MOVN Wd, #imm16, LSL #(hw*16)
static void movn_w_hw(uint8_t out[4], unsigned rd, uint16_t imm16,
                      unsigned hw)
{
    uint32_t op = 0x12800000u
        | ((uint32_t)(hw & 0x3u) << 21)
        | ((uint32_t)(imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

static int run_helper_check(uint8_t *bytes, size_t len)
{
    return run_check(bytes, len);
}

// Append a movz Xreg, #KILL_IMM overwrite so register `reg` is provably dead
// after the fragment, satisfying the forward register-liveness scan that gates
// the folds which delete a value-producing instruction: MOV #0 -> ZR, the
// MOV-constant strength reductions, and the BFXIL/BFI synthesis (whose isolate
// temp is dropped). The value is one no fragment materializes: an overwrite
// with the value the register already holds would be a recompute,
// check_value_recompute's finding, on top of the fold under test.
#define KILL_IMM 0xD1EDu

static int run_reg_dead(uint8_t *bytes, size_t len, unsigned reg)
{
    movz_x(&bytes[len], reg, KILL_IMM, 0);
    return run_check(bytes, len + 4);
}

// run_reg_dead restricted to one finding name, the pairing
// run_named_check is to run_check. The multi-use fold's negatives
// include shapes check_add_ldr_imm_offset legitimately reports -- a
// sole use sitting directly after its ADD is that check's fold -- so
// a bare count answers 1 where the question is whether THIS check
// stayed silent.
static int run_named_reg_dead(uint8_t *bytes, size_t len, unsigned reg,
                              const char *name)
{
    movz_x(&bytes[len], reg, KILL_IMM, 0);
    return run_named_check(bytes, len + 4, name);
}

// The MOV #0 and MOV-constant fixtures all materialize into x0.
static int run_x0_dead(uint8_t *bytes, size_t len)
{
    return run_reg_dead(bytes, len, 0);
}

// run_reg_dead with the LRCPC2 feature enabled: the STLUR fold's
// deleted ADD needs the same overwrite proof for its address temp.
static int run_lrcpc2_reg_dead(uint8_t *bytes, size_t len, unsigned reg)
{
    movz_x(&bytes[len], reg, KILL_IMM, 0);
    return run_lrcpc2_check(bytes, len + 4);
}


// run_reg_dead with the V8CAGE invariant asserted: the cage ORR->ADD
// fold's deleted MOV needs the same overwrite proof for its scratch.
static int run_v8cage_reg_dead(uint8_t *bytes, size_t len, unsigned reg)
{
    movz_x(&bytes[len], reg, KILL_IMM, 0);
    return run_features_check(bytes, len + 4, ARMLINT_FEATURE_V8CAGE);
}

static void test_movz_movk_sequences(void)
{
    uint8_t code[16];

    // movz w0, #0x6666 ; movk w0, #0x6666, lsl #16  -> 0x66666666 (bitmask).
    movz_w(&code[0], 0, 0x6666);
    movk_w(&code[4], 0, 0x6666, 1);
    assert(run_helper_check(code, 8) == 1);

    // movz w0, #0x1234 ; movk w0, #0x5678, lsl #16  -> 0x56781234 (not bitmask).
    movz_w(&code[0], 0, 0x1234);
    movk_w(&code[4], 0, 0x5678, 1);
    assert(run_helper_check(code, 8) == 0);

    // Single MOVZ -- one instruction, cannot shrink.
    movz_w(&code[0], 0, 0x6666);
    assert(run_helper_check(code, 4) == 0);

    // movz w0, #0x6666 ; movk w1, #0x6666, lsl #16
    // Different registers: w0 seq closes with insn_count=1 (no finding),
    // and MOVK without a base on w1 does not start a new sequence.
    movz_w(&code[0], 0, 0x6666);
    movk_w(&code[4], 1, 0x6666, 1);
    assert(run_helper_check(code, 8) == 0);

    // 4-instruction X-register sequence producing 0x5555555555555555.
    movz_x(&code[0], 0, 0x5555, 0);
    movk_x(&code[4], 0, 0x5555, 1);
    movk_x(&code[8], 0, 0x5555, 2);
    movk_x(&code[12], 0, 0x5555, 3);
    assert(run_helper_check(code, 16) == 1);

    // Same 4-instruction shape, but final value 0x1234567890abcdef is
    // not a bitmask immediate and all four halfwords are non-zero and
    // non-0xffff -- the chain is already minimal.
    movz_x(&code[0], 0, 0xcdef, 0);
    movk_x(&code[4], 0, 0x90ab, 1);
    movk_x(&code[8], 0, 0x5678, 2);
    movk_x(&code[12], 0, 0x1234, 3);
    assert(run_helper_check(code, 16) == 0);

    // MOVN x0, #0, lsl #0 followed by MOVK #0xffff -- the MOVK
    // rewrites the low 16 bits with the 0xffff they already hold. The
    // all-ones value is not bitmask-encodable, but the single MOVN
    // reaches it alone, so the two-instruction chain is flagged.
    movn_x(&code[0], 0, 0x0000, 0);
    movk_x(&code[4], 0, 0xffff, 0);
    assert(run_helper_check(code, 8) == 1);

    // 4-instruction chain for 0xffffffff12345678: not a bitmask
    // immediate, but two of the four halfwords are 0xffff, so the
    // MOVN-based chain (movn ; movk) reaches it in two -- flag.
    movz_x(&code[0], 0, 0x5678, 0);
    movk_x(&code[4], 0, 0x1234, 1);
    movk_x(&code[8], 0, 0xffff, 2);
    movk_x(&code[12], 0, 0xffff, 3);
    assert(run_helper_check(code, 16) == 1);

    // movz w0, #0xedcb ; movk w0, #0xffff, lsl #16 -> 0xffffedcb,
    // reachable by a single MOVN w0, #0x1234 -- flag.
    movz_w(&code[0], 0, 0xedcb);
    movk_w(&code[4], 0, 0xffff, 1);
    assert(run_helper_check(code, 8) == 1);

    // movz w0, #5 ; movk w0, #0, lsl #16 -- the MOVK writes a
    // halfword the MOVZ already zeroed; the MOVZ alone suffices --
    // flag.
    movz_w(&code[0], 0, 5);
    movk_w(&code[4], 0, 0, 1);
    assert(run_helper_check(code, 8) == 1);

    // movn x0, #0x1234 ; movk x0, #0x5678, lsl #16 ->
    // 0xffffffff5678edcb. Two halfwords differ from 0xffff, so the
    // MOVN-based chain is already minimal, and the value is not a
    // bitmask immediate -- no flag.
    movn_x(&code[0], 0, 0x1234, 0);
    movk_x(&code[4], 0, 0x5678, 1);
    assert(run_helper_check(code, 8) == 0);

    // movz x0, #0xffff, lsl #16 ; movk x0, #0xffff, lsl #32
    // -> 0x0000ffffffff0000, which is a rotated run of 32 ones in 64
    // bits and therefore bitmask-encodable.
    movz_x(&code[0], 0, 0xffff, 1);
    movk_x(&code[4], 0, 0xffff, 2);
    assert(run_helper_check(code, 8) == 1);

    // MOVK without a preceding MOVZ/MOVN does not start a sequence
    // (the prior value of the register is unknown), so even if two
    // MOVKs together would name a bitmask-imm value, no finding.
    movk_w(&code[0], 0, 0x6666, 0);
    movk_w(&code[4], 0, 0x6666, 1);
    assert(run_helper_check(code, 8) == 0);

    // Two independent MOVZ/MOVK pairs to different registers, back to
    // back. Each pair stands alone; the first should flag.
    movz_w(&code[0], 0, 0x6666);
    movk_w(&code[4], 0, 0x6666, 1);
    movz_w(&code[8], 1, 0x1234);
    movk_w(&code[12], 1, 0x5678, 1);
    assert(run_helper_check(code, 16) == 1);
}

// The chain check measures against LLVM's expandMOVImm, so a chain
// LLVM builds shorter by a form the move-wide minimum does not know is
// reported with LLVM's sequence. Each chain is MOVZ x0 then MOVKs,
// closed by a RET.
static void test_movz_movk_llvm_plans(void)
{
    static const struct {
        unsigned n;
        uint16_t imm[4];
        uint8_t hw[4];
        const char *detail;   // NULL: not reported
    } cases[] = {
        // Int32Value(1): a bitmask ORR, then one MOVK.
        { 3, { 0x0001, 0x8000, 0xfff8 }, { 0, 2, 3 },
          "-> orr x0, xzr, #0xfff8000000000001 ; "
          "movk x0, #0x8000, lsl #32" },
        // Two bitmask immediates: ANDed, ORed, EORed.
        { 3, { 0x0008, 0x8000, 0xfff8 }, { 0, 2, 3 },
          "-> orr x0, xzr, #0xffff80000000000f ; "
          "and x0, x0, #0xfff8fff8fff8fff8" },
        { 4, { 0x0005, 0x0005, 0x0005, 0x0005 }, { 0, 1, 2, 3 },
          "-> orr x0, xzr, #0x4000400040004 ; "
          "orr x0, x0, #0x1000100010001" },
        { 3, { 0x0017, 0x0018, 0x8000 }, { 0, 2, 3 },
          "-> orr x0, xzr, #0x1800000018 ; "
          "eor x0, x0, #0x800000000000000f" },
        // MOVN, then EON of the register with itself shifted.
        { 3, { 0x001d, 0x8000, 0xfff8 }, { 0, 2, 3 },
          "-> movn x0, #0x1d ; eon x0, x0, x0, lsl #46" },
        // An X chain of a value that fits in 32 bits: one W MOVN, or one
        // W bitmask ORR, either zero-extending into x0.
        { 2, { 0xffff, 0xff7f }, { 0, 1 }, "-> movn w0, #0x80, lsl #16" },
        { 2, { 0xff00, 0xff00 }, { 0, 1 }, "-> orr w0, wzr, #0xff00ff00" },
        // Three for four: the low half ORed into the high, a repeated
        // chunk, a run of ones broken by two chunks, and MOVN + MOVK
        // then EOR.
        { 4, { 0x1101, 0x1204, 0x1101, 0x1204 }, { 0, 1, 2, 3 },
          "-> movz x0, #0x1101 ; movk x0, #0x1204, lsl #16 ; "
          "orr x0, x0, x0, lsl #32" },
        { 4, { 0x00ff, 0xbbbb, 0x00ff, 0xcccc }, { 0, 1, 2, 3 },
          "-> orr x0, xzr, #0xff00ff00ff00ff ; movk x0, #0xbbbb, lsl #16 ; "
          "movk x0, #0xcccc, lsl #48" },
        { 4, { 0xff00, 0x5678, 0x1234, 0x00ff }, { 0, 1, 2, 3 },
          "-> orr x0, xzr, #0xffffffffffff00 ; movk x0, #0x5678, lsl #16 ; "
          "movk x0, #0x1234, lsl #32" },
        { 4, { 0xa987, 0xedcb, 0x5678, 0x1234 }, { 0, 1, 2, 3 },
          "-> movn x0, #0x5678 ; movk x0, #0xedcb, lsl #16 ; "
          "eor x0, x0, x0, lsl #32" },
        // Not reported: four halfwords no form beats, and a pair of
        // bitmask immediates' value already built in two.
        { 4, { 0xcdef, 0x90ab, 0x5678, 0x1234 }, { 0, 1, 2, 3 }, NULL },
        { 2, { 0x0008, 0xfff8 }, { 0, 3 }, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t code[20];
        for (unsigned k = 0; k < cases[i].n; k++) {
            if (k == 0) {
                movz_x(&code[0], 0, cases[i].imm[0], cases[i].hw[0]);
            } else {
                movk_x(&code[4 * k], 0, cases[i].imm[k], cases[i].hw[k]);
            }
        }
        size_t len = 4 * cases[i].n;
        code[len] = 0xC0;           // ret
        code[len + 1] = 0x03;
        code[len + 2] = 0x5F;
        code[len + 3] = 0xD6;
        char detail[ARMLINT_FINDING_DETAIL_LEN] = "";
        int got = run_named_buffer_check(code, len + 4,
                                         "suboptimal MOVZ/MOVK sequence",
                                         detail, sizeof(detail));
        int want = cases[i].detail != NULL;
        if (got != want
                || (want && strcmp(detail, cases[i].detail) != 0)) {
            fprintf(stderr, "llvm plan case %zu: %d findings, detail "
                    "\"%s\"\n", i, got, detail);
            assert(0);
        }
    }
}

// LSL (immediate) is the UBFM alias with imms = (datasize-1) - shift
// and immr = (datasize - shift) MOD datasize.
static void lsl_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift)
{
    unsigned imms = 31u - shift;
    unsigned immr = (32u - shift) & 31u;
    uint32_t op = 0x53000000u
        | (immr << 16)
        | (imms << 10)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

static void lsl_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift)
{
    unsigned imms = 63u - shift;
    unsigned immr = (64u - shift) & 63u;
    // sf=1 UBFM (with N=1) base = 0xd3400000
    uint32_t op = 0xd3400000u
        | (immr << 16)
        | (imms << 10)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// LSR (immediate) -- UBFM with imms = imms_max, immr = shift.
static void lsr_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift)
{
    uint32_t op = 0x53000000u
        | ((shift & 0x1fu) << 16)
        | (31u << 10)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// Shifted-register consumer encoders. Each takes a base value for the
// top bits identifying the operation, then Rd/Rn/Rm slots. imm6 = 0
// and shift type = LSL.
static void encode_sr(uint8_t out[4], uint32_t base,
                      unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = base
        | ((rm & 0x1fu) << 16)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// UMOV Wd/Xd, Vn.<T>[index]: 0 Q 001110000 imm5 001111 Rn Rd. imm5 is
// size-terminated -- lowest set bit picks B/H/S/D, bits above it are
// the lane index -- and Q is pinned by the size (0 for B/H/S, 1 for D).
static inline void umov(uint8_t out[4], unsigned size, unsigned index,
                        unsigned rd, unsigned rn)
{
    static const unsigned size_bit[4] = { 1u, 2u, 4u, 8u };
    unsigned imm5 = size_bit[size] | (index << (size + 1));
    uint32_t q = (size == 3u) ? (1u << 30) : 0u;
    write_le32(out, 0x0e003c00u | q | ((imm5 & 0x1fu) << 16)
        | ((rn & 0x1fu) << 5) | (rd & 0x1fu));
}

static inline void add_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x0b000000u, rd, rn, rm); }
static inline void adds_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm) { encode_sr(out, 0x2b000000u, rd, rn, rm); }
static inline void sub_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x4b000000u, rd, rn, rm); }
static inline void subs_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm) { encode_sr(out, 0x6b000000u, rd, rn, rm); }
static inline void add_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x8b000000u, rd, rn, rm); }
// MOV Xd, Xm (ORR Xd, XZR, Xm); the W form is mov_w_reg further down.
static inline void mov_x_reg(uint8_t out[4], unsigned rd, unsigned rm) { encode_sr(out, 0xaa000000u, rd, 31, rm); }
static inline void sub_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0xcb000000u, rd, rn, rm); }
static inline void subs_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm) { encode_sr(out, 0xeb000000u, rd, rn, rm); }
static inline void and_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x0a000000u, rd, rn, rm); }
static inline void and_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x8a000000u, rd, rn, rm); }
static inline void ands_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm) { encode_sr(out, 0x6a000000u, rd, rn, rm); }
static inline void ands_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm) { encode_sr(out, 0xea000000u, rd, rn, rm); }
static inline void bic_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x0a200000u, rd, rn, rm); }
static inline void bics_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm) { encode_sr(out, 0x6a200000u, rd, rn, rm); }
static inline void orn_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x2a200000u, rd, rn, rm); }
static inline void eon_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x4a200000u, rd, rn, rm); }
static inline void bic_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x8a200000u, rd, rn, rm); }
static inline void bics_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm) { encode_sr(out, 0xea200000u, rd, rn, rm); }
static inline void orn_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0xaa200000u, rd, rn, rm); }
static inline void eon_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0xca200000u, rd, rn, rm); }
static inline void orr_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x2a000000u, rd, rn, rm); }
static inline void orr_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0xaa000000u, rd, rn, rm); }
static inline void eor_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0x4a000000u, rd, rn, rm); }
static inline void eor_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)  { encode_sr(out, 0xca000000u, rd, rn, rm); }
// MVN Rd, Rm = ORN Rd, ZR, Rm (no shift): the ORN base with Rn = 31.
static inline void mvn_w(uint8_t out[4], unsigned rd, unsigned rm) { encode_sr(out, 0x2a200000u, rd, 31, rm); }
static inline void mvn_x(uint8_t out[4], unsigned rd, unsigned rm) { encode_sr(out, 0xaa200000u, rd, 31, rm); }

// Arithmetic shifted-register with imm6 = 1 (existing shift). Used to
// verify we do NOT fold into a consumer that already has a shift.
static void add_w_lsl1(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x0b000000u
        | ((rm & 0x1fu) << 16)
        | (1u << 10)        // imm6 = 1
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// Defined below with the other UBFM/SBFM alias encoders.
static void lsr_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift);
static void asr_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift);
static void asr_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift);
static void ret_(uint8_t out[4]);
static void csneg_raw(uint8_t out[4], unsigned sf, unsigned rd,
                      unsigned rn, unsigned rm, unsigned cond);
static void cvtf_gpr(uint8_t out[4], unsigned sf, unsigned dbl,
                     unsigned is_unsigned, unsigned rd, unsigned rn);
static void ccmp_reg(uint8_t out[4], unsigned sf, unsigned is_ccmp,
                     unsigned rn, unsigned rm, unsigned nzcv,
                     unsigned cond);
static void ldr_w_uimm0(uint8_t out[4], unsigned rt, unsigned rn);
static void ldr_x_uimm0(uint8_t out[4], unsigned rt, unsigned rn);
static void ldrb_w_uimm0(uint8_t out[4], unsigned rt, unsigned rn);
static int run_lvn_words(const uint32_t *words, size_t n, const char *name,
                         char *detail, size_t detail_size);
static void ldrh_w_uimm0(uint8_t out[4], unsigned rt, unsigned rn);
static void ldr_x_uimm_with(uint8_t out[4], unsigned rt, unsigned rn,
                            unsigned imm12);

// EXTR Rd, Rn, Rm, #lsb. W base 0x13800000; X base 0x93C00000 (N = sf).
static void extr_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm,
                   unsigned lsb)
{
    uint32_t op = 0x13800000u
        | ((rm & 0x1fu) << 16)
        | ((lsb & 0x3fu) << 10)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

static void extr_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm,
                   unsigned lsb)
{
    uint32_t op = 0x93C00000u
        | ((rm & 0x1fu) << 16)
        | ((lsb & 0x3fu) << 10)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// ROR (immediate) = EXTR Rd, Rs, Rs, #shift.
static void ror_w(uint8_t out[4], unsigned rd, unsigned rs, unsigned shift)
{
    extr_w(out, rd, rs, rs, shift);
}

static void ror_x(uint8_t out[4], unsigned rd, unsigned rs, unsigned shift)
{
    extr_x(out, rd, rs, rs, shift);
}

// Shifted-register op carrying an inline shift type (0=LSL, 1=LSR, 2=ASR)
// and amount, for exercising the funnel-shift (EXTR/ROR) check. base picks
// the family and width; the shift fields are ORed on top.
static void encode_sr_sh(uint8_t out[4], uint32_t base, unsigned rd,
                         unsigned rn, unsigned rm, unsigned type, unsigned amt)
{
    uint32_t op = base
        | ((type & 0x3u) << 22)
        | ((rm & 0x1fu) << 16)
        | ((amt & 0x3fu) << 10)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}
static inline void orr_x_sh(uint8_t o[4], unsigned d, unsigned n, unsigned m,
                            unsigned t, unsigned a) { encode_sr_sh(o, 0xaa000000u, d, n, m, t, a); }
static inline void orr_w_sh(uint8_t o[4], unsigned d, unsigned n, unsigned m,
                            unsigned t, unsigned a) { encode_sr_sh(o, 0x2a000000u, d, n, m, t, a); }
static inline void eor_x_sh(uint8_t o[4], unsigned d, unsigned n, unsigned m,
                            unsigned t, unsigned a) { encode_sr_sh(o, 0xca000000u, d, n, m, t, a); }
static inline void add_x_sh(uint8_t o[4], unsigned d, unsigned n, unsigned m,
                            unsigned t, unsigned a) { encode_sr_sh(o, 0x8b000000u, d, n, m, t, a); }
static inline void sub_x_sh(uint8_t o[4], unsigned d, unsigned n, unsigned m,
                            unsigned t, unsigned a) { encode_sr_sh(o, 0xcb000000u, d, n, m, t, a); }
static inline void and_x_sh(uint8_t o[4], unsigned d, unsigned n, unsigned m,
                            unsigned t, unsigned a) { encode_sr_sh(o, 0x8a000000u, d, n, m, t, a); }
static inline void adds_x_sh(uint8_t o[4], unsigned d, unsigned n, unsigned m,
                             unsigned t, unsigned a) { encode_sr_sh(o, 0xab000000u, d, n, m, t, a); }
static inline void nop_insn(uint8_t o[4]) { write_le32(o, 0xd503201fu); }

static void test_lsl_fold(void)
{
    uint8_t code[16];

    // lsl w0, w1, #3 ; add w0, w2, w0 -> add w0, w2, w1, lsl #3 (flag).
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl x0, x1, #5 ; add x0, x2, x0 (X-register; flag).
    lsl_x(&code[0], 0, 1, 5);
    add_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl w0, w1, #2 ; sub w0, w2, w0 -> sub w0, w2, w1, lsl #2 (flag).
    lsl_w(&code[0], 0, 1, 2);
    sub_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl w0, w1, #4 ; and w0, w2, w0 (logical; flag).
    lsl_w(&code[0], 0, 1, 4);
    and_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl w0, w1, #1 ; orr w0, w2, w0 (logical; flag).
    lsl_w(&code[0], 0, 1, 1);
    orr_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl w0, w1, #5 ; eor w0, w2, w0 (logical; flag).
    lsl_w(&code[0], 0, 1, 5);
    eor_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl x0, x1, #32 ; add x0, x2, x0 (maximum-width-half shift; flag).
    lsl_x(&code[0], 0, 1, 32);
    add_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl x0, x1, #63 ; add x0, x2, x0 (maximum shift; flag).
    lsl_x(&code[0], 0, 1, 63);
    add_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl x0, x1, #1 ; add x0, x2, x0 (minimum shift; flag). The
    // decoder rejects shift=0 because that's the MOV-alias / UBFX-
    // all case (imms == imms_max); shift=1 is the smallest valid
    // X-form LSL. W-form shift=1 is exercised above; this pins the
    // X-form lower boundary too.
    lsl_x(&code[0], 0, 1, 1);
    add_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // adds (flag-setting ADD) consumer; still folds.
    lsl_w(&code[0], 0, 1, 3);
    adds_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative cases --

    // Consumer writes a fresh register with no later kill: the
    // deferred finding's liveness scan never proves the shift result
    // dead, so nothing is emitted.
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 5, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // LSL result in the consumer's Rn slot. ADD commutes, so it folds
    // by swapping operands: lsl w0,w1,#3 ; add w0,w0,w2
    //   -> add w0, w2, w1, lsl #3.
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);

    // Rn-slot folds for the other commutative consumers (AND/ORR/EOR/
    // EON/ANDS) and the flag-setting ADDS.
    lsl_w(&code[0], 0, 1, 3);
    and_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);
    lsl_w(&code[0], 0, 1, 3);
    orr_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);
    lsl_w(&code[0], 0, 1, 3);
    eor_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);
    lsl_w(&code[0], 0, 1, 3);
    eon_w(&code[4], 0, 0, 2);   // EON is XNOR -> commutative
    assert(run_helper_check(code, 8) == 1);
    lsl_w(&code[0], 0, 1, 3);
    ands_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);
    lsl_w(&code[0], 0, 1, 3);
    adds_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: Rn-slot with a non-commutative consumer cannot fold
    //    (the shifted-register form only shifts Rm, and these ops are
    //    not symmetric in their two sources). --

    // SUB: (w1<<3) - w2 has no shifted-register form with the shift on
    // the minuend.
    lsl_w(&code[0], 0, 1, 3);
    sub_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 0);
    // BIC (a & ~b): not commutative.
    lsl_w(&code[0], 0, 1, 3);
    bic_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 0);
    // ORN (a | ~b): not commutative.
    lsl_w(&code[0], 0, 1, 3);
    orn_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: both consumer sources are the LSL destination
    //    (OP wt, wt, wt). The fold reads pre-LSL register values, so
    //    substituting the shift into one slot while reading the stale
    //    value in the other would be wrong (e.g. add w0,w0,w0 after
    //    lsl w0,w1,#3 doubles the shifted value = w1<<4, not
    //    w0 + (w1<<3)). Must not fire. (ADD is used here because the
    //    logical self-ops like `orr w0,w0,w0` are independently flagged
    //    by check_self_op, which would mask this check's behaviour.) --
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 0, 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // Width mismatch (W LSL followed by X consumer).
    lsl_w(&code[0], 0, 1, 3);
    add_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction (movz to an unrelated reg) expires LSL.
    lsl_w(&code[0], 0, 1, 3);
    movz_w(&code[4], 5, 0x1234);
    add_w(&code[8], 0, 2, 0);
    assert(run_helper_check(code, 12) == 0);

    // Consumer already has a non-zero shift; we don't try to merge.
    lsl_w(&code[0], 0, 1, 3);
    add_w_lsl1(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Single LSL with no consumer.
    lsl_w(&code[0], 0, 1, 3);
    assert(run_helper_check(code, 4) == 0);

    // -- LSR/ASR/ROR producers: the same fold, with the consumer
    //    carrying the producer's shift type. --

    // lsr w0, w1, #3 ; add w0, w2, w0 -> add w0, w2, w1, lsr #3 (flag).
    lsr_w(&code[0], 0, 1, 3);
    add_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsr x0, x1, #4 ; add x0, x2, x0 (X-form; flag).
    lsr_x(&code[0], 0, 1, 4);
    add_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // asr w0, w1, #3 ; sub w0, w2, w0 -> sub w0, w2, w1, asr #3 (flag).
    asr_w(&code[0], 0, 1, 3);
    sub_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // asr x0, x1, #7 ; and x0, x0, x2 (Rn slot, AND commutes; flag).
    asr_x(&code[0], 0, 1, 7);
    and_x(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);

    // ror w0, w1, #5 ; orr w0, w2, w0 -> orr w0, w2, w1, ror #5 (flag).
    ror_w(&code[0], 0, 1, 5);
    orr_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // ror x0, x1, #13 ; eor x0, x2, x0 (X-form rotate; flag).
    ror_x(&code[0], 0, 1, 13);
    eor_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // Negative: ROR + ADD -- the arithmetic shifted-register encoding
    // reserves shift type 11 (ROR), so a rotate can ride only on a
    // logical consumer.
    ror_w(&code[0], 0, 1, 5);
    add_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: LSR + SUB with the shift result in the Rn slot -- SUB
    // does not commute, so the shift cannot move to Rm.
    lsr_w(&code[0], 0, 1, 3);
    sub_w(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 0);

    // Negative: EXTR with distinct sources is a funnel shift, not a
    // rotate -- must not open the pending state.
    extr_w(&code[0], 0, 1, 2, 5);
    orr_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: EXTR #0 (a plain register copy) is not a rotate.
    extr_w(&code[0], 0, 1, 1, 0);
    orr_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Back-to-back LSLs: the first has no consumer, the second is alone.
    lsl_w(&code[0], 0, 1, 3);
    lsl_w(&code[4], 5, 6, 2);
    assert(run_helper_check(code, 8) == 0);

    // Two independent fold patterns back to back. Both flag.
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 0, 2, 0);
    lsl_w(&code[8], 3, 4, 2);
    sub_w(&code[12], 3, 5, 3);
    assert(run_helper_check(code, 16) == 2);

    // -- Fresh-destination consumers (deferred): the consumer leaves
    //    the shift result alive, so emission waits for the forward
    //    register-liveness scan; run_reg_dead appends the kill. --

    // lsl w0, w1, #3 ; add w5, w2, w0 ; (w0 dies)
    //   -> add w5, w2, w1, lsl #3 (flag).
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 5, 2, 0);
    assert(run_reg_dead(code, 8, 0) == 1);

    // X-form, logical consumer, Rn slot (commutative swap).
    lsl_x(&code[0], 0, 1, 4);
    and_x(&code[4], 5, 0, 2);
    assert(run_reg_dead(code, 8, 0) == 1);

    // The shift result is read again before dying: discarded.
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 5, 2, 0);
    orr_w(&code[8], 6, 7, 0);
    assert(run_reg_dead(code, 12, 0) == 0);

    // Rd = 31 consumer (dead write) is excluded even with a kill.
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 31, 2, 0);
    assert(run_reg_dead(code, 8, 0) == 0);

    // XZR surviving operand is a degenerate consumer (a shifted
    // register copy, not an op the shift rides into); excluded.
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 5, 31, 0);
    assert(run_reg_dead(code, 8, 0) == 0);

    // A control transfer discards the deferral.
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 5, 2, 0);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);
}

static void test_funnel_to_extr(void)
{
    uint8_t code[16];

    // -- Positives: two instructions collapse to one EXTR/ROR. --

    // Pending LSR + ORR<< : lsr x2,x1,#56 ; orr x2,x2,x3,lsl#8
    //   -> extr x2, x3, x1, #56 (x3 is the high half, x1 the low half).
    lsr_x(&code[0], 2, 1, 56);
    orr_x_sh(&code[4], 2, 2, 3, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // Pending LSL + ORR>> : lsl x2,x1,#8 ; orr x2,x2,x3,lsr#56
    //   -> extr x2, x1, x3, #56.
    lsl_x(&code[0], 2, 1, 8);
    orr_x_sh(&code[4], 2, 2, 3, 1, 56);
    assert(run_helper_check(code, 8) == 1);

    // EOR consumer : lsr x0,x1,#40 ; eor x0,x0,x5,lsl#24 -> extr x0,x5,x1,#40.
    lsr_x(&code[0], 0, 1, 40);
    eor_x_sh(&code[4], 0, 0, 5, 0, 24);
    assert(run_helper_check(code, 8) == 1);

    // ADD consumer : lsl x0,x1,#24 ; add x0,x0,x5,lsr#40 -> extr x0,x1,x5,#40.
    lsl_x(&code[0], 0, 1, 24);
    add_x_sh(&code[4], 0, 0, 5, 1, 40);
    assert(run_helper_check(code, 8) == 1);

    // 32-bit width : lsr w2,w1,#24 ; orr w2,w2,w3,lsl#8 -> extr w2,w3,w1,#24.
    lsr_w(&code[0], 2, 1, 24);
    orr_w_sh(&code[4], 2, 2, 3, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // Both halves the same register is a rotate -> ROR:
    //   lsr x0,x2,#8 ; orr x0,x0,x2,lsl#56 -> ror x0, x2, #8.
    lsr_x(&code[0], 0, 2, 8);
    orr_x_sh(&code[4], 0, 0, 2, 0, 56);
    assert(run_helper_check(code, 8) == 1);

    // Rotate reached from the LSL side:
    //   lsl x0,x2,#56 ; orr x0,x0,x2,lsr#8 -> ror x0, x2, #8.
    lsl_x(&code[0], 0, 2, 56);
    orr_x_sh(&code[4], 0, 0, 2, 1, 8);
    assert(run_helper_check(code, 8) == 1);

    // In-place source shift (shift reads and writes the same register) is
    // still sound: lsr x0,x0,#56 ; orr x0,x0,x3,lsl#8 -> extr x0, x3, x0, #56.
    lsr_x(&code[0], 0, 0, 56);
    orr_x_sh(&code[4], 0, 0, 3, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives: must not fire. --

    // Consumer writes a fresh register with no later kill: the
    // deferred finding's liveness scan never proves the shift result
    // dead, so nothing is emitted.
    lsr_x(&code[0], 1, 5, 56);
    orr_x_sh(&code[4], 0, 1, 2, 0, 8);
    assert(run_helper_check(code, 8) == 0);

    // The same pair with a trailing kill of the shift result emits
    // the deferred finding: -> extr x0, x2, x5, #56.
    lsr_x(&code[0], 1, 5, 56);
    orr_x_sh(&code[4], 0, 1, 2, 0, 8);
    assert(run_reg_dead(code, 8, 1) == 1);

    // Fresh destination, but the shift result is read again before
    // dying: discarded.
    lsr_x(&code[0], 1, 5, 56);
    orr_x_sh(&code[4], 0, 1, 2, 0, 8);
    add_x(&code[8], 6, 1, 7);
    assert(run_reg_dead(code, 12, 1) == 0);

    // Rd = 31 consumer (dead write) is excluded even with a kill.
    lsr_x(&code[0], 1, 5, 56);
    orr_x_sh(&code[4], 31, 1, 2, 0, 8);
    assert(run_reg_dead(code, 8, 1) == 0);

    // Shift amounts do not sum to the register width (40 + 8 != 64).
    lsr_x(&code[0], 2, 1, 40);
    orr_x_sh(&code[4], 2, 2, 3, 0, 8);
    assert(run_helper_check(code, 8) == 0);

    // Same direction (both LSL): not a funnel.
    lsl_x(&code[0], 2, 1, 56);
    orr_x_sh(&code[4], 2, 2, 3, 0, 8);
    assert(run_helper_check(code, 8) == 0);

    // Inline ASR would sign-fill into the other field: reject.
    lsr_x(&code[0], 2, 1, 56);
    orr_x_sh(&code[4], 2, 2, 3, 2, 8);
    assert(run_helper_check(code, 8) == 0);

    // Inline-shifted source == shift destination (orr x2,x2,x2,lsl#8): the
    // funnel would read the shifted value, not the original register.
    lsr_x(&code[0], 2, 1, 56);
    orr_x_sh(&code[4], 2, 2, 2, 0, 8);
    assert(run_helper_check(code, 8) == 0);

    // SUB is not a bitwise funnel op.
    lsl_x(&code[0], 2, 1, 8);
    sub_x_sh(&code[4], 2, 2, 3, 1, 56);
    assert(run_helper_check(code, 8) == 0);

    // AND is not a funnel op (disjoint fields AND to zero -- which the
    // known-bits fold reports as exactly that, a MOV #0).
    lsl_x(&code[0], 2, 1, 8);
    and_x_sh(&code[4], 2, 2, 3, 1, 56);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Flag-setting ADDS: an EXTR would drop the NZCV write.
    lsl_x(&code[0], 2, 1, 8);
    adds_x_sh(&code[4], 2, 2, 3, 1, 56);
    assert(run_helper_check(code, 8) == 0);

    // Non-adjacent: a NOP separates producer and consumer.
    lsr_x(&code[0], 2, 1, 56);
    nop_insn(&code[4]);
    orr_x_sh(&code[8], 2, 2, 3, 0, 8);
    assert(run_helper_check(code, 12) == 0);

    // Pending ASR never opens the funnel (arithmetic right shift).
    asr_x(&code[0], 2, 1, 56);
    orr_x_sh(&code[4], 2, 2, 3, 0, 8);
    assert(run_helper_check(code, 8) == 0);
}

// CMP Wn, #imm (no shift) = SUBS WZR, Wn, #imm.
static void cmp_w_imm(uint8_t out[4], unsigned rn, unsigned imm12)
{
    uint32_t op = 0x7100001fu
        | ((imm12 & 0xfffu) << 10)
        | ((rn & 0x1fu) << 5);
    write_le32(out, op);
}

static void cmp_x_imm(uint8_t out[4], unsigned rn, unsigned imm12)
{
    uint32_t op = 0xf100001fu
        | ((imm12 & 0xfffu) << 10)
        | ((rn & 0x1fu) << 5);
    write_le32(out, op);
}

// SUBS Wd, Wn, #0 with a real Rd (Rd != 31) -- not a CMP alias and
// must not be flagged.
static void subs_w_imm(uint8_t out[4], unsigned rd, unsigned rn,
                       unsigned imm12)
{
    uint32_t op = 0x71000000u
        | ((imm12 & 0xfffu) << 10)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// ADD/SUB immediate (non-flag-setting, S=0). bases:
//   ADD Wd: 0x11000000   ADD Xd: 0x91000000
//   SUB Wd: 0x51000000   SUB Xd: 0xD1000000
static void encode_addsub_imm(uint8_t out[4], uint32_t base,
                              unsigned rd, unsigned rn, unsigned imm12)
{
    uint32_t op = base
        | ((imm12 & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}
static inline void add_w_imm(uint8_t out[4], unsigned rd, unsigned rn, unsigned imm) { encode_addsub_imm(out, 0x11000000u, rd, rn, imm); }
static inline void sub_w_imm(uint8_t out[4], unsigned rd, unsigned rn, unsigned imm) { encode_addsub_imm(out, 0x51000000u, rd, rn, imm); }
static inline void add_x_imm(uint8_t out[4], unsigned rd, unsigned rn, unsigned imm) { encode_addsub_imm(out, 0x91000000u, rd, rn, imm); }
static inline void sub_x_imm(uint8_t out[4], unsigned rd, unsigned rn, unsigned imm) { encode_addsub_imm(out, 0xD1000000u, rd, rn, imm); }

// ADRP Xd, page_count. immlo in bits 30..29, immhi in bits 23..5.
static void adrp_x(uint8_t out[4], unsigned rd, int imm)
{
    uint32_t op = 0x90000000u
        | (((uint32_t)imm & 0x3u) << 29)
        | ((((uint32_t)imm >> 2) & 0x7FFFFu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// B.cond with relative byte offset (signed, multiple of 4).
static void b_cond(uint8_t out[4], unsigned cond, int32_t byte_offset)
{
    int32_t imm19 = byte_offset / 4;
    uint32_t op = 0x54000000u
        | (((uint32_t)imm19 & 0x7ffffu) << 5)
        | (cond & 0xfu);
    write_le32(out, op);
}

// BC.cond -- the Armv8.8 consistent conditional branch. Same encoding as
// B.cond but with bit 4 = 1; it also reads NZCV (LIV_READ).
static void bc_cond(uint8_t out[4], unsigned cond, int32_t byte_offset)
{
    int32_t imm19 = byte_offset / 4;
    uint32_t op = 0x54000010u
        | (((uint32_t)imm19 & 0x7ffffu) << 5)
        | (cond & 0xfu);
    write_le32(out, op);
}

// MRS Xt, NZCV -- read the condition flags into a GPR (LIV_READ).
static void mrs_nzcv(uint8_t out[4], unsigned rt)
{
    write_le32(out, 0xD53B4200u | (rt & 0x1Fu));
}

// RET x30 -- the safe-terminator stopper for flag liveness.
static void ret_(uint8_t out[4])
{
    out[0] = 0xC0;
    out[1] = 0x03;
    out[2] = 0x5F;
    out[3] = 0xD6;
}

// RET Xn -- returning through a register other than x30.
static void ret_rn(uint8_t out[4], unsigned rn)
{
    write_le32(out, 0xD65F0000u | ((rn & 0x1Fu) << 5));
}

// The pointer-authentication epilogue instructions, all fixed words:
// the hint-space PACIxSP/AUTIxSP sign/authenticate x30 with SP as the
// modifier, AUTIAZ authenticates with a zero modifier, and RETAB is
// the Armv8.3 combined authenticate-and-return.
static void paciasp_(uint8_t out[4]) { write_le32(out, 0xD503233Fu); }
static void pacibsp_(uint8_t out[4]) { write_le32(out, 0xD503237Fu); }
static void autiasp_(uint8_t out[4]) { write_le32(out, 0xD50323BFu); }
static void autibsp_(uint8_t out[4]) { write_le32(out, 0xD50323FFu); }
static void autiaz_(uint8_t out[4]) { write_le32(out, 0xD503239Fu); }
static void retaa_(uint8_t out[4]) { write_le32(out, 0xD65F0BFFu); }
static void retab_(uint8_t out[4]) { write_le32(out, 0xD65F0FFFu); }

// Exclusive load/store pair for the LSE-loop tests. size: 0 B, 1 H,
// 2 W, 3 X; acq/rel set the o0 ordering bit (LDAXR/STLXR).
static void ldxr_(uint8_t out[4], unsigned size, unsigned acq,
                  unsigned rt, unsigned rn)
{
    write_le32(out, 0x085F7C00u | ((size & 3u) << 30)
        | ((acq & 1u) << 15) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu));
}

static void stxr_(uint8_t out[4], unsigned size, unsigned rel,
                  unsigned rs, unsigned rt, unsigned rn)
{
    write_le32(out, 0x08007C00u | ((size & 3u) << 30)
        | ((rs & 0x1Fu) << 16) | ((rel & 1u) << 15)
        | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu));
}

// BL with byte offset (function call -- LIV_TERM_SAFE).
static void bl_(uint8_t out[4], int32_t byte_offset)
{
    int32_t imm26 = byte_offset / 4;
    uint32_t op = 0x94000000u | ((uint32_t)imm26 & 0x3FFFFFFu);
    write_le32(out, op);
}

// B (unconditional) -- LIV_TERM_UNSAFE.
static void b_(uint8_t out[4], int32_t byte_offset)
{
    int32_t imm26 = byte_offset / 4;
    uint32_t op = 0x14000000u | ((uint32_t)imm26 & 0x3FFFFFFu);
    write_le32(out, op);
}

// CBZ Wt with byte offset -- a conditional branch; LIV_TERM_UNSAFE.
static void cbz_w(uint8_t out[4], unsigned rt, int32_t byte_offset)
{
    int32_t imm19 = byte_offset / 4;
    uint32_t op = 0x34000000u
        | (((uint32_t)imm19 & 0x7ffffu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// TBZ Wt, #bit with byte offset -- a conditional branch; LIV_TERM_UNSAFE.
static void tbz_w(uint8_t out[4], unsigned rt, unsigned bit,
                  int32_t byte_offset)
{
    int32_t imm14 = byte_offset / 4;
    uint32_t op = 0x36000000u
        | ((bit & 0x1Fu) << 19)
        | (((uint32_t)imm14 & 0x3fffu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// ADCS Wd, Wn, Wm -- reads C; LIV_READ.
static void adcs_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x3A000000u
        | ((rm & 0x1fu) << 16)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// CSEL Wd, Wn, Wm, cond -- reads NZCV; LIV_READ.
static void csel_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm,
                   unsigned cond)
{
    uint32_t op = 0x1A800000u
        | ((rm & 0x1fu) << 16)
        | ((cond & 0xfu) << 12)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

static void csel_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm,
                   unsigned cond)
{
    uint32_t op = 0x9A800000u
        | ((rm & 0x1fu) << 16)
        | ((cond & 0xfu) << 12)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// CSINC Wd, Wn, Wm, cond -- different from CSEL (op2 = 01 vs 00) and
// NOT a same-operand identity (else branch is Wn + 1).
static void csinc_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm,
                    unsigned cond)
{
    uint32_t op = 0x1A800400u
        | ((rm & 0x1fu) << 16)
        | ((cond & 0xfu) << 12)
        | ((rn & 0x1fu) << 5)
        | (rd & 0x1fu);
    write_le32(out, op);
}

// TST Wn, #(1<<k) -- ANDS WZR, Wn, #imm with N=0, imms=0, immr =
// (32 - k) mod 32. k must be in [0, 31].
static void tst_w_bit(uint8_t out[4], unsigned rn, unsigned k)
{
    unsigned immr = (32u - k) % 32u;
    uint32_t op = 0x7200001Fu
        | ((immr & 0x3Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

// TST Xn, #(1<<k) -- ANDS XZR, Xn, #imm with N=1, imms=0, immr =
// (64 - k) mod 64. k must be in [0, 63].
static void tst_x_bit(uint8_t out[4], unsigned rn, unsigned k)
{
    unsigned immr = (64u - k) % 64u;
    uint32_t op = 0xF240001Fu
        | ((immr & 0x3Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

// TST Wn, #imm where imm is NOT a single bit (multi-bit mask) -- used
// to verify the decoder rejects multi-bit immediates. We pass an N=0,
// imms=k (so S=k, S+1 ones) which produces a run of k+1 ones in the
// low bits. For k>=1, this is at least two ones.
static void tst_w_run(uint8_t out[4], unsigned rn, unsigned imms)
{
    uint32_t op = 0x7200001Fu
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

// UXTW Xd, Wn = UBFM Xd, Xn, #0, #31 (sf=1, N=1, immr=0, imms=31).
static void uxtw(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0xD3407C00u
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Xd, Xn, #0xffffffff (sf=1, opc=00, N=1, immr=0, imms=31).
static void and_x_ff32(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0x92407C00u
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// UXTH Xd, Wn = UBFM Xd, Xn, #0, #15 (sf=1, N=1, immr=0, imms=15).
// This is now a valid consumer matching to C=16.
static void uxth_x(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0xD3400000u
        | (15u << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// UXTH Wd, Wn = UBFM Wd, Wn, #0, #15 (sf=0, N=0, immr=0, imms=15).
static void uxth_w(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0x53000000u
        | (15u << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// UXTB Wd, Wn = UBFM Wd, Wn, #0, #7 (sf=0, N=0, immr=0, imms=7).
static void uxtb_w(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0x53000000u
        | (7u << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// MOV Xd, Xm = ORR Xd, XZR, Xm, LSL #0. Base 0xAA0003E0.
static void mov_x(uint8_t out[4], unsigned rd, unsigned rm)
{
    uint32_t op = 0xAA0003E0u
        | ((rm & 0x1Fu) << 16)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// MOV Wd, Wm = ORR Wd, WZR, Wm, LSL #0. Base 0x2A0003E0.
static void mov_w_reg(uint8_t out[4], unsigned rd, unsigned rm)
{
    uint32_t op = 0x2A0003E0u
        | ((rm & 0x1Fu) << 16)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// TBZ (is_tbnz=false) / TBNZ (is_tbnz=true) Rt, #(b5:b40), label.
// Base 0x36000000; imm14 in instruction units.
static void tbz_tbnz(uint8_t out[4], unsigned b5, bool is_tbnz,
                     unsigned b40, int imm14, unsigned rt)
{
    uint32_t op = 0x36000000u
        | ((b5 & 1u) << 31)
        | ((is_tbnz ? 1u : 0u) << 24)
        | ((b40 & 0x1Fu) << 19)
        | (((uint32_t)imm14 & 0x3FFFu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// FMOV Sd, Sn (register). Base 0x1E204000.
static void fmov_s_reg(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0x1E204000u
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// FMOV Dd, Dn (register). Base 0x1E604000.
static void fmov_d_reg(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0x1E604000u
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Wd, Wn, #0xFF -- sf=0, N=0, immr=0, imms=7.
static void and_w_ff(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0x12001C00u
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Wd, Wn, #0xFFFF -- sf=0, N=0, immr=0, imms=15.
static void and_w_ffff(uint8_t out[4], unsigned rd, unsigned rn)
{
    uint32_t op = 0x12003C00u
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND (immediate) from raw (N, immr, imms) fields. is64 selects the
// W-form (0x12000000) or X-form (0x92000000) base.
static void and_imm_raw(uint8_t out[4], int is64, unsigned rd, unsigned rn,
                        unsigned N, unsigned immr, unsigned imms)
{
    uint32_t op = (is64 ? 0x92000000u : 0x12000000u)
        | ((N & 1u) << 22)
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND (immediate) with a single contiguous run of `m` ones starting at
// bit `lo` (mask = ((1<<m)-1) << lo). The bitmask immediate encodes a
// run as ROR(low-m-run, R) at element size = datasize, so S = m-1,
// R = (datasize - lo) mod datasize, N = (datasize == 64).
static void and_run(uint8_t out[4], int is64, unsigned rd, unsigned rn,
                    unsigned lo, unsigned m)
{
    unsigned ds = is64 ? 64u : 32u;
    and_imm_raw(out, is64, rd, rn, is64 ? 1u : 0u, (ds - lo) % ds, m - 1u);
}

// CMP Rn, Rm (shifted-register form, shift=LSL, imm6=0).
//   sf 1 1 01011 00 0 Rm 000000 Rn 11111
static void cmp_w_reg(uint8_t out[4], unsigned rn, unsigned rm)
{
    uint32_t op = 0x6B00001Fu
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

static void cmp_x_reg(uint8_t out[4], unsigned rn, unsigned rm)
{
    uint32_t op = 0xEB00001Fu
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

// TST Rn, Rm (logical shifted-register form, shift=LSL, N=0, imm6=0).
//   sf 11 01010 00 0 Rm 000000 Rn 11111
static void tst_w_reg(uint8_t out[4], unsigned rn, unsigned rm)
{
    uint32_t op = 0x6A00001Fu
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

static void tst_x_reg(uint8_t out[4], unsigned rn, unsigned rm)
{
    uint32_t op = 0xEA00001Fu
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

// CMN Rn, Rm (ADDS shifted-register form, Rd=31, shift=LSL, imm6=0).
//   sf 0 1 01011 00 0 Rm 000000 Rn 11111
static void cmn_w_reg(uint8_t out[4], unsigned rn, unsigned rm)
{
    uint32_t op = 0x2B00001Fu
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

static void cmn_x_reg(uint8_t out[4], unsigned rn, unsigned rm)
{
    uint32_t op = 0xAB00001Fu
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

// CMN Rn, #imm12 (ADDS immediate form, Rd=31, sh=0).
static void cmn_w_imm(uint8_t out[4], unsigned rn, unsigned imm12)
{
    uint32_t op = 0x3100001Fu
        | ((imm12 & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

// LSR (immediate) Wd, Wn, #b -- UBFM Wd, Wn, #b, #31 (already have
// lsr_w; here too in X form).
static void lsr_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift)
{
    uint32_t op = 0xD340FC00u
        | ((shift & 0x3Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// ASR (immediate) -- SBFM with imms = datasize-1.
static void asr_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift)
{
    uint32_t op = 0x13007C00u
        | ((shift & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void asr_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned shift)
{
    uint32_t op = 0x9340FC00u
        | ((shift & 0x3Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// LDR/LDRH/LDRB Wt with unsigned-immediate offset.
//   LDR  Wt: size=10, opc=01 -> base 0xB9400000
//   LDRH Wt: size=01, opc=01 -> base 0x79400000
//   LDRB Wt: size=00, opc=01 -> base 0x39400000
static void encode_ldr_imm(uint8_t out[4], uint32_t base, unsigned rt,
                           unsigned rn, unsigned imm12)
{
    uint32_t op = base
        | ((imm12 & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static inline void ldr_w(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm)  { encode_ldr_imm(out, 0xB9400000u, rt, rn, imm); }
static inline void ldr_x(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm)  { encode_ldr_imm(out, 0xF9400000u, rt, rn, imm); }
static inline void ldrh_w(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x79400000u, rt, rn, imm); }
static inline void ldrb_w(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x39400000u, rt, rn, imm); }
static inline void str_w(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm)  { encode_ldr_imm(out, 0xB9000000u, rt, rn, imm); }
static inline void str_x(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm)  { encode_ldr_imm(out, 0xF9000000u, rt, rn, imm); }

// Sign-extending integer loads, unsigned-immediate-offset form. The
// addressing-mode bit (24) is set; mask in armlint.c leaves it free so
// other addressing modes match the same producer pattern.
//   LDRSB Xt: size=00, opc=10 -> base 0x39800000
//   LDRSB Wt: size=00, opc=11 -> base 0x39C00000
//   LDRSH Xt: size=01, opc=10 -> base 0x79800000
//   LDRSH Wt: size=01, opc=11 -> base 0x79C00000
//   LDRSW Xt: size=10, opc=10 -> base 0xB9800000
static inline void ldrsb_x(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x39800000u, rt, rn, imm); }
static inline void ldrsb_w(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x39C00000u, rt, rn, imm); }
static inline void ldrsh_x(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x79800000u, rt, rn, imm); }
static inline void ldrsh_w(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x79C00000u, rt, rn, imm); }
static inline void ldrsw_x(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0xB9800000u, rt, rn, imm); }

// SIMD&FP LDR/STR, unsigned-offset form (V=1). imm12 is in scaled
// units (x4 for S, x8 for D, x16 for Q).
//   B: size=00 opc=0x  H: size=01  S: size=10  D: size=11
//   Q: size=00 opc=1x
static inline void ldr_b_fp(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x3D400000u, rt, rn, imm); }
static inline void ldr_h_fp(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x7D400000u, rt, rn, imm); }
static inline void ldr_s_fp(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0xBD400000u, rt, rn, imm); }
static inline void str_s_fp(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0xBD000000u, rt, rn, imm); }
static inline void ldr_d_fp(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0xFD400000u, rt, rn, imm); }
static inline void str_d_fp(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0xFD000000u, rt, rn, imm); }
static inline void ldr_q_fp(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x3DC00000u, rt, rn, imm); }
static inline void str_q_fp(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm) { encode_ldr_imm(out, 0x3D800000u, rt, rn, imm); }

// SIMD&FP LDUR/STUR, the unscaled twin of the above: same size/opc
// split for the transfer size, in the imm9 slot. Q form only -- the
// one the spill shapes use.
static void stur_q(uint8_t out[4], unsigned rt, unsigned rn, int imm9)
{
    uint32_t op = 0x3C800000u
        | (((uint32_t)imm9 & 0x1FFu) << 12)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Integer STUR/STURB/STURH Rt, [Xn, #simm9]: base 0x38000000 with
// opc = 00 and size in bits 31..30 selecting B/H/W/X, the same size
// field the scaled STR family uses. imm9 is a signed BYTE count, not
// scaled -- which is the whole reason the spelling exists.
static void stur_int(uint8_t out[4], unsigned size, unsigned rt,
                     unsigned rn, int imm9)
{
    uint32_t op = 0x38000000u
        | ((size & 3u) << 30)
        | (((uint32_t)imm9 & 0x1FFu) << 12)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode STUR Xt, [Xn, #simm9].
static void stur_x(uint8_t out[4], unsigned rt, unsigned rn, int imm9)
{
    stur_int(out, 3, rt, rn, imm9);
}

// Encode LDUR Xt, [Xn, #simm9] -- the load spelling of the same
// group, opc = 01 (base 0xF8400000). Bit 21 clear and bits 11..10
// zero select the plain unscaled member, not the writeback or
// register-offset ones.
static void ldur_x(uint8_t out[4], unsigned rt, unsigned rn, int imm9)
{
    uint32_t op = 0xF8400000u
        | (((uint32_t)imm9 & 0x1FFu) << 12)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Load/store pair, signed-offset (no-writeback) form:
// opc(2) 101 V 010 L imm7 Rt2 Rn Rt. imm7 is in per-register
// transfer-size units (x4 for W/S and LDPSW, x8 for X/D, x16 for Q).
//   LDP Xt:  opc=10 V=0 L=1 -> base 0xA9400000
//   STP Xt:  opc=10 V=0 L=0 -> base 0xA9000000
//   LDP Wt:  opc=00 V=0 L=1 -> base 0x29400000
//   LDPSW:   opc=01 V=0 L=1 -> base 0x69400000
//   LDP Qt:  opc=10 V=1 L=1 -> base 0xAD400000
//   STP Qt:  opc=10 V=1 L=0 -> base 0xAD000000
//   STP Dt:  opc=01 V=1 L=0 -> base 0x6D000000
static void encode_pair_soff(uint8_t out[4], uint32_t base, unsigned rt,
                             unsigned rt2, unsigned rn, int imm7)
{
    uint32_t op = base
        | (((uint32_t)imm7 & 0x7Fu) << 15)
        | ((uint32_t)rt2 << 10)
        | ((uint32_t)rn << 5)
        | (uint32_t)rt;
    write_le32(out, op);
}
static inline void ldp_x_soff(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)  { encode_pair_soff(out, 0xA9400000u, rt, rt2, rn, imm7); }
static inline void stp_x_soff(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)  { encode_pair_soff(out, 0xA9000000u, rt, rt2, rn, imm7); }
static inline void stp_x_pre(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)   { encode_pair_soff(out, 0xA9800000u, rt, rt2, rn, imm7); }
static inline void stp_w_soff(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)  { encode_pair_soff(out, 0x29000000u, rt, rt2, rn, imm7); }
static inline void ldp_w_soff(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)  { encode_pair_soff(out, 0x29400000u, rt, rt2, rn, imm7); }
static inline void ldpsw_soff(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)  { encode_pair_soff(out, 0x69400000u, rt, rt2, rn, imm7); }
static inline void ldp_q_soff(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)  { encode_pair_soff(out, 0xAD400000u, rt, rt2, rn, imm7); }
static inline void stp_q_soff(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)  { encode_pair_soff(out, 0xAD000000u, rt, rt2, rn, imm7); }
static inline void stp_d_soff(uint8_t out[4], unsigned rt, unsigned rt2, unsigned rn, int imm7)  { encode_pair_soff(out, 0x6D000000u, rt, rt2, rn, imm7); }

// SBFM SXT* aliases. SXTB/SXTH (W- and X-form) and SXTW (X-form only).
//   SXTB Wd, Wn: SBFM Wd, Wn, #0, #7  -> sf=0, N=0, imms=7  -> 0x13001C00
//   SXTH Wd, Wn: SBFM Wd, Wn, #0, #15 -> sf=0, N=0, imms=15 -> 0x13003C00
//   SXTB Xd, Wn: SBFM Xd, Xn, #0, #7  -> sf=1, N=1, imms=7  -> 0x93401C00
//   SXTH Xd, Wn: SBFM Xd, Xn, #0, #15 -> sf=1, N=1, imms=15 -> 0x93403C00
//   SXTW Xd, Wn: SBFM Xd, Xn, #0, #31 -> sf=1, N=1, imms=31 -> 0x93407C00
static void encode_sbfm_zero_immr(uint8_t out[4], uint32_t base,
                                  unsigned rd, unsigned rn)
{
    uint32_t op = base
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static inline void sxtb_w(uint8_t out[4], unsigned rd, unsigned rn) { encode_sbfm_zero_immr(out, 0x13001C00u, rd, rn); }
static inline void sxth_w(uint8_t out[4], unsigned rd, unsigned rn) { encode_sbfm_zero_immr(out, 0x13003C00u, rd, rn); }
static inline void sxtb_x(uint8_t out[4], unsigned rd, unsigned rn) { encode_sbfm_zero_immr(out, 0x93401C00u, rd, rn); }
static inline void sxth_x(uint8_t out[4], unsigned rd, unsigned rn) { encode_sbfm_zero_immr(out, 0x93403C00u, rd, rn); }
static inline void sxtw_x(uint8_t out[4], unsigned rd, unsigned rn) { encode_sbfm_zero_immr(out, 0x93407C00u, rd, rn); }

// check_cmp_zero_branch proves NZCV dead on the taken edge too, by
// scanning the branch target (nzcv_dead_at_target), and that needs the
// scanned buffer -- so its cases run through run_buffer_check. Most
// fragments branch to the word just past their end: plant a RET there,
// so the taken edge is provably dead and each case tests what it says.
// The array needs four spare bytes.
// Instruction i of a run that fills a liveness window and reports
// nothing itself: sixteen registers set (w5..w20), then each one added
// to, so no write is dead and no flag is touched.
static void window_filler(uint8_t out[4], unsigned i)
{
    unsigned r = 5u + i % 16u;
    if (i < 16) {
        movz_w(out, r, (uint16_t)(i + 1));
    } else {
        write_le32(out, 0x0B150000u | (r << 5) | r);    // add wR, wR, w21
    }
}

static int run_zb_check(uint8_t *code, size_t code_size)
{
    ret_(&code[code_size]);
    return run_buffer_check(code, code_size + 4);
}

// run_zb_check restricted to one finding name.
static int run_named_zb_check(uint8_t *code, size_t code_size,
                              const char *name)
{
    ret_(&code[code_size]);
    return run_named_buffer_check(code, code_size + 4, name, NULL, 0);
}

// A TBZ range case wants its target far from the pair, so it gets its
// own frame, as the CMPBR ones do: NOPs everywhere, the pair parked
// mid-buffer, a compare killing the flags on the fall-through, and a
// RET planted at the branch target.
static int zb_range_case(int32_t byte_disp)
{
    static uint8_t code[80 * 1024];
    const size_t mid = 40 * 1024;
    for (size_t i = 0; i < sizeof(code); i += 4) {
        write_le32(&code[i], 0xD503201Fu);  // nop
    }
    cmp_w_imm(&code[mid], 0, 0);
    b_cond(&code[mid + 4], 11 /* LT */, byte_disp);
    cmp_x_imm(&code[mid + 8], 9, 0);        // fall-through kill
    ret_(&code[(size_t)((int64_t)mid + 4 + byte_disp)]);
    return run_buffer_check(code, sizeof(code));
}

static void test_cmp_zero_branch(void)
{
    uint8_t code[32];

    // -- Positive: stopper present, no flag use --

    // cmp w0,#0 ; b.eq +8 ; ret (RET = LIV_TERM_SAFE; fold safe).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // L: ret ; cmp x5,#0 ; b.ne L ; ret (X register, NE, backward).
    ret_(&code[0]);
    cmp_x_imm(&code[4], 5, 0);
    b_cond(&code[8], 1, -8);
    ret_(&code[12]);
    assert(run_buffer_check(code, 16) == 1);

    // cmp w7,#0 ; b.eq +1MB ; ret -- the target lies outside the
    // scanned buffer, so the taken edge cannot be proven: refuse.
    cmp_w_imm(&code[0], 7, 0);
    b_cond(&code[4], 0, 0x40000);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmp w0,#0 ; b.eq L ; bl func (BL = LIV_TERM_SAFE).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    bl_(&code[8], 0x100);
    assert(run_zb_check(code, 12) == 1);

    // cmp w0,#0 ; b.eq L ; cmp w1,#0 ; b.eq M ; L: ret ; M: ret --
    // two findings. The next CMP overwrites NZCV on the first's
    // fall-through, and each branch lands on a RET. (Had the first
    // branched onto the second B.EQ, it would have handed its own flags
    // to that reader and could not fold.)
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 12);
    cmp_w_imm(&code[8], 1, 0);
    b_cond(&code[12], 0, 8);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 2);

    // Window: 14 UNKNOWN insns (LDR-shaped slots represented by MOV
    // immediates) then RET -- still within the liveness window.
    // 14 MOVZ instructions (no flag effect, no terminator):
    {
        uint8_t big[4 + 4 + 14 * 4 + 4 + 4];
        cmp_w_imm(&big[0], 0, 0);
        b_cond(&big[4], 0, 8);
        for (int i = 0; i < 14; i++) {
            // Distinct registers: a MOVZ overwriting the previous one's
            // register unread would be a dead write, a finding of its own;
            // and no #0 or #1 first, which the branch over it would fold
            // to a select, another finding of its own.
            movz_w(&big[8 + i * 4], 5u + (unsigned)i, (uint16_t)(i + 2));
        }
        ret_(&big[8 + 14 * 4]);
        assert(run_zb_check(big, sizeof(big) - 4) == 1);
    }

    // -- Negative: flag readers immediately after the branch --

    // cmp w0,#0 ; b.eq L ; b.lt M (B.cond reads NZCV; suppress).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    b_cond(&code[8], 11 /* LT */, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 0);

    // cmp w0,#0 ; b.eq L ; adcs w1,w2,w3 (reads C; suppress).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    adcs_w(&code[8], 1, 2, 3);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 0);

    // cmp w0,#0 ; b.eq L ; csel w1,w2,w3,eq (reads NZCV; suppress).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    csel_w(&code[8], 1, 2, 3, 0);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 0);

    // cmp w0,#0 ; b.eq L ; mrs x1,nzcv ; adds w2,w3,w4 ; ret -- MRS reads
    // the flags the CMP set, so the fold must be suppressed even though
    // the ADDS overwrites NZCV afterward. (Without treating MRS as a
    // reader, that overwrite would wrongly prove the flags dead and the
    // fold would emit.)
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    mrs_nzcv(&code[8], 1);
    adds_w(&code[12], 2, 3, 4);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 0);

    // cmp w0,#0 ; b.eq L ; bc.lt M ; adds w2,w3,w4 ; ret -- BC.cond (the
    // Armv8.8 consistent conditional branch) reads NZCV; suppress like a
    // plain B.cond even though it sets bit 4. Every supported Capstone
    // (5.0.1 and newer) decodes it.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    bc_cond(&code[8], 11 /* LT */, 8);
    adds_w(&code[12], 2, 3, 4);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 0);

    // -- Negative: unsafe terminator --

    // cmp w0,#0 ; b.eq L ; b M (unconditional B; target may read NZCV).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    b_(&code[8], 0x100);
    assert(run_zb_check(code, 12) == 0);

    // cmp w0,#0 ; b.eq L ; cbz w1,M ; adds w2,w3,w4 ; ret -- an intervening
    // CONDITIONAL branch is an unsafe terminator: its taken target may
    // still observe the CMP's flags (CBZ does not overwrite NZCV), so the
    // trailing ADDS on the fall-through must not prove them dead. Without
    // treating CBZ as a terminator the fold would wrongly emit.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    cbz_w(&code[8], 1, 8);
    adds_w(&code[12], 2, 3, 4);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 0);

    // Same with TBZ (also a conditional branch / unsafe terminator).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    tbz_w(&code[8], 1, 3, 8);
    adds_w(&code[12], 2, 3, 4);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 0);

    // Positive control: with a non-branch UNKNOWN instruction in place of
    // the conditional branch, the trailing ADDS does prove the flags dead
    // and the fold emits -- confirming the two cases above are suppressed
    // by the branch, not by something incidental.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    movz_w(&code[8], 1, 5);
    adds_w(&code[12], 2, 3, 4);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 1);

    // -- Negative: the taken edge reads the flags. HotSpot's lock fast
    //    paths hand their result to the branch target in NZCV:
    //      cmp x10, xzr ; b.eq L ; ... ; L: str x11, [x14] ; b.ne slow
    //    CBZ would leave L reading whatever the flags held before the
    //    compare, however cleanly they die on the fall-through. --
    cmp_x_reg(&code[0], 10, 31);
    b_cond(&code[4], 0, 12);            // b.eq L
    cmp_x_imm(&code[8], 9, 0);          // fall-through kill
    ret_(&code[12]);
    str_x(&code[16], 11, 14, 0);        // L: str x11, [x14]
    b_cond(&code[20], 1, 8);            // b.ne
    ret_(&code[24]);
    assert(run_zb_check(code, 28) == 0);

    // Positive control: a compare at the reader's slot proves the taken
    // edge dead.
    cmp_x_imm(&code[20], 12, 0);
    assert(run_zb_check(code, 28) == 1);

    // The sign-bit and HI forms delete the compare too, so a reader at
    // the target refuses them alike.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 11 /* LT */, 12);  // b.lt L
    cmp_x_imm(&code[8], 9, 0);
    ret_(&code[12]);
    csel_w(&code[16], 1, 2, 3, 0);      // L: csel w1, w2, w3, eq
    ret_(&code[20]);
    assert(run_zb_check(code, 24) == 0);

    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 8 /* HI */, 12);   // b.hi L
    assert(run_zb_check(code, 24) == 0);

    // -- The target scan follows the branches that leave NZCV alone. --

    // A B at the target: the walk carries on at its destination.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 0, 12);            // b.eq L
    cmp_x_imm(&code[8], 9, 0);
    ret_(&code[12]);
    b_(&code[16], -4);                  // L: b <the RET above>
    assert(run_zb_check(code, 20) == 1);

    // ... and a destination that reads the flags refuses.
    b_(&code[16], 8);                   // L: b M
    ret_(&code[20]);
    csel_w(&code[24], 1, 2, 3, 0);      // M: csel w1, w2, w3, eq
    assert(run_zb_check(code, 28) == 0);

    // A B that leaves the scanned buffer refuses.
    b_(&code[16], 0x1000);
    assert(run_zb_check(code, 20) == 0);

    // The window bounds each straight run, so a run after a followed
    // jump gets a fresh one: ten instructions, a B, ten more and a RET
    // prove, while one run of thirty-two before its RET still refuses.
    {
        uint8_t big[160];
        cmp_w_imm(&big[0], 0, 0);
        b_cond(&big[4], 0, 12);         // b.eq L
        cmp_x_imm(&big[8], 9, 0);
        ret_(&big[12]);
        for (unsigned i = 0; i < 10; i++) {     // L: ten MOVZs
            movz_w(&big[16 + i * 4], 5u + i, (uint16_t)(i + 1));
        }
        b_(&big[56], 8);                // b M
        ret_(&big[60]);
        for (unsigned i = 0; i < 10; i++) {     // M: ten more
            movz_w(&big[64 + i * 4], 15u + i, (uint16_t)(i + 1));
        }
        ret_(&big[104]);
        assert(run_zb_check(big, 108) == 1);

        b_(&big[16], 8);                // L: b M
        ret_(&big[20]);
        for (unsigned i = 0; i < 32; i++) {     // M: thirty-two more
            window_filler(&big[24 + i * 4], i);
        }
        ret_(&big[152]);
        assert(run_zb_check(big, 156) == 0);
    }

    // A CBZ at the target splits the walk, and both edges must prove
    // the flags dead: here each ends at a RET.
    cbz_w(&code[16], 1, 8);             // L: cbz w1, M
    ret_(&code[20]);
    ret_(&code[24]);                    // M: ret
    assert(run_zb_check(code, 28) == 1);

    // A reader on the taken edge refuses ...
    csel_w(&code[24], 1, 2, 3, 0);      // M: csel
    assert(run_zb_check(code, 28) == 0);

    // ... and so does one on the fall-through.
    csel_w(&code[20], 1, 2, 3, 0);
    ret_(&code[24]);
    assert(run_zb_check(code, 28) == 0);

    // TBZ/TBNZ split the same way.
    tbz_w(&code[16], 1, 3, 8);          // L: tbz w1, #3, M
    ret_(&code[20]);
    ret_(&code[24]);
    assert(run_zb_check(code, 28) == 1);
    csel_w(&code[24], 1, 2, 3, 0);
    assert(run_zb_check(code, 28) == 0);

    // A loop at the target is walked once: the taken edge comes back
    // to an instruction already examined, whose continuation the first
    // visit proves.
    cbz_w(&code[16], 1, 0);             // L: cbz w1, L
    ret_(&code[20]);
    assert(run_zb_check(code, 24) == 1);

    // At most eight edges wait to be walked at once: eight CBZs in a
    // row at the target still prove, a ninth refuses.
    for (unsigned n = 8; n <= 9; n++) {
        uint8_t big[16 + 9 * 4 + 8 + 4];
        cmp_w_imm(&big[0], 0, 0);
        b_cond(&big[4], 0, 12);         // b.eq L
        cmp_x_imm(&big[8], 9, 0);
        ret_(&big[12]);
        size_t end = 16 + n * 4;        // L: n CBZs, then RET ; R: RET
        for (unsigned k = 0; k < n; k++) {
            // Each on its own register: a second CBZ of one register
            // after the first fell through would be a decided branch.
            cbz_w(&big[16 + k * 4], 1 + k,
                  (int32_t)(end + 4 - (16 + k * 4)));
        }
        ret_(&big[end]);
        ret_(&big[end + 4]);
        assert(run_zb_check(big, end + 8) == (n == 8 ? 1 : 0));
    }

    // A walk into a V8 constant pool refuses under -m v8: the words
    // after the LDR XZR marker are data. Without the feature the marker
    // is an ordinary discarded load and the BLR XZR after it ends the
    // path as a call would.
    {
        uint8_t pool[32];
        cmp_w_imm(&pool[0], 0, 0);
        b_cond(&pool[4], 0, 12);        // b.eq L
        cmp_x_imm(&pool[8], 9, 0);
        ret_(&pool[12]);
        b_(&pool[16], 8);               // L: b P
        ret_(&pool[20]);
        write_le32(&pool[24], 0x5800003Fu);     // P: ldr xzr, #4 (1 word)
        write_le32(&pool[28], 0xD63F03E0u);     //    blr xzr
        assert(run_driver_check(pool, sizeof(pool), ARMLINT_FEATURE_V8POOL)
               == 0);
        assert(run_driver_check(pool, sizeof(pool), 0) == 1);
    }

    // -- Negative: window expiry --

    // cmp w0,#0 ; b.eq L ; 32 fillers ; ret -- 32 UNKNOWN insns exceed
    // the window (must see a stopper within LIVENESS_WINDOW=32);
    // pending is discarded.
    {
        uint8_t big[4 + 4 + 32 * 4 + 4 + 4];
        cmp_w_imm(&big[0], 0, 0);
        b_cond(&big[4], 0, 8);
        for (unsigned i = 0; i < 32; i++) {
            window_filler(&big[8 + i * 4], i);
        }
        ret_(&big[8 + 32 * 4]);
        assert(run_zb_check(big, sizeof(big) - 4) == 0);
    }

    // -- Pre-existing negatives, with a trailing RET so the positive
    //    paths (if any) would have had a stopper. --

    // cmp w0,#1 (non-zero immediate); not a CMP-zero.
    cmp_w_imm(&code[0], 0, 1);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmp w0,#0 ; b.gt (not EQ/NE).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 12 /* GT */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmp w0,#0 ; movz w5,#1 ; b.eq -- intervening instruction
    // expires CMP state before the B.EQ is seen.
    cmp_w_imm(&code[0], 0, 0);
    movz_w(&code[4], 5, 1);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 0);

    // cmp wzr,#0 ; b.eq -- Rn=31 excluded.
    cmp_w_imm(&code[0], 31, 0);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // subs w1,w0,#0 (real Rd); not a CMP alias.
    subs_w_imm(&code[0], 1, 0, 0);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // b.eq with no preceding cmp.
    b_cond(&code[0], 0, 8);
    ret_(&code[4]);
    assert(run_zb_check(code, 8) == 0);

    // Lone cmp without consumer.
    cmp_w_imm(&code[0], 0, 0);
    ret_(&code[4]);
    assert(run_zb_check(code, 8) == 0);

    // L: ret ; cmp w0,#0 ; b.eq L -- the taken edge lands on a RET,
    // but the fall-through runs off the end of the region with no
    // stopper at all: pending discarded on flush.
    ret_(&code[0]);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, -8);
    assert(run_buffer_check(code, 12) == 0);

    // -- New zero-test idioms: CMP Rn, XZR / TST Rn, Rn. --

    // cmp w0, wzr ; b.eq ; ret -- shifted-reg form folds same as #0.
    cmp_w_reg(&code[0], 0, 31);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmp x5, xzr ; b.ne ; ret
    cmp_x_reg(&code[0], 5, 31);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst w0, w0 ; b.eq ; ret -- ANDS XZR, w0, w0 form.
    tst_w_reg(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst x5, x5 ; b.ne ; ret
    tst_x_reg(&code[0], 5, 5);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst w0, w1 ; b.eq -- not a self-AND, no fold.
    tst_w_reg(&code[0], 0, 1);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmp w0, w1 ; b.eq -- Rm != XZR, no fold (it's a register compare).
    cmp_w_reg(&code[0], 0, 1);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // tst wzr, wzr ; b.eq -- Rn=31 excluded.
    tst_w_reg(&code[0], 31, 31);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_zb_check(code, 12) == 0););

    // cmp wzr, wzr ; b.eq -- Rn=31 excluded.
    cmp_w_reg(&code[0], 31, 31);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_zb_check(code, 12) == 0););

    // -- Positive: sign-bit branch idioms. CMP/TST + B.LT/GE/MI/PL
    //    folds to TBZ/TBNZ on the sign bit (datasize - 1). --

    // cmp w0, #0 ; b.lt +8 ; ret -- B.LT after CMP-zero is "Rn < 0".
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 11 /* LT */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmp w0, #0 ; b.ge +8 ; ret.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 10 /* GE */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmp w0, #0 ; b.mi +8 ; ret -- B.MI directly tests N.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 4 /* MI */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmp w0, #0 ; b.pl +8 ; ret.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 5 /* PL */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmp x5, #0 (X-form) ; b.lt +8 ; ret -> tbnz x5, #63.
    cmp_x_imm(&code[0], 5, 0);
    b_cond(&code[4], 11 /* LT */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst w0, w0 ; b.lt +8 ; ret -- TST-self also sets N = sign(Rn),
    // V = 0, so the same sign-bit fold applies.
    tst_w_reg(&code[0], 0, 0);
    b_cond(&code[4], 11 /* LT */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmp w0, wzr ; b.ge +8 ; ret.
    cmp_w_reg(&code[0], 0, 31);
    b_cond(&code[4], 10 /* GE */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // -- Negative: B.GT / B.LE -- read Z in addition to N, V; the
    //    sign-bit-only fold doesn't apply. --

    // cmp w0, #0 ; b.gt +8 ; ret -- B.GT tests "Rn > 0", not just sign.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 12 /* GT */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmp w0, #0 ; b.le +8 ; ret.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 13 /* LE */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // -- Negative: TBZ range. B.LT at +32 KB (imm19 = 8192) is one
    //    past TBZ's reach. Each case plants its RET target inside a
    //    buffer, so only the range decides. --
    assert(zb_range_case(8192 * 4) == 0);

    // Just in range (imm19 = 8190 -> tbz disp 8191).
    assert(zb_range_case(8190 * 4) == 1);

    // Exact-boundary negative: imm19 = 8191 -> tbz disp 8192,
    // one past the top of TBZ's signed 14-bit range.
    assert(zb_range_case(8191 * 4) == 0);

    // Bottom-of-range positive: imm19 = -8193 -> tbz disp -8192,
    // exactly at the bottom of TBZ's range.
    assert(zb_range_case(-8193 * 4) == 1);

    // Exact-boundary negative below the bottom: imm19 = -8194 ->
    // tbz disp -8193.
    assert(zb_range_case(-8194 * 4) == 0);

    // -- Negative: downstream reads N/C/V -- both CBZ and sign-bit
    //    folds suppressed by the same liveness scan. --

    // cmp w0,#0 ; b.lt L ; adcs (reads C) -- suppress.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 11 /* LT */, 8);
    adcs_w(&code[8], 1, 2, 3);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 0);

    // -- HI/LS after a SUBS-based zero test: subtracting zero never
    //    borrows, so C is known set and HI reduces to NE, LS to EQ. --

    // cmp w0,#0 ; b.hi +8 ; ret -> cbnz w0 (flag).
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 8 /* HI */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // L: ret ; cmp x5,#0 ; b.ls L ; ret -> cbz x5 (flag).
    ret_(&code[0]);
    cmp_x_imm(&code[4], 5, 0);
    b_cond(&code[8], 9 /* LS */, -8);
    ret_(&code[12]);
    assert(run_buffer_check(code, 16) == 1);

    // cmp w3, wzr ; b.hi +8 ; ret -- the register-form zero test is
    // also SUBS-based (flag).
    subs_w(&code[0], 31, 3, 31);
    b_cond(&code[4], 8 /* HI */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst w0, w0 ; b.hi ; ret -- ANDS clears C, so HI here means
    // "never taken", not "Rn != 0"; the fold must not fire.
    ands_w(&code[0], 31, 0, 0);
    b_cond(&code[4], 8 /* HI */, 8);
    ret_(&code[8]);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_zb_check(code, 12) == 0););

    // tst w0, w0 ; b.eq ; ret -- the eq/ne fold still applies to the
    // TST form (flag; Z is form-independent).
    ands_w(&code[0], 31, 0, 0);
    b_cond(&code[4], 0 /* EQ */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmp w0,#0 ; b.hi L ; adcs (reads C downstream) -- the same
    // liveness scan suppresses the hi/ls fold.
    cmp_w_imm(&code[0], 0, 0);
    b_cond(&code[4], 8 /* HI */, 8);
    adcs_w(&code[8], 1, 2, 3);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 0);

    // -- CMN-based zero tests: ADDS XZR, Rn, ZR / #0. Adding zero
    //    leaves the same N and Z as CMP #0 (and V = 0), so the eq/ne
    //    and sign-bit folds apply; C is CLEARED, so hi/ls must not. --

    // cmn w4, wzr ; b.eq ; ret -> cbz w4 (flag).
    cmn_w_reg(&code[0], 4, 31);
    b_cond(&code[4], 0 /* EQ */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmn x5, xzr ; b.ne ; ret -> cbnz x5 (flag).
    cmn_x_reg(&code[0], 5, 31);
    b_cond(&code[4], 1 /* NE */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmn w4, #0 ; b.eq ; ret -- the immediate spelling (flag).
    cmn_w_imm(&code[0], 4, 0);
    b_cond(&code[4], 0 /* EQ */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmn w4, wzr ; b.lt ; ret -- the sign-bit fold applies
    // (N = sign(Rn), V = 0) -> tbnz w4, #31 (flag).
    cmn_w_reg(&code[0], 4, 31);
    b_cond(&code[4], 11 /* LT */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // cmn w4, wzr ; b.hi ; ret -- ADDS clears C, so HI here means
    // "never taken", not "Rn != 0"; the fold must not fire.
    cmn_w_reg(&code[0], 4, 31);
    b_cond(&code[4], 8 /* HI */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmn w4, wzr ; b.ls ; ret -- LS is always taken; no fold.
    cmn_w_reg(&code[0], 4, 31);
    b_cond(&code[4], 9 /* LS */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmn w4, w5 ; b.eq -- Rm != ZR is a register compare, not a
    // zero test.
    cmn_w_reg(&code[0], 4, 5);
    b_cond(&code[4], 0 /* EQ */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmn w4, #1 ; b.eq -- non-zero immediate.
    cmn_w_imm(&code[0], 4, 1);
    b_cond(&code[4], 0 /* EQ */, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);

    // cmn wzr, wzr ; b.eq -- Rn=31 excluded.
    cmn_w_reg(&code[0], 31, 31);
    b_cond(&code[4], 0 /* EQ */, 8);
    ret_(&code[8]);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_zb_check(code, 12) == 0););
}

// zb_range_case for the TST + B.EQ fold: the pair parked mid-buffer,
// a compare killing the flags on the fall-through, a RET at the target.
static int tst_range_case(int32_t byte_disp)
{
    static uint8_t code[80 * 1024];
    const size_t mid = 40 * 1024;
    for (size_t i = 0; i < sizeof(code); i += 4) {
        write_le32(&code[i], 0xD503201Fu);  // nop
    }
    tst_w_bit(&code[mid], 0, 0);
    b_cond(&code[mid + 4], 0, byte_disp);
    cmp_x_imm(&code[mid + 8], 9, 0);        // fall-through kill
    ret_(&code[(size_t)((int64_t)mid + 4 + byte_disp)]);
    return run_buffer_check(code, sizeof(code));
}

static void test_tst_branch(void)
{
    uint8_t code[32];

    // -- Positive: single-bit TST + B.EQ/NE, in range, with stopper.
    //    The fold proves the flags dead at the branch target too, so
    //    these run with the scanned buffer and a RET planted there
    //    (run_zb_check). --

    // tst w0, #1 ; b.eq +8 ; ret -- bit 0, W register.
    tst_w_bit(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst w0, #(1<<5) ; b.ne +8 ; ret -- mid-range bit, NE.
    tst_w_bit(&code[0], 0, 5);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst w0, #(1<<31) ; b.eq -- top bit of W.
    tst_w_bit(&code[0], 0, 31);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst x5, #(1<<40) ; b.eq -- X register, bit > 31.
    tst_x_bit(&code[0], 5, 40);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // tst x0, #(1<<63) ; b.ne -- top bit of X.
    tst_x_bit(&code[0], 0, 63);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // -- Negative: multi-bit TST mask -- not a single bit. --

    // tst w0, #3 (imms=1 -> S+1=2 ones at the low end).
    tst_w_run(&code[0], 0, 1);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // tst w0, #0xff (8 ones).
    tst_w_run(&code[0], 0, 7);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Range: TBZ's signed 14-bit imm, counted from the TST's word
    //    (imm19 + 1). --

    assert(tst_range_case(8192 * 4) == 0);      // tbz disp 8193
    assert(tst_range_case(8190 * 4) == 1);      // 8191, the top
    assert(tst_range_case(8191 * 4) == 0);      // 8192, one past it
    assert(tst_range_case(-8193 * 4) == 1);     // -8192, the bottom
    assert(tst_range_case(-8194 * 4) == 0);     // -8193, one below

    // -- Negative: flag liveness same as CMP check. --

    // tst w0, #1 ; b.eq ; adcs reads C -> suppress.
    tst_w_bit(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    adcs_w(&code[8], 1, 2, 3);
    ret_(&code[12]);
    assert(run_helper_check(code, 16) == 0);

    // tst w0, #1 ; b.eq ; b.lt -> suppress.
    tst_w_bit(&code[0], 0, 0);
    b_cond(&code[4], 0, 8);
    b_cond(&code[8], 11 /* LT */, 8);
    ret_(&code[12]);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_helper_check(code, 16) == 0););

    // -- Negative: the taken edge reads the flags. The TBZ deletes the
    //    TST, so the flags must die there too, as for the compare-zero
    //    fold; tools/rwfuzz found the fold without that proof, the
    //    target's reader seeing the flags from before the TST. --
    tst_x_bit(&code[0], 10, 3);
    b_cond(&code[4], 0, 12);            // b.eq L
    cmp_x_imm(&code[8], 9, 0);          // fall-through kill
    ret_(&code[12]);
    str_x(&code[16], 11, 14, 0);        // L: str x11, [x14]
    b_cond(&code[20], 1, 8);            // b.ne
    ret_(&code[24]);
    assert(run_zb_check(code, 28) == 0);

    // Positive control: a compare at the reader's slot kills them.
    cmp_x_imm(&code[20], 12, 0);
    assert(run_zb_check(code, 28) == 1);

    // -- Negative: not EQ/NE. --

    // tst w0, #1 ; b.lt -- wrong cond, no fold.
    tst_w_bit(&code[0], 0, 0);
    b_cond(&code[4], 11 /* LT */, 8);
    ret_(&code[8]);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_helper_check(code, 12) == 0););

    // -- Negative: intervening instruction expires tst_active. --

    // tst w0, #1 ; movz w5, #1 ; b.eq -- TST state cleared.
    tst_w_bit(&code[0], 0, 0);
    movz_w(&code[4], 5, 1);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: TST WZR (Rn=31) excluded. --

    tst_w_bit(&code[0], 31, 0);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_helper_check(code, 12) == 0););

    // -- Lone TST without consumer. --

    tst_w_bit(&code[0], 0, 0);
    ret_(&code[4]);
    assert(run_helper_check(code, 8) == 0);

    // -- Interaction: CMP+B.EQ then TST+B.EQ both flag if stopped. --

    ret_(&code[0]);              // the CMP branch's target: flags dead
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, -8);
    tst_w_bit(&code[12], 1, 3);  // overwrites NZCV (ANDS), emits CMP finding
    b_cond(&code[16], 0, 8);     // closes tst, sets new pending
    // (No stopper after this in the buffer; tst finding will be
    // discarded on flush.)
    assert(run_buffer_check(code, 20) == 1);
}

// CBZ (is_cbnz=0) / CBNZ (is_cbnz=1): sf 011010 op imm19 Rt.
static void cbz_cbnz(uint8_t out[4], unsigned sf, unsigned is_cbnz,
                     unsigned rt, int32_t imm19)
{
    uint32_t op = 0x34000000u
        | ((sf & 1u) << 31)
        | ((is_cbnz & 1u) << 24)
        | (((uint32_t)imm19 & 0x7FFFFu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// AND Wd, Wn, #(1<<k) -- non-flag-setting single-bit mask. sf=0, N=0,
// immr=(32-k)%32, imms=0.
static void and_w_bit(uint8_t out[4], unsigned rd, unsigned rn,
                      unsigned k)
{
    unsigned immr = (32u - k) % 32u;
    uint32_t op = 0x12000000u
        | ((immr & 0x3Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Xd, Xn, #(1<<k). sf=1, N=1, immr=(64-k)%64, imms=0.
static void and_x_bit(uint8_t out[4], unsigned rd, unsigned rn,
                      unsigned k)
{
    unsigned immr = (64u - k) % 64u;
    uint32_t op = 0x92400000u
        | ((immr & 0x3Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// Defined later in the file; declared here for use in this test.
static void ubfx_w(uint8_t out[4], unsigned rd, unsigned rn,
                   unsigned lsb, unsigned w);
static void and_w_lowmask(uint8_t out[4], unsigned rd, unsigned rn,
                          unsigned w);

// CMP (sub) or CMN of the zero register against Rm shifted by k.
static void zr_shift_cmp(uint8_t out[4], bool sf, bool sub, unsigned shift,
                         unsigned rm, unsigned k)
{
    write_le32(out, 0x2B0003FFu | ((uint32_t)sf << 31) | ((uint32_t)sub << 30)
                    | (shift << 22) | (rm << 16) | (k << 10));
}

static void test_zero_shift_cmp(void)
{
    static const char name[] =
        "zero compare of a shifted register + B.EQ/NE replaceable by TST";
    uint8_t code[32];

    // cmp xzr, x0, lsr #47 ; b.ne +8 ; ret -- SpiderMonkey's tag test.
    zr_shift_cmp(&code[0], true, true, 1, 0, 47);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_named_zb_check(code, 12, name) == 1);

    // cmp wzr, w3, lsl #8 ; b.eq.
    zr_shift_cmp(&code[0], false, true, 0, 3, 8);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_named_zb_check(code, 12, name) == 1);

    // cmn xzr, x5, asr #63 ; b.eq -- ADDS, and ASR's sign fill.
    zr_shift_cmp(&code[0], true, false, 2, 5, 63);
    b_cond(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_named_zb_check(code, 12, name) == 1);

    // Shift 11 is unallocated for ADDS/SUBS.
    zr_shift_cmp(&code[0], true, true, 3, 0, 47);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_named_zb_check(code, 12, name) == 0);

    // No shift: a zero test of the whole register.
    zr_shift_cmp(&code[0], true, true, 1, 0, 0);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_named_zb_check(code, 12, name) == 0);

    // cmp xzr, xzr, lsr #47 compares constants.
    zr_shift_cmp(&code[0], true, true, 1, 31, 47);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_named_zb_check(code, 12, name) == 0);

    // cmp x1, x0, lsr #47 is not a zero test.
    write_le32(&code[0], 0xEB40BC3Fu);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    assert(run_named_zb_check(code, 12, name) == 0);

    // b.lo reads C, which TST clears.
    zr_shift_cmp(&code[0], true, true, 1, 0, 47);
    b_cond(&code[4], 3, 8);
    ret_(&code[8]);
    assert(run_named_zb_check(code, 12, name) == 0);

    // Not adjacent.
    zr_shift_cmp(&code[0], true, true, 1, 0, 47);
    movz_w(&code[4], 9, 7);
    b_cond(&code[8], 1, 8);
    ret_(&code[12]);
    assert(run_named_zb_check(code, 16, name) == 0);

    // The fall-through reads C.
    zr_shift_cmp(&code[0], true, true, 1, 0, 47);
    b_cond(&code[4], 1, 12);
    adcs_w(&code[8], 1, 2, 3);
    ret_(&code[12]);
    assert(run_named_zb_check(code, 16, name) == 0);

    // The branch target reads the flags.
    zr_shift_cmp(&code[0], true, true, 1, 0, 47);
    b_cond(&code[4], 1, 8);
    ret_(&code[8]);
    b_cond(&code[12], 3 /* LO */, 4);
    ret_(&code[16]);
    assert(run_named_buffer_check(code, 20, name, NULL, 0) == 0);
}

static void test_single_bit_cbz(void)
{
    uint8_t code[16];

    // -- Positive: the canonical skip-one shape. Both edges reach the
    //    movz that kills the masked temp: the fall-through scan proves
    //    [+8, +12] free of reads and branches, and the target (+12)
    //    lies inside that span. --

    // and w8, w9, #0x10 ; cbz w8, +8 ; add x1, x2, x3 ; mov w8, #0.
    and_w_bit(&code[0], 8, 9, 4);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // Branch-to-next: target == fall-through == the kill. The
    // degenerate branch also draws the branch-to-next deletion
    // finding -- the better suggestion for this shape.
    and_w_bit(&code[0], 8, 9, 4);
    cbz_cbnz(&code[4], 0, 1, 8, 1);      // cbnz w8, +4 -> tbnz
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 2);

    // Bool test of bit 0: and w8, w9, #1 ; cbnz w8 -> tbnz w9, #0.
    and_w_bit(&code[0], 8, 9, 0);
    cbz_cbnz(&code[4], 0, 1, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // UBFX single-bit extract as the producer.
    ubfx_w(&code[0], 8, 9, 4, 1);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // Sign bit via LSR #31 (UBFM with imms == immr == 31).
    lsr_w(&code[0], 8, 9, 31);
    cbz_cbnz(&code[4], 0, 1, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // Sign bit via ASR #31 (SBFM: result 0 or -1, zero iff bit clear).
    asr_w(&code[0], 8, 9, 31);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // X-form high bit -> tbz x9, #40.
    and_x_bit(&code[0], 8, 9, 40);
    cbz_cbnz(&code[4], 1, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_x(&code[12], 8, 0, 0);
    assert(run_helper_check(code, 16) == 1);

    // In-place producer (Rs == Rd).
    and_w_bit(&code[0], 8, 8, 4);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // W-form producer + X-form CBZ: the W write zeroed X8[63:32], so
    // the X test sees exactly the masked bit.
    and_w_bit(&code[0], 8, 9, 4);
    cbz_cbnz(&code[4], 1, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // -- Downgrade: the masked temp is read on the fall-through, so
    //    the producer stays -- the branch alone rebinds to a TBZ of
    //    the source bit. --

    and_w_bit(&code[0], 8, 9, 4);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_w(&code[8], 1, 8, 2);            // reads w8
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // ... but not past an in-place extract, which has moved the bit:
    // after lsr x8, x8, #63 it is bit 0 of x8, not bit 63 (tools/rwfuzz
    // ran the rebind into that).
    write_le32(&code[0], 0xD37FFD08u);   // lsr x8, x8, #63
    cbz_cbnz(&code[4], 1, 0, 8, 2);
    add_w(&code[8], 1, 8, 2);            // reads w8
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 0);

    // -- Downgrade: the target lies beyond the kill, so the taken
    //    path's liveness is unproven and only the branch rebinds. --

    and_w_bit(&code[0], 8, 9, 4);
    cbz_cbnz(&code[4], 0, 0, 8, 4);      // target +16, kill at +8
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // -- Downgrade: backward target -- the deleting proof can never
    //    hold; the branch-only rebind emits at the consumer. --

    movz_w(&code[0], 5, 1);
    and_w_bit(&code[4], 8, 9, 4);
    cbz_cbnz(&code[8], 0, 0, 8, -2);     // target offset 0
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // -- Downgrade: a control transfer inside the span leaves the
    //    deleting proof unprovable. --

    and_w_bit(&code[0], 8, 9, 4);
    cbz_cbnz(&code[4], 0, 0, 8, 3);      // target +12
    ret_(&code[8]);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // -- Positive: Maglev's Int32ToBoolean diamond. The fall-through
    //    ends in a B over the true arm and the target lies past it, so
    //    containment cannot prove the taken edge; following the
    //    branches to the kill at the join proves both. --
    {
        const char *del = "single-bit test + CBZ/CBNZ foldable into TBZ/TBNZ";
        const char *live =
            "CBZ/CBNZ of a live single-bit test foldable to TBZ/TBNZ";
        char detail[ARMLINT_FINDING_DETAIL_LEN];
        uint8_t d[24];

        // and w1, w0, #0x8 ; cbnz w1, +12 ; add x0, x2, x3 ; b +8 ;
        // add x0, x4, x5 ; mov w1, #0.
        and_w_bit(&d[0], 1, 0, 3);
        cbz_cbnz(&d[4], 0, 1, 1, 3);
        add_x(&d[8], 0, 2, 3);
        b_(&d[12], 8);
        add_x(&d[16], 0, 4, 5);
        movz_w(&d[20], 1, 0);
        assert(run_named_buffer_check(d, 24, del, detail,
                                      sizeof(detail)) == 1);
        assert(strcmp(detail, "-> tbnz w0, #3, 0x10") == 0);
        assert(run_named_buffer_check(d, 24, live, NULL, 0) == 0);

        // The join reads the temp: only the branch rebinds.
        add_w(&d[20], 2, 1, 3);
        assert(run_named_buffer_check(d, 24, del, NULL, 0) == 0);
        assert(run_named_buffer_check(d, 24, live, NULL, 0) == 1);

        // The true arm reads it: the taken edge is unproven.
        add_w(&d[16], 0, 1, 5);
        movz_w(&d[20], 1, 0);
        assert(run_named_buffer_check(d, 24, del, NULL, 0) == 0);
        assert(run_named_buffer_check(d, 24, live, NULL, 0) == 1);

        // The false arm reads it: the fall-through is unproven.
        add_x(&d[16], 0, 4, 5);
        add_w(&d[8], 0, 1, 3);
        assert(run_named_buffer_check(d, 24, del, NULL, 0) == 0);
        assert(run_named_buffer_check(d, 24, live, NULL, 0) == 1);
    }

    // -- Negative: a W-form CBZ cannot observe bit 40. --

    and_x_bit(&code[0], 8, 9, 40);
    cbz_cbnz(&code[4], 0, 0, 8, 2);      // cbz w8
    add_x(&code[8], 1, 2, 3);
    movz_x(&code[12], 8, 0, 0);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_helper_check(code, 16) == 0););

    // -- Negative: ANDS (flag-setting) is not a producer. --

    write_le32(&code[0],
        0x72000000u | (28u << 16) | (9u << 5) | 8u);  // ands w8, w9, #0x10
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: a multi-bit mask is not a single-bit test. --

    and_w_lowmask(&code[0], 8, 9, 2);    // #0x3
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: the branch tests a different register. --

    and_w_bit(&code[0], 8, 9, 4);
    cbz_cbnz(&code[4], 0, 0, 5, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 0);

    // -- Downgrade at flush: no kill before end-of-region, but the
    //    branch-only rebind was complete at the consumer. --

    and_w_bit(&code[0], 8, 9, 4);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    assert(run_helper_check(code, 12) == 1);

    // -- Negative: intervening instruction breaks adjacency. --

    and_w_bit(&code[0], 8, 9, 4);
    add_x(&code[4], 1, 2, 3);
    cbz_cbnz(&code[8], 0, 0, 8, 2);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: a ZR source is a constant branch, not a bit test. --

    and_w_bit(&code[0], 8, 31, 4);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    movz_w(&code[8], 8, 1);     // not #0: w8 already holds zero
    DECIDED_BRANCHES_UNCOUNTED(assert(run_helper_check(code, 12) == 0););
}

// CSET Rd, cond -- takes the logical CSET condition and encodes the
// underlying CSINC Rd, ZR, ZR, cond^1. (Passing cond = 15 therefore
// encodes raw field 14 = AL, the constant-0 non-alias form.)
static void cset_(uint8_t out[4], unsigned sf, unsigned rd, unsigned cond)
{
    uint32_t op = 0x1A800400u
        | ((uint32_t)(sf & 1u) << 31)
        | (0x1Fu << 16)
        | (((cond ^ 1u) & 0xFu) << 12)
        | (0x1Fu << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// CSETM Rd, cond -- the CSINV Rd, ZR, ZR, cond^1 twin of cset_.
static void csetm_(uint8_t out[4], unsigned sf, unsigned rd,
                   unsigned cond)
{
    uint32_t op = 0x5A800000u
        | ((uint32_t)(sf & 1u) << 31)
        | (0x1Fu << 16)
        | (((cond ^ 1u) & 0xFu) << 12)
        | (0x1Fu << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// EOR (immediate) from raw bitmask fields:
//   sf 10 100100 N immr imms Rn Rd
// (N=0, immr=0, imms=0 encodes #1 at either width with sf-appropriate
// N; immr=31 rotates the single bit up to #2.)
static void eor_imm(uint8_t out[4], unsigned sf, unsigned rd, unsigned rn,
                    unsigned n, unsigned immr, unsigned imms)
{
    uint32_t op = 0x52000000u
        | ((uint32_t)(sf & 1u) << 31)
        | ((n & 1u) << 22)
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// NEG Rd, Rm (SUB Rd, ZR, Rm, LSL #0); s = 1 gives the flag-setting
// NEGS (SUBS).
static void neg_(uint8_t out[4], unsigned sf, unsigned s, unsigned rd,
                 unsigned rm)
{
    uint32_t op = 0x4B0003E0u
        | ((uint32_t)(sf & 1u) << 31)
        | ((s & 1u) << 29)
        | ((rm & 0x1Fu) << 16)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_neg_cbz(void)
{
    const char *name = "NEG + CBZ/CBNZ foldable to CBZ/CBNZ of the source";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    uint8_t code[32];
    const uint32_t add_w0_w8_1 = 0x11000500u;   // add w0, w8, #1: reads w8

    // In place, CBZ: only the fall-through must kill w8 (on the taken
    // edge x = 0 and the NEG changed nothing -- at W width only as
    // bits 32..63 were already zero, which the MOV in front makes so).
    //   mov w8, w2 ; neg w8, w8 ; cbz w8, L ; mov w8, #1 ; L: ret
    mov_w_reg(&code[0], 8, 2);
    neg_(&code[4], 0, 0, 8, 8);
    cbz_cbnz(&code[8], 0, 0, 8, 2);
    movz_w(&code[12], 8, 1);
    ret_(&code[16]);
    detail[0] = '\0';
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 1);
    assert(strcmp(detail, "-> cbz w8, 0x10 (drop neg w8, w8)") == 0);

    // ... and a read on the fall-through refuses it.
    write_le32(&code[12], add_w0_w8_1);
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 0);

    // ... nor where a branch reaches the NEG past that MOV: the side
    // entry brings no zero top half, so the exemption does not hold
    // there and the RET at the target refuses the fold (tools/rwfuzz
    // ran it so, the facts read before their owner ended them).
    //   cbnz w0, N ; mov w8, w2 ; N: neg w8, w8 ; cbz w8, L ;
    //   mov w8, #1 ; L: ret
    cbz_cbnz(&code[0], 0, 1, 0, 2);
    mov_w_reg(&code[4], 8, 2);
    neg_(&code[8], 0, 0, 8, 8);
    cbz_cbnz(&code[12], 0, 0, 8, 2);
    movz_w(&code[16], 8, 1);
    ret_(&code[20]);
    assert(run_named_buffer_check(code, 24, name, detail, sizeof(detail)) == 0);

    // Without the MOV the W NEG's zeroing of bits 32..63 is a write on
    // the taken edge too, so both edges need w8 dead (tools/rwfuzz ran
    // the exemption into a read of x8 there): a RET at the target
    // refuses it, a kill there proves it.
    //   neg w8, w8 ; cbz w8, L ; mov w8, #1 ; L: ret / mov w8, #2 ; ret
    neg_(&code[0], 0, 0, 8, 8);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    movz_w(&code[8], 8, 1);
    ret_(&code[12]);
    ret_(&code[16]);
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 0);
    movz_w(&code[12], 8, 2);
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 1);

    // In place, CBNZ: only the target must kill w8; the fall-through
    // may read it.
    //   mov w8, w2 ; neg w8, w8 ; cbnz w8, L ; add w0, w8, #1 ;
    //   L: mov w8, #1 ; ret
    mov_w_reg(&code[0], 8, 2);
    neg_(&code[4], 0, 0, 8, 8);
    cbz_cbnz(&code[8], 0, 1, 8, 2);
    write_le32(&code[12], add_w0_w8_1);
    movz_w(&code[16], 8, 1);
    ret_(&code[20]);
    detail[0] = '\0';
    assert(run_named_buffer_check(code, 24, name, detail, sizeof(detail)) == 1);
    assert(strcmp(detail, "-> cbnz w8, 0x10 (drop neg w8, w8)") == 0);

    // ... and a read at the target refuses it.
    write_le32(&code[16], add_w0_w8_1);
    movz_w(&code[12], 8, 1);
    assert(run_named_buffer_check(code, 24, name, detail, sizeof(detail)) == 0);

    // Out of place: both edges must kill w8.
    //   neg w8, w1 ; cbz w8, L ; mov w8, #1 ; L: mov w8, #2 ; ret
    neg_(&code[0], 0, 0, 8, 1);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    movz_w(&code[8], 8, 1);
    movz_w(&code[12], 8, 2);
    ret_(&code[16]);
    detail[0] = '\0';
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 1);
    assert(strcmp(detail, "-> cbz w1, 0xc (drop neg w8, w1)") == 0);
    // The CBNZ twin of the same fragment.
    cbz_cbnz(&code[4], 0, 1, 8, 2);
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 1);
    // A read at the target, or on the fall-through, refuses it.
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    write_le32(&code[12], add_w0_w8_1);
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 0);
    movz_w(&code[12], 8, 2);
    write_le32(&code[8], add_w0_w8_1);
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 0);

    // X form, in place.
    neg_(&code[0], 1, 0, 3, 3);
    cbz_cbnz(&code[4], 1, 0, 3, 2);
    movz_x(&code[8], 3, 1, 0);
    ret_(&code[12]);
    detail[0] = '\0';
    assert(run_named_buffer_check(code, 16, name, detail, sizeof(detail)) == 1);
    assert(strcmp(detail, "-> cbz x3, 0xc (drop neg x3, x3)") == 0);

    // Negatives on the shape: a width mismatch, NEGS, a shifted
    // source, a ZR source, and a gap.
    neg_(&code[0], 0, 0, 8, 8);
    cbz_cbnz(&code[4], 1, 0, 8, 2);
    movz_w(&code[8], 8, 1);
    ret_(&code[12]);
    assert(run_named_buffer_check(code, 16, name, detail, sizeof(detail)) == 0);
    neg_(&code[0], 0, 1, 8, 8);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    assert(run_named_buffer_check(code, 16, name, detail, sizeof(detail)) == 0);
    write_le32(&code[0], 0x4B0107E8u);          // neg w8, w1, lsl #1
    assert(run_named_buffer_check(code, 16, name, detail, sizeof(detail)) == 0);
    neg_(&code[0], 0, 0, 8, 31);
    assert(run_named_buffer_check(code, 16, name, detail, sizeof(detail)) == 0);
    neg_(&code[0], 0, 0, 8, 8);
    write_le32(&code[4], 0xD503201Fu);          // nop
    cbz_cbnz(&code[8], 0, 0, 8, 2);
    movz_w(&code[12], 8, 1);
    ret_(&code[16]);
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 0);

    // A branch onto the CBZ: on that path w8 holds something else, so
    // the central side-entry gate suppresses the fold.
    //   cbz w0, M ; neg w8, w8 ; M: cbz w8, L ; mov w8, #1 ; L: ret
    cbz_cbnz(&code[0], 0, 0, 0, 2);
    neg_(&code[4], 0, 0, 8, 8);
    cbz_cbnz(&code[8], 0, 0, 8, 2);
    movz_w(&code[12], 8, 1);
    ret_(&code[16]);
    assert(run_named_buffer_check(code, 20, name, detail, sizeof(detail)) == 0);
}

static void test_cset_fold(void)
{
    uint8_t code[16];

    // -- Positive branch folds: the canonical skip-one shape; the
    //    branch target is the mov that kills the flag temp, so both
    //    edges provably kill it. --

    // cset w8, eq ; cbnz w8, +8 ; add ; mov w8, #0 -> b.eq.
    cset_(&code[0], 0, 8, 0);
    cbz_cbnz(&code[4], 0, 1, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // The same diamond as the single-bit fold's: the taken edge is
    // proven by following the branches, not by containment.
    {
        const char *del = "CSET + CBZ/CBNZ foldable into B.cond";
        uint8_t d[24];
        cset_(&d[0], 0, 1, 0);
        cbz_cbnz(&d[4], 0, 1, 1, 3);
        add_x(&d[8], 0, 2, 3);
        b_(&d[12], 8);
        add_x(&d[16], 0, 4, 5);
        movz_w(&d[20], 1, 0);
        assert(run_named_buffer_check(d, 24, del, NULL, 0) == 1);
        add_w(&d[20], 2, 1, 3);             // the join reads the temp
        assert(run_named_buffer_check(d, 24, del, NULL, 0) == 0);
    }

    // CBZ inverts the condition: cset w8, lt ; cbz w8 -> b.ge.
    cset_(&code[0], 0, 8, 11);
    cbz_cbnz(&code[4], 0, 0, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // X-form cset + X-form cbnz.
    cset_(&code[0], 1, 8, 8);
    cbz_cbnz(&code[4], 1, 1, 8, 2);
    add_x(&code[8], 1, 2, 3);
    movz_x(&code[12], 8, 0, 0);
    assert(run_helper_check(code, 16) == 1);

    // Width crossing folds both ways: the temp is 0/1 zero-extended
    // across the full X register.
    cset_(&code[0], 0, 8, 0);
    cbz_cbnz(&code[4], 1, 0, 8, 2);      // W cset, X cbz
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    cset_(&code[0], 1, 8, 0);
    cbz_cbnz(&code[4], 0, 1, 8, 2);      // X cset, W cbnz
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // Branch-to-next: target == fall-through == the kill. The
    // degenerate branch also draws the branch-to-next deletion
    // finding -- the better suggestion for this shape.
    cset_(&code[0], 0, 8, 0);
    cbz_cbnz(&code[4], 0, 1, 8, 1);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 2);

    // -- Positive EOR #1 / NEG folds. --

    // In-place inversion: cset w8, eq ; eor w8, w8, #1 -> cset w8, ne.
    // The consumer overwrites the temp, so it emits immediately.
    cset_(&code[0], 0, 8, 0);
    eor_imm(&code[4], 0, 8, 8, 0, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // A different destination defers until the temp dies.
    cset_(&code[0], 0, 8, 2);
    eor_imm(&code[4], 0, 9, 8, 0, 0, 0);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // X-form EOR #1 (N=1).
    cset_(&code[0], 1, 8, 0);
    eor_imm(&code[4], 1, 8, 8, 1, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // NEG in place: cset w8, mi ; neg w8, w8 -> csetm w8, mi.
    cset_(&code[0], 0, 8, 4);
    neg_(&code[4], 0, 0, 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // NEG to a different register, temp killed after.
    cset_(&code[0], 0, 8, 12);
    neg_(&code[4], 0, 0, 9, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // Width-crossing NEG: an X negation of the W cset temp.
    cset_(&code[0], 0, 8, 0);
    neg_(&code[4], 1, 0, 9, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Downgrade: the temp is read again before dying, so the CSET
    //    must stay -- the branch alone rebinds to B.cond. --

    cset_(&code[0], 0, 8, 0);
    cbz_cbnz(&code[4], 0, 1, 8, 2);
    add_w(&code[8], 1, 8, 2);            // reads w8
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // The EOR consumer downgrades the same way: with the temp read
    // again, the pair keeps both instructions and the EOR becomes an
    // independent inverted CSET off the still-valid flags.
    cset_(&code[0], 0, 8, 0);
    eor_imm(&code[4], 0, 9, 8, 0, 0, 0);
    add_w(&code[8], 1, 8, 2);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // Same for NEG: a live temp yields the CSETM downgrade.
    cset_(&code[0], 0, 8, 12);
    neg_(&code[4], 0, 0, 9, 8);
    add_w(&code[8], 1, 8, 2);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // The EOR downgrade survives end-of-region flush too: it was
    // complete at the consumer.
    cset_(&code[0], 0, 8, 0);
    eor_imm(&code[4], 0, 9, 8, 0, 0, 0);
    add_x(&code[8], 1, 2, 3);
    assert(run_helper_check(code, 12) == 1);

    // -- Downgrade: branch target beyond the kill -- the taken edge is
    //    unproven, so only the branch rebinds. --

    cset_(&code[0], 0, 8, 0);
    cbz_cbnz(&code[4], 0, 0, 8, 4);      // target +16, kill at +8
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // -- Downgrade: backward target -- containment can never hold;
    //    the branch-only rebind emits at the consumer. --

    movz_w(&code[0], 5, 1);
    cset_(&code[4], 0, 8, 0);
    cbz_cbnz(&code[8], 0, 0, 8, -2);     // target offset 0
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // -- Downgrade: a control transfer inside the span leaves the
    //    deleting proof unprovable. --

    cset_(&code[0], 0, 8, 0);
    cbz_cbnz(&code[4], 0, 1, 8, 3);
    ret_(&code[8]);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // -- TBZ/TBNZ #0 of the temp folds like CBZ/CBNZ: bit 0 of a 0/1
    //    value is its truth value. Deleting grade with a contained
    //    kill; downgrade when the temp is read again. --

    cset_(&code[0], 0, 8, 5);
    tbz_tbnz(&code[4], 0, true, 0, 2, 8);    // tbnz w8, #0, +8
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    cset_(&code[0], 0, 8, 5);
    tbz_tbnz(&code[4], 0, false, 0, 2, 8);   // tbz w8, #0, +8
    add_w(&code[8], 1, 8, 2);                // reads w8 -> downgrade
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 1);

    // A bit other than 0 tests a constant-zero bit of the temp -- not
    // this fold.
    cset_(&code[0], 0, 8, 5);
    tbz_tbnz(&code[4], 0, true, 3, 2, 8);    // tbnz w8, #3
    add_x(&code[8], 1, 2, 3);
    movz_w(&code[12], 8, 0);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_helper_check(code, 16) == 0););

    // TBZ of a different register is not a consumer.
    cset_(&code[0], 0, 8, 5);
    tbz_tbnz(&code[4], 0, true, 0, 2, 5);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: the branch tests a different register. --

    cset_(&code[0], 0, 8, 0);
    cbz_cbnz(&code[4], 0, 1, 5, 2);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: an EOR immediate other than 1 is not an inversion. --

    cset_(&code[0], 0, 8, 0);
    eor_imm(&code[4], 0, 8, 8, 0, 31, 0);   // eor w8, w8, #2
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: flag-setting NEGS has no CSETM equivalent. --

    cset_(&code[0], 0, 8, 0);
    neg_(&code[4], 0, 1, 9, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: raw CSINC condition AL is a constant 0, not a
    //    conditional (cond = 15 here encodes raw field 14 = AL). --

    cset_(&code[0], 0, 8, 15);
    cbz_cbnz(&code[4], 0, 1, 8, 2);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: intervening instruction breaks adjacency. --

    cset_(&code[0], 0, 8, 0);
    add_x(&code[4], 1, 2, 3);
    cbz_cbnz(&code[8], 0, 1, 8, 2);
    movz_w(&code[12], 8, 0);
    assert(run_helper_check(code, 16) == 0);

    // -- Downgrade at flush: no kill before end-of-region leaves the
    //    deleting grade unproven, but the branch-only rebind was
    //    complete at the consumer and survives the flush. --

    cset_(&code[0], 0, 8, 0);
    cbz_cbnz(&code[4], 0, 1, 8, 2);
    add_x(&code[8], 1, 2, 3);
    assert(run_helper_check(code, 12) == 1);
}

static void test_cset_recompare(void)
{
    uint8_t code[20];

    // -- Positive: the materialized-condition select shape. The
    //    trailing CMP overwrites NZCV, proving the re-tested flags
    //    die unread after the verified consumer. --

    // cset w8, lt ; cmp w8, #0 ; csel w0, w1, w2, eq ; cmp w3, w4
    // -> drop the zero-test, csel ..., ge.
    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 8, 0);
    csel_w(&code[8], 0, 1, 2, 0);
    cmp_w_reg(&code[12], 3, 4);
    assert(run_helper_check(code, 16) == 1);

    // NE consumer keeps the original condition.
    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 8, 0);
    csel_w(&code[8], 0, 1, 2, 1);
    cmp_w_reg(&code[12], 3, 4);
    assert(run_helper_check(code, 16) == 1);

    // A safe terminator (RET) also proves the flags dead.
    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 8, 0);
    csel_w(&code[8], 0, 1, 2, 0);
    ret_(&code[12]);
    assert(run_helper_check(code, 16) == 1);

    // An X-width zero-test observes the whole zero-extended temp.
    cset_(&code[0], 0, 8, 11);
    cmp_x_imm(&code[4], 8, 0);
    csel_w(&code[8], 0, 1, 2, 0);
    cmp_w_reg(&code[12], 3, 4);
    assert(run_helper_check(code, 16) == 1);

    // TST Rn, Rn zero-test form.
    cset_(&code[0], 0, 8, 11);
    write_le32(&code[4],
        0x6A00001Fu | (8u << 16) | (8u << 5));   // tst w8, w8
    csel_w(&code[8], 0, 1, 2, 0);
    cmp_w_reg(&code[12], 3, 4);
    assert(run_helper_check(code, 16) == 1);

    // CSINC-family alias consumer: cset w9, eq re-materializes the
    // negation -- still an EQ consumer of the re-tested flags.
    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 8, 0);
    cset_(&code[8], 0, 9, 0);              // csinc w9, wzr, wzr, ne
    cmp_w_reg(&code[12], 3, 4);
    assert(run_helper_check(code, 16) == 1);

    // -- Negative: a consumer condition other than EQ/NE reads the
    //    zero-test's manufactured N/C/V bits. --

    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 8, 0);
    csel_w(&code[8], 0, 1, 2, 11);         // lt
    cmp_w_reg(&code[12], 3, 4);
    // (w8 is 0 or 1, so LT never holds: the decided-select fold's;
    // not counted here.)
    DECIDED_SELECTS_UNCOUNTED(assert(run_helper_check(code, 16) == 0););

    // -- Negative: a further flag reader after the consumer. --

    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 8, 0);
    csel_w(&code[8], 0, 1, 2, 0);
    csel_w(&code[12], 5, 6, 7, 0);         // reads the flags again
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: the zero-test reads a different register. --

    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 9, 0);
    csel_w(&code[8], 0, 1, 2, 0);
    cmp_w_reg(&code[12], 3, 4);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: an instruction between the zero-test and the
    //    consumer breaks adjacency. --

    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 8, 0);
    add_x(&code[8], 1, 2, 3);
    csel_w(&code[12], 0, 1, 2, 0);
    cmp_w_reg(&code[16], 3, 4);
    assert(run_helper_check(code, 20) == 0);

    // -- Negative: no proof the flags die (end of region with the
    //    scan unresolved). --

    cset_(&code[0], 0, 8, 11);
    cmp_w_imm(&code[4], 8, 0);
    csel_w(&code[8], 0, 1, 2, 0);
    add_x(&code[12], 1, 2, 3);
    assert(run_helper_check(code, 16) == 0);

    // -- Positive: the zero-test may trail the CSET by instructions
    //    that neither write the flags nor overwrite the temp. --

    cset_(&code[0], 0, 8, 11);
    add_x(&code[4], 1, 2, 3);
    cmp_w_imm(&code[8], 8, 0);
    csel_w(&code[12], 0, 1, 2, 0);
    ret_(&code[16]);
    assert(run_helper_check(code, 20) == 1);

    // -- Negative: a flag write in the gap invalidates the original
    //    comparison. --

    cset_(&code[0], 0, 8, 11);
    cmp_w_reg(&code[4], 5, 6);
    cmp_w_imm(&code[8], 8, 0);
    csel_w(&code[12], 0, 1, 2, 0);
    ret_(&code[16]);
    // The gap's own compare is itself dead here -- check_dead_compare
    // reports it -- so count only the check under test.
    assert(run_named_check(code, 20,
        "CMP #0 of a live CSET is redundant") == 0);

    // -- Negative: the temp is overwritten in the gap. --

    cset_(&code[0], 0, 8, 11);
    movz_w(&code[4], 8, 7);
    cmp_w_imm(&code[8], 8, 0);
    csel_w(&code[12], 0, 1, 2, 0);
    ret_(&code[16]);
    DECIDED_SELECTS_UNCOUNTED(DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 20) == 0);););

    // -- Negative: a read-modify-write of the temp in the gap (the
    //    boolean-XOR shape Rust's median3 emits) leaves the zero-test
    //    observing the EOR's result, not the CSET's. --

    cset_(&code[0], 0, 8, 11);
    write_le32(&code[4],
        0x4A000000u | (8u << 16) | (13u << 5) | 8u);   // eor w8, w13, w8
    cmp_w_imm(&code[8], 8, 0);
    csel_w(&code[12], 0, 1, 2, 1);
    ret_(&code[16]);
    assert(run_helper_check(code, 20) == 0);

    // -- Negative: a CSEL merging over the temp (the three-way-
    //    compare materialization) rewrites it too, though it reads
    //    only the still-live flags. --

    cset_(&code[0], 0, 8, 4);
    csel_w(&code[4], 8, 9, 8, 0);          // csel w8, w9, w8, eq
    cmp_w_imm(&code[8], 8, 0);
    csel_w(&code[12], 0, 1, 2, 1);
    ret_(&code[16]);
    assert(run_helper_check(code, 20) == 0);

    // -- Positive: a gap instruction that merely reads the temp
    //    leaves it intact. --

    cset_(&code[0], 0, 8, 11);
    add_x(&code[4], 1, 8, 3);              // reads x8, writes x1
    cmp_w_imm(&code[8], 8, 0);
    csel_w(&code[12], 0, 1, 2, 0);
    ret_(&code[16]);
    assert(run_helper_check(code, 20) == 1);
}

static void test_cmp_cset_sign(void)
{
    uint8_t code[16];

    // -- Positive: cmp x1, #0 ; cset x0, lt -> lsr x0, x1, #63 once
    //    the trailing compare overwrites NZCV. --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 11);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Positive: W form -> lsr w0, w1, #31. --

    cmp_w_imm(&code[0], 1, 0);
    cset_(&code[4], 0, 0, 11);
    cmp_w_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Positive: MI is the same sign bit (V = 0 after a zero
    //    compare). --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 4);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Positive: CSETM materializes the mask -> asr x0, x1, #63. --

    cmp_x_imm(&code[0], 1, 0);
    csetm_(&code[4], 1, 0, 11);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Positive: W CSETM of MI -> asr w3, w2, #31. --

    cmp_w_imm(&code[0], 2, 0);
    csetm_(&code[4], 0, 3, 4);
    cmp_w_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Positive: in-place destination (LSR reads Rn before writing
    //    it). --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 1, 11);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Positive: RET commits -- the function ends, NZCV is dead. --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 11);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 1);

    // -- Negative: GE is the complement; lsr + eor #1 is 2-for-2 and
    //    deliberately unflagged. --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 10);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: EQ reads Z, not the sign. --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 0);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: a nonzero compare immediate is not the sign
    //    test. --

    cmp_x_imm(&code[0], 1, 1);
    cset_(&code[4], 1, 0, 11);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: width mismatch (W compare, X CSET) -- gated with
    //    the unsound CSETM twin. --

    cmp_w_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 11);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: a later flag reader keeps the compare alive. --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 11);
    b_cond(&code[8], 11, 8);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: no NZCV overwrite before end-of-region -- the
    //    pending is discarded at flush. --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 11);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: intervening instruction breaks adjacency. --

    cmp_x_imm(&code[0], 1, 0);
    add_x(&code[4], 5, 6, 7);
    cset_(&code[8], 1, 0, 11);
    cmp_x_imm(&code[12], 9, 0);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: Rn = 31 compares SP, which the shift cannot
    //    name. --

    cmp_x_imm(&code[0], 31, 0);
    cset_(&code[4], 1, 0, 11);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: a ZR destination discards the result -- dead code,
    //    not this fold. --

    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 31, 11);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Division of labor: CMP #0 + CNEG is check_cssc_abs's shape
    //    (and only under -m cssc) -- silent here. --

    cmp_x_imm(&code[0], 1, 0);
    csneg_raw(&code[4], 1, 0, 1, 1, 5);
    cmp_x_imm(&code[8], 9, 0);
    assert(run_helper_check(code, 12) == 0);
}

static void test_tst_cset(void)
{
    uint8_t code[16];

    // -- Positive: tst w0, #0x10 ; cset w8, ne -> ubfx w8, w0, #4,
    //    #1. The TST's flags die at the RET (safe terminator), so the
    //    deferred finding emits.
    tst_w_bit(&code[0], 0, 4);
    cset_(&code[4], 0, 8, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 1);

    // A flag overwrite works as the stopper too.
    tst_w_bit(&code[0], 0, 4);
    cset_(&code[4], 0, 8, 1);
    cmp_w_imm(&code[8], 1, 7);
    assert(run_helper_check(code, 12) == 1);

    // X-form high bit -> ubfx x8, x0, #40, #1.
    tst_x_bit(&code[0], 0, 40);
    cset_(&code[4], 1, 8, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 1);

    // W-form CSET after an X TST of a high bit: the 0/1 result
    // zero-extends identically, so the extract renders X-form.
    tst_x_bit(&code[0], 0, 40);
    cset_(&code[4], 0, 8, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 1);

    // MI is NE's synonym when the isolated bit is the sign bit.
    tst_w_bit(&code[0], 0, 31);
    cset_(&code[4], 0, 8, 4);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 1);

    // CSETM -> sbfx w8, w0, #4, #1.
    tst_w_bit(&code[0], 0, 4);
    csetm_(&code[4], 0, 8, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 1);

    // X-form CSETM after a W TST: bit 4 of Xn and Wn are the same
    // bit, and the all-ones replicates at the CSETM's width.
    tst_w_bit(&code[0], 0, 4);
    csetm_(&code[4], 1, 8, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 1);

    // In-place: the extract may overwrite its own source.
    tst_w_bit(&code[0], 5, 4);
    cset_(&code[4], 0, 5, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 1);

    // -- Negative: EQ needs an inverted extract -- no single
    //    instruction. --

    tst_w_bit(&code[0], 0, 4);
    cset_(&code[4], 0, 8, 0);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: MI of a non-sign bit is constant-false. --

    tst_w_bit(&code[0], 0, 4);
    cset_(&code[4], 0, 8, 4);
    ret_(&code[8]);
    DECIDED_SELECTS_UNCOUNTED(assert(run_helper_check(code, 12) == 0););

    // -- Negative: a W-form CSETM cannot replicate a high bit. --

    tst_x_bit(&code[0], 0, 40);
    csetm_(&code[4], 0, 8, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: the flags are read again before dying -- the TST
    //    must stay. --

    tst_w_bit(&code[0], 0, 4);
    cset_(&code[4], 0, 8, 1);
    b_cond(&code[8], 0, 8);          // b.eq reads Z
    ret_(&code[12]);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: a multi-bit mask is not a single-bit test. --

    tst_w_run(&code[0], 0, 1);       // tst w0, #0x3
    cset_(&code[4], 0, 8, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: intervening instruction breaks adjacency. --

    tst_w_bit(&code[0], 0, 4);
    add_x(&code[4], 1, 2, 3);
    cset_(&code[8], 0, 8, 1);
    ret_(&code[12]);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: no stopper before end-of-region -- the pending is
    //    discarded at flush. --

    tst_w_bit(&code[0], 0, 4);
    cset_(&code[4], 0, 8, 1);
    assert(run_helper_check(code, 8) == 0);
}

// UBFX Wd, Wn, #lsb, #w = UBFM Wd, Wn, #lsb, #(lsb+w-1) (sf=0, N=0).
static void ubfx_w(uint8_t out[4], unsigned rd, unsigned rn,
                   unsigned lsb, unsigned w)
{
    uint32_t op = 0x53000000u
        | ((lsb & 0x3Fu) << 16)
        | (((lsb + w - 1u) & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// UBFX Xd, Xn, #lsb, #w = UBFM Xd, Xn, #lsb, #(lsb+w-1) (sf=1, N=1).
static void ubfx_x(uint8_t out[4], unsigned rd, unsigned rn,
                   unsigned lsb, unsigned w)
{
    uint32_t op = 0xD3400000u
        | ((lsb & 0x3Fu) << 16)
        | (((lsb + w - 1u) & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// SBFX Wd, Wn, #lsb, #w = SBFM Wd, Wn, #lsb, #(lsb+w-1) (sf=0, N=0).
static void sbfx_w(uint8_t out[4], unsigned rd, unsigned rn,
                   unsigned lsb, unsigned w)
{
    uint32_t op = 0x13000000u
        | ((lsb & 0x3Fu) << 16)
        | (((lsb + w - 1u) & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// SBFIZ Wd, Wn, #lsb, #w = SBFM Wd, Wn, #((32-lsb) mod 32), #(w-1)
// (sf=0, N=0).
static void sbfiz_w(uint8_t out[4], unsigned rd, unsigned rn,
                    unsigned lsb, unsigned w)
{
    uint32_t op = 0x13000000u
        | ((((32u - lsb) % 32u) & 0x3Fu) << 16)
        | (((w - 1u) & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// ORR Wd, Wn, #imm where imm = (1<<w) - 1 (sf=0, opc=01, N=0, immr=0,
// imms=w-1) -- a logical-immediate op that is NOT value-bounded by its
// mask (it propagates Rn's high bits).
static void orr_w_lowmask(uint8_t out[4], unsigned rd, unsigned rn,
                          unsigned w)
{
    uint32_t op = 0x32000000u
        | (((w - 1u) & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// Defined after this test; declared here for use in it.
static void and_w_lowmask(uint8_t out[4], unsigned rd, unsigned rn,
                          unsigned w);
static void and_x_lowmask(uint8_t out[4], unsigned rd, unsigned rn,
                          unsigned w);

static void test_redundant_zext(void)
{
    const char *zext_name = "redundant zero-extension after zeroing op";
    uint8_t code[16];

    // -- Positive: W-form producer immediately followed by UXTW/AND. --

    // add w0, w1, w2 ; uxtw x0, w0 -- shifted-register ADD W.
    add_w(&code[0], 0, 1, 2);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // add w0, w1, w2 ; and x0, x0, #0xffffffff.
    add_w(&code[0], 0, 1, 2);
    and_x_ff32(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // movz w0, #0x1234 ; uxtw x0, w0 -- move-wide producer.
    movz_w(&code[0], 0, 0x1234);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl w0, w1, #3 ; uxtw x0, w0 -- bitfield (UBFM) producer.
    lsl_w(&code[0], 0, 1, 3);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // csel w0, w1, w2, eq ; uxtw x0, w0 -- conditional select producer.
    csel_w(&code[0], 0, 1, 2, 0);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // subs w0, w1, #1 ; uxtw x0, w0 -- add/sub imm with real Rd.
    subs_w_imm(&code[0], 0, 1, 1);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: producer is X-form -- bits 63..32 not pre-zeroed.

    add_x(&code[0], 0, 1, 2);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: consumer's Rn doesn't match producer's Rd. --
    //
    // Asserted by name: with the registers distinct the consumer is no
    // longer in place, so check_and_lo32_mov reports it as a plain
    // low-32 zero-extension. That is a different, correct finding --
    // the point here is that THIS check stays silent.

    add_w(&code[0], 0, 1, 2);
    uxtw(&code[4], 0, 5);
    assert(run_named_check(code, 8, zext_name) == 0);

    // -- Negative: consumer's Rd doesn't match producer's Rd. --

    add_w(&code[0], 0, 1, 2);
    uxtw(&code[4], 5, 0);
    assert(run_named_check(code, 8, zext_name) == 0);

    // -- A gap that leaves the register alone keeps the fact. --

    // add w0, w1, w2 ; movz w5, #1 ; uxtw x0, w0 -- the MOVZ writes
    // another register, so the UXTW is a no-op exactly as it would be
    // adjacent. (Until the per-register facts this asserted 0: strict
    // adjacency expired the producer.)
    add_w(&code[0], 0, 1, 2);
    movz_w(&code[4], 5, 1);
    uxtw(&code[8], 0, 0);
    assert(run_named_check(code, 12, zext_name) == 1);

    // ldrb w0, [x1] ; add x5, x6, x7 ; cmp w0, #1 ; and w0, w0, #0xff
    // -- an X-form write elsewhere and a compare that reads w0 (which
    // Capstone flags as a write of its first source) both keep it.
    ldrb_w(&code[0], 0, 1, 0);
    write_le32(&code[4], 0x8B0700C5u);      // add x5, x6, x7
    write_le32(&code[8], 0x7100041Fu);      // cmp w0, #1
    and_w_ff(&code[12], 0, 0);
    assert(run_named_check(code, 16, zext_name) == 1);

    // ldrb w0, [x1], #1 ; uxtb w0, w0 -- a writeback load's base is
    // advanced, its destination still zero-extended (P = 8).
    write_le32(&code[0], 0x38401420u);      // ldrb w0, [x1], #1
    uxtb_w(&code[4], 0, 0);
    assert(run_named_check(code, 8, zext_name) == 1);

    // ldrb w0, [x1] ; mov w0, w0 ; uxtb w0, w0 -- the MOV changes
    // nothing, so the fact is still the LDRB's (P = 8) and the UXTB is
    // a second no-op against it. Strict adjacency took the MOV as the
    // UXTB's producer (P = 32 > 8) and reported one.
    ldrb_w(&code[0], 0, 1, 0);
    mov_w_reg(&code[4], 0, 0);
    uxtb_w(&code[8], 0, 0);
    assert(run_named_check(code, 12, zext_name) == 2);

    // -- A write to the register in the gap ends the fact. --

    // ldrb w0, [x1] ; add x0, x0, #1 ; uxtb w0, w0 -- an X-form write.
    ldrb_w(&code[0], 0, 1, 0);
    write_le32(&code[4], 0x91000400u);      // add x0, x0, #1
    uxtb_w(&code[8], 0, 0);
    assert(run_named_check(code, 12, zext_name) == 0);

    // ldrb w0, [x1] ; movk x0, #1, lsl #48 ; mov w0, w0 -- a
    // read-modify-write sets bits above 32.
    ldrb_w(&code[0], 0, 1, 0);
    write_le32(&code[4], 0xF2E00020u);      // movk x0, #1, lsl #48
    mov_w_reg(&code[8], 0, 0);
    assert(run_named_check(code, 12, zext_name) == 0);

    // ldrb w1, [x2] ; ldr x3, [x1], #8 ; uxtb w1, w1 -- a writeback
    // base, which Capstone 5 flags only as read.
    ldrb_w(&code[0], 1, 2, 0);
    write_le32(&code[4], 0xF8408423u);      // ldr x3, [x1], #8
    uxtb_w(&code[8], 1, 1);
    assert(run_named_check(code, 12, zext_name) == 0);

    // add w0, w1, w2 ; ldadd x3, x0, [x4] ; mov w0, w0 -- an atomic's
    // loaded register, which Capstone 5 leaves without access flags.
    add_w(&code[0], 0, 1, 2);
    write_le32(&code[4], 0xF8230080u);      // ldadd x3, x0, [x4]
    mov_w_reg(&code[8], 0, 0);
    assert(run_named_check(code, 12, zext_name) == 0);

    // -- Calls, transfers and exceptions end every fact. --

    // add w0, w1, w2 ; bl #8 ; mov w0, w0 -- the callee may write w0.
    add_w(&code[0], 0, 1, 2);
    write_le32(&code[4], 0x94000002u);      // bl #8
    mov_w_reg(&code[8], 0, 0);
    assert(run_named_check(code, 12, zext_name) == 0);

    // add w0, w1, w2 ; b #8 ; mov w0, w0 -- reachable only as a target.
    add_w(&code[0], 0, 1, 2);
    write_le32(&code[4], 0x14000002u);      // b #8
    mov_w_reg(&code[8], 0, 0);
    assert(run_named_check(code, 12, zext_name) == 0);

    // add w0, w1, w2 ; svc #0 ; mov w0, w0.
    add_w(&code[0], 0, 1, 2);
    write_le32(&code[4], 0xD4000001u);      // svc #0
    mov_w_reg(&code[8], 0, 0);
    assert(run_named_check(code, 12, zext_name) == 0);

    // -- Side entries. A conditional branch in the gap keeps the fact
    //    on the fall-through; a branch landing in the gap or on the
    //    consumer ends it. --

    // add w0, w1, w2 ; cbz x9, #8 ; mov w0, w0 ; ret -- the CBZ
    // jumps past the consumer, to the RET.
    add_w(&code[0], 0, 1, 2);
    write_le32(&code[4], 0xB4000049u);      // cbz x9, #8
    mov_w_reg(&code[8], 0, 0);
    write_le32(&code[12], 0xD65F03C0u);     // ret
    assert(run_buffer_check(code, 16) == 1);

    // add w0, w1, w2 ; movz w5, #1 ; mov w0, w0 ; cbnz x9, #-4 -- the
    // loop branch lands on the consumer, reaching it without the ADD.
    add_w(&code[0], 0, 1, 2);
    movz_w(&code[4], 5, 1);
    mov_w_reg(&code[8], 0, 0);
    write_le32(&code[12], 0xB5FFFFE9u);     // cbnz x9, #-4
    assert(run_buffer_check(code, 16) == 0);

    // add w0, w1, w2 ; movz w5, #1 ; mov w0, w0 ; cbnz x9, #-8 -- it
    // lands in the gap instead.
    add_w(&code[0], 0, 1, 2);
    movz_w(&code[4], 5, 1);
    mov_w_reg(&code[8], 0, 0);
    write_le32(&code[12], 0xB5FFFFC9u);     // cbnz x9, #-8
    assert(run_buffer_check(code, 16) == 0);

    // -- Negative: lone UXTW with no preceding W-form producer.

    uxtw(&code[0], 0, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: UXTH (different alias of UBFM, not zero-extend-32). --

    add_w(&code[0], 0, 1, 2);
    uxth_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: producer with Rd=31 (WZR -- result is discarded). --

    // adds wzr, w1, w2 (flag-only); should not open wzx.
    adds_w(&code[0], 31, 1, 2);
    uxtw(&code[4], 31, 31);
    assert(run_helper_check(code, 8) == 0);

    // -- Interaction: LSL+ADD fold AND redundant uxtw -- two findings. --

    // lsl w0, w1, #3 ; add w0, w2, w0 ; uxtw x0, w0.
    lsl_w(&code[0], 0, 1, 3);
    add_w(&code[4], 0, 2, 0);
    uxtw(&code[8], 0, 0);
    assert(run_helper_check(code, 12) == 2);

    // -- Load producers: P depends on access width. --

    // ldr w0, [x1] ; uxtw x0, w0 -- LDR W (P=32) + UXTW (C=32).
    ldr_w(&code[0], 0, 1, 0);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrh w0, [x1] ; uxth w0, w0 -- LDRH (P=16) + UXTH W (C=16).
    ldrh_w(&code[0], 0, 1, 0);
    uxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrh w0, [x1] ; uxtw x0, w0 -- LDRH (P=16) + UXTW (C=32), still redundant.
    ldrh_w(&code[0], 0, 1, 0);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrh w0, [x1] ; uxth x0, w0 -- LDRH + UXTH X form (C=16).
    ldrh_w(&code[0], 0, 1, 0);
    uxth_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrb w0, [x1] ; uxtb w0, w0 -- LDRB (P=8) + UXTB (C=8).
    ldrb_w(&code[0], 0, 1, 0);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrb w0, [x1] ; uxth w0, w0 -- LDRB (P=8) + UXTH (C=16), still redundant.
    ldrb_w(&code[0], 0, 1, 0);
    uxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrb w0, [x1] ; and w0, w0, #0xff -- LDRB (P=8) + AND W #0xFF (C=8).
    ldrb_w(&code[0], 0, 1, 0);
    and_w_ff(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // The atomics and the load-acquire/exclusive forms zero-extend by
    // access size as well. ldaddb w0, w1, [x2] ; and w1, w1, #0xff --
    // the old byte comes back in w1 (JavaScriptCore's atomic byte load
    // is `mov w0, #0 ; ldaddalb w0, w0, [x8] ; and w0, w0, #0xff`).
    write_le32(&code[0], 0x38200041u);      // ldaddb w0, w1, [x2]
    and_w_ff(&code[4], 1, 1);
    assert(run_named_check(code, 8, zext_name) == 1);

    // ldaddalb w0, w1, [x2] ; and w1, w1, #0xff -- the acquire-release
    // form, whose encoding the LDRSB W mask also matches (P = 32 > 8,
    // no finding) unless the atomics are decoded first.
    write_le32(&code[0], 0x38E00041u);      // ldaddalb w0, w1, [x2]
    and_w_ff(&code[4], 1, 1);
    assert(run_named_check(code, 8, zext_name) == 1);

    // ldsmaxh w0, w1, [x2] ; uxth w1, w1 -- the signed min/max return
    // the old value zero-extended too.
    write_le32(&code[0], 0x78204041u);      // ldsmaxh w0, w1, [x2]
    uxth_w(&code[4], 1, 1);
    assert(run_named_check(code, 8, zext_name) == 1);

    // ldarb w0, [x1] ; uxtb w0, w0.
    write_le32(&code[0], 0x08DFFC20u);      // ldarb w0, [x1]
    uxtb_w(&code[4], 0, 0);
    assert(run_named_check(code, 8, zext_name) == 1);

    // ldxr w4, [x5] ; mov w4, w4.
    write_le32(&code[0], 0x885F7CA4u);      // ldxr w4, [x5]
    mov_w_reg(&code[4], 4, 4);
    assert(run_named_check(code, 8, zext_name) == 1);

    // ldaxrh w2, [x3] ; uxtb w2, w2 -- P = 16 > C = 8. NOT redundant.
    write_le32(&code[0], 0x485FFC62u);      // ldaxrh w2, [x3]
    uxtb_w(&code[4], 2, 2);
    assert(run_named_check(code, 8, zext_name) == 0);

    // ldadd x0, x1, [x2] ; mov w1, w1 -- the X form bounds nothing.
    write_le32(&code[0], 0xF8200041u);      // ldadd x0, x1, [x2]
    mov_w_reg(&code[4], 1, 1);
    assert(run_named_check(code, 8, zext_name) == 0);

    // casb w0, w1, [x2] ; uxtb w0, w0 -- CAS returns the old value in
    // Rs, which the producer table does not model. Not flagged.
    write_le32(&code[0], 0x08A07C41u);      // casb w0, w1, [x2]
    uxtb_w(&code[4], 0, 0);
    assert(run_named_check(code, 8, zext_name) == 0);

    // ldrh w0, [x1] ; and w0, w0, #0xffff -- LDRH (P=16) + AND W #0xFFFF (C=16).
    ldrh_w(&code[0], 0, 1, 0);
    and_w_ffff(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrb w0, [x1] ; and w0, w0, #0xffff -- LDRB (P=8) + AND W #0xFFFF (C=16);
    //                                        still redundant (P <= C).
    ldrb_w(&code[0], 0, 1, 0);
    and_w_ffff(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // Boundary: decode_and_imm_lowmask accepts imms in [0, datasize-2]
    // (rejecting imms == datasize-1 because that is the all-ones case,
    // not a valid bitmask immediate). The largest accepted width is
    // datasize-1: 31 for W-form, 63 for X-form.

    // ldrb w0, [x1] ; and w0, w0, #0x7FFFFFFF -- W-form AND at max
    // accepted width (C=31, imms=30). Producer LDRB has P=8 <= 31,
    // redundant. (and_w_lowmask is defined later in the file; inline
    // the encoding here.)
    ldrb_w(&code[0], 0, 1, 0);
    write_le32(&code[4],
        0x12000000u | (30u << 10) | (0u << 5) | 0u);
    assert(run_helper_check(code, 8) == 1);

    // add w0, w1, w2 ; and x0, x0, #0x7FFFFFFFFFFFFFFF -- X-form AND at
    // max accepted width (C=63, imms=62). Producer W-form ADD zeros
    // bits 63..32 (P=32 <= 63), so the AND clears only bit 63, which
    // is already zero. Redundant.
    add_w(&code[0], 0, 1, 2);
    write_le32(&code[4],
        0x92400000u | (62u << 10) | (0u << 5) | 0u);
    assert(run_helper_check(code, 8) == 1);

    // ldrh w0, [x1] ; and w0, w0, #0xff -- LDRH (P=16) > AND W #0xFF (C=8);
    //                                       NOT redundant (mask narrower).
    ldrh_w(&code[0], 0, 1, 0);
    and_w_ff(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // ldrh w0, [x1] ; uxtb w0, w0 -- LDRH (P=16) > UXTB (C=8); NOT redundant.
    ldrh_w(&code[0], 0, 1, 0);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // ldr w0, [x1] ; uxth w0, w0 -- LDR W (P=32) > UXTH (C=16); NOT redundant.
    ldr_w(&code[0], 0, 1, 0);
    uxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // add w0, w1, w2 ; uxth w0, w0 -- ADD (P=32) > UXTH (C=16); NOT redundant.
    add_w(&code[0], 0, 1, 2);
    uxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- W-form MOV-to-self as the consumer. --

    // add w0, w1, w2 ; mov w0, w0 -- W-form ALU (P=32) + ORR Wd,WZR,Wd (C=32).
    add_w(&code[0], 0, 1, 2);
    mov_w_reg(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrh w0, [x1] ; mov w0, w0 -- LDRH (P=16) + MOV self (C=32).
    ldrh_w(&code[0], 0, 1, 0);
    mov_w_reg(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrb w0, [x1] ; mov w0, w0 -- LDRB (P=8) + MOV self (C=32).
    ldrb_w(&code[0], 0, 1, 0);
    mov_w_reg(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: MOV w0, w5 -- different source register, not self-MOV.
    //    Producer's wzx state should not match.

    add_w(&code[0], 0, 1, 2);
    mov_w_reg(&code[4], 0, 5);
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // -- Sharper producer thresholds: UBFM geometry. --

    // lsr w0, w1, #24 ; uxtb w0, w0 -- the LSR leaves only bits 7..0
    // (P = 32-24 = 8), so re-clearing bits >= 8 is a no-op.
    lsr_w(&code[0], 0, 1, 24);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsr w0, w1, #24 ; and w0, w0, #0xff -- same threshold via the
    // AND spelling. check_lsr_and_to_ubfx also fires on this pair
    // (the width-capped `ubfx w0, w1, #24, #8` fold), so two findings
    // offering equivalent rewrites.
    lsr_w(&code[0], 0, 1, 24);
    and_w_ff(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 2);

    // lsr w0, w1, #16 ; uxtb w0, w0 -- P = 16 > C = 8: the UXTB
    // clears bits 15..8, which may be set. NOT redundant.
    lsr_w(&code[0], 0, 1, 16);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // ubfx w0, w1, #3, #4 ; and w0, w0, #0xf -- the extracted field
    // is 4 bits (P = 4 <= C = 4).
    ubfx_w(&code[0], 0, 1, 3, 4);
    and_w_lowmask(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // ubfx w0, w1, #3, #4 ; uxtb w0, w0 -- P = 4 <= C = 8.
    ubfx_w(&code[0], 0, 1, 3, 4);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ubfx x0, x1, #3, #40 ; and x0, x0, #0xffffffffff -- X-form UBFM
    // producer (P = 40 <= C = 40); X-form ops previously never opened
    // the producer state.
    ubfx_x(&code[0], 0, 1, 3, 40);
    and_x_lowmask(&code[4], 0, 0, 40);
    assert(run_helper_check(code, 8) == 1);

    // uxtb w0, w1 ; uxtb w0, w0 -- a UXTB producer pins P = 8, so the
    // second UXTB is redundant.
    uxtb_w(&code[0], 0, 1);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // lsl w0, w1, #3 ; uxth w0, w0 -- LSL (UBFIZ shape) tops out at
    // bit 31 (P = 32 > 16): the shift can set bits 15..8. NOT
    // redundant.
    lsl_w(&code[0], 0, 1, 3);
    uxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Sharper producer thresholds: AND-immediate masks. --

    // and w0, w1, #0xf ; uxtb w0, w0 -- the result is bounded by the
    // mask (P = 4 <= 8).
    and_w_lowmask(&code[0], 0, 1, 4);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // and x0, x1, #0xff ; uxtb w0, w0 -- X-form AND producer (P = 8):
    // bits 63..8 are provably zero, so the W-form UXTB (which also
    // zeros X[63:32]) is a no-op.
    and_x_lowmask(&code[0], 0, 1, 8);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // orr w0, w1, #0xf ; uxtb w0, w0 -- ORR propagates Rn's high
    // bits: only the generic W-form threshold applies (P = 32 > 8).
    // NOT redundant.
    orr_w_lowmask(&code[0], 0, 1, 4);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Sharper producer thresholds: MOVZ values. --

    // movz w0, #0x12 ; uxtb w0, w0 -- the value is known (P = 5 <= 8).
    movz_w(&code[0], 0, 0x12);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // movz w0, #0x123 ; uxtb w0, w0 -- P = 9 > 8. NOT redundant.
    movz_w(&code[0], 0, 0x123);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // movz x0, #0x12, lsl #16 ; and x0, x0, #0xffffffff -- X-form
    // MOVZ producer, value 0x120000 (P = 21 <= 32).
    movz_x(&code[0], 0, 0x12, 1);
    and_x_ff32(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Sharper producer thresholds: CSET (CSINC Rd, ZR, ZR). --

    // cset w0, eq ; and w0, w0, #1 -- the result is 0 or 1 (P = 1).
    csinc_w(&code[0], 0, 31, 31, 0);
    and_w_lowmask(&code[4], 0, 0, 1);
    assert(run_helper_check(code, 8) == 1);

    // csinc w0, w1, w2, eq ; and w0, w0, #1 -- a real CSINC (not
    // CSET): generic W-form threshold (P = 32 > 1). NOT redundant.
    csinc_w(&code[0], 0, 1, 2, 0);
    and_w_lowmask(&code[4], 0, 0, 1);
    assert(run_helper_check(code, 8) == 0);

    // -- Generalized UBFM consumer widths (beyond UXTB/UXTH/UXTW). --

    // ldrb w0, [x1] ; ubfx w0, w0, #0, #12 -- an in-place low-field
    // extract clears bits >= 12 (P = 8 <= C = 12).
    ldrb_w(&code[0], 0, 1, 0);
    ubfx_w(&code[4], 0, 0, 0, 12);
    assert(run_helper_check(code, 8) == 1);

    // ldrb w0, [x1] ; ubfx w0, w0, #1, #12 -- lsb != 0 shifts the
    // field down: not a pure zero-extension consumer. NOT flagged.
    ldrb_w(&code[0], 0, 1, 0);
    ubfx_w(&code[4], 0, 0, 1, 12);
    assert(run_helper_check(code, 8) == 0);
}

// AND Wd, Wn, #imm where imm = (1<<w) - 1. sf=0, N=0, immr=0, imms=w-1.
static void and_w_lowmask(uint8_t out[4], unsigned rd, unsigned rn,
                          unsigned w)
{
    unsigned imms = w - 1u;
    uint32_t op = 0x12000000u
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Xd, Xn, #imm where imm = (1<<w) - 1. sf=1, N=1, immr=0, imms=w-1.
static void and_x_lowmask(uint8_t out[4], unsigned rd, unsigned rn,
                          unsigned w)
{
    unsigned imms = w - 1u;
    uint32_t op = 0x92400000u
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Wd, Wn, #~((1<<w)-1). Encoding: sf=0, N=0, immr=32-w,
// imms=31-w. (Note immr = imms + 1.)
static void and_w_highmask(uint8_t out[4], unsigned rd, unsigned rn,
                           unsigned w)
{
    unsigned imms = 31u - w;
    unsigned immr = 32u - w;
    uint32_t op = 0x12000000u
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Xd, Xn, #~((1<<w)-1). sf=1, N=1, immr=64-w, imms=63-w.
static void and_x_highmask(uint8_t out[4], unsigned rd, unsigned rn,
                           unsigned w)
{
    unsigned imms = 63u - w;
    unsigned immr = 64u - w;
    uint32_t op = 0x92400000u
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Xd, Xn, #~(((1<<w)-1)<<lsb): clears a w-bit field at position lsb.
// The set bits form a (64-w)-run; sf=1, N=1, imms=63-w, immr rotated so
// the cleared gap sits at lsb. (lsb=0 reduces to and_x_highmask.)
static void and_x_field_clear(uint8_t out[4], unsigned rd, unsigned rn,
                              unsigned lsb, unsigned w)
{
    unsigned imms = 63u - w;
    unsigned immr = (64u - w - lsb) & 0x3Fu;
    uint32_t op = 0x92400000u
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Wd, Wn, #~(((1<<w)-1)<<lsb), W-form: sf=0, N=0, imms=31-w,
// immr=(32-w-lsb) mod 32.
static void and_w_field_clear(uint8_t out[4], unsigned rd, unsigned rn,
                              unsigned lsb, unsigned w)
{
    unsigned imms = 31u - w;
    unsigned immr = (32u - w - lsb) & 0x1Fu;
    uint32_t op = 0x12000000u
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// UBFIZ Xd, Xn, #lsb, #w: UBFM (sf=1, N=1) with immr=64-lsb, imms=w-1.
static void ubfiz_x(uint8_t out[4], unsigned rd, unsigned rn,
                    unsigned lsb, unsigned w)
{
    unsigned immr = (64u - lsb) & 0x3Fu;
    unsigned imms = w - 1u;
    uint32_t op = 0xD3400000u
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// UBFIZ Wd, Wn, #lsb, #w: UBFM (sf=0, N=0) with immr=32-lsb, imms=w-1.
static void ubfiz_w(uint8_t out[4], unsigned rd, unsigned rn,
                    unsigned lsb, unsigned w)
{
    unsigned immr = (32u - lsb) & 0x1Fu;
    unsigned imms = w - 1u;
    uint32_t op = 0x53000000u
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// AND Wd, Wn, #0x6 (mask 0b110 -- not contiguous-low). Used to verify
// the decoder rejects non-low-run masks.
static void and_w_non_contig_lo(uint8_t out[4], unsigned rd, unsigned rn)
{
    // AND Wd, Wn, #0x6 (mask = 0b110, a 2-bit run rotated up by 1).
    // sf=0, N=0, esize=32: imms=1 (S=1 -> 2 ones), immr=31 (ROR by 31
    // moves the bottom-two-ones run up by 1 bit position).
    uint32_t op = 0x12000000u
        | (31u << 16)   // immr = 31
        | (1u << 10)    // imms = 1
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_lsl_lsr_to_ubfx(void)
{
    uint8_t code[12];

    // -- Positive: LSL #a + LSR #b with b > a -> UBFX (zero-extending). --

    // lsl w0, w1, #4 ; lsr w0, w0, #12 -> ubfx w0, w1, #8, #20.
    lsl_w(&code[0], 0, 1, 4);
    lsr_w(&code[4], 0, 0, 12);
    assert(run_helper_check(code, 8) == 1);

    // lsl x5, x6, #8 ; lsr x5, x5, #16 -> ubfx x5, x6, #8, #48.
    lsl_x(&code[0], 5, 6, 8);
    lsr_x(&code[4], 5, 5, 16);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: LSL #a + LSR #a (b == a) -> UBFX with lsb=0 (= AND mask).

    // lsl w0, w1, #8 ; lsr w0, w0, #8 -> ubfx w0, w1, #0, #24.
    lsl_w(&code[0], 0, 1, 8);
    lsr_w(&code[4], 0, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: LSL + ASR -> SBFX (sign-extending). --

    // lsl w0, w1, #16 ; asr w0, w0, #24 -> sbfx w0, w1, #8, #8.
    lsl_w(&code[0], 0, 1, 16);
    asr_w(&code[4], 0, 0, 24);
    assert(run_helper_check(code, 8) == 1);

    // lsl x0, x1, #40 ; asr x0, x0, #56 -> sbfx x0, x1, #16, #8.
    lsl_x(&code[0], 0, 1, 40);
    asr_x(&code[4], 0, 0, 56);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: b < a -- UBFIZ/SBFIZ insertion form. --

    // lsl w0, w1, #12 ; lsr w0, w0, #4 -> ubfiz w0, w1, #8, #20.
    lsl_w(&code[0], 0, 1, 12);
    lsr_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // lsl x0, x1, #40 ; lsr x0, x0, #8 -> ubfiz x0, x1, #32, #24.
    lsl_x(&code[0], 0, 1, 40);
    lsr_x(&code[4], 0, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // lsl w0, w1, #20 ; asr w0, w0, #4 -> sbfiz w0, w1, #16, #12.
    lsl_w(&code[0], 0, 1, 20);
    asr_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // lsl x0, x1, #56 ; asr x0, x0, #8 -> sbfiz x0, x1, #48, #8.
    lsl_x(&code[0], 0, 1, 56);
    asr_x(&code[4], 0, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // lsl w0, w1, #31 ; lsr w0, w0, #1 -> ubfiz w0, w1, #30, #1
    // (a=datasize-1; single-bit insert at the top minus one).
    lsl_w(&code[0], 0, 1, 31);
    lsr_w(&code[4], 0, 0, 1);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: Rd mismatch. --

    // lsl w0, w1, #4 ; lsr w5, w0, #12 -- consumer Rd != bsx_rd.
    lsl_w(&code[0], 0, 1, 4);
    lsr_w(&code[4], 5, 0, 12);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: Rn mismatch (consumer reads a different register). --

    // lsl w0, w1, #4 ; lsr w0, w5, #12 -- consumer Rn != bsx_rd.
    lsl_w(&code[0], 0, 1, 4);
    lsr_w(&code[4], 0, 5, 12);
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // -- Negative: width mismatch. --

    // lsl w0, w1, #4 ; lsr x0, x0, #12 -- W LSL then X LSR; widths differ.
    lsl_w(&code[0], 0, 1, 4);
    lsr_x(&code[4], 0, 0, 12);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: intervening instruction expires bsx_active. --

    lsl_w(&code[0], 0, 1, 4);
    movz_w(&code[4], 5, 1);
    lsr_w(&code[8], 0, 0, 12);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: LSL with no consumer. --

    lsl_w(&code[0], 0, 1, 4);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: LSR without preceding LSL. --

    lsr_w(&code[0], 0, 0, 12);
    assert(run_helper_check(code, 4) == 0);

    // -- Interaction: LSL+LSR pattern; the LSL fold check doesn't fire
    //    because LSR isn't a shifted-register consumer. Only bsx flags.
    lsl_w(&code[0], 0, 1, 4);
    lsr_w(&code[4], 0, 0, 12);
    assert(run_helper_check(code, 8) == 1);
}

static void test_lsr_and_to_ubfx(void)
{
    const char *lsr_name = "LSR+AND foldable into UBFX";
    const char *asr_name = "ASR+AND foldable into UBFX";
    uint8_t code[12];

    // -- Positive: LSR + AND with contiguous-low-bit mask -> UBFX. --

    // lsr w0, w1, #4 ; and w0, w0, #0xff -> ubfx w0, w1, #4, #8.
    lsr_w(&code[0], 0, 1, 4);
    and_w_lowmask(&code[4], 0, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // lsr w0, w1, #8 ; and w0, w0, #0xfffff -> ubfx w0, w1, #8, #20.
    lsr_w(&code[0], 0, 1, 8);
    and_w_lowmask(&code[4], 0, 0, 20);
    assert(run_helper_check(code, 8) == 1);

    // lsr x0, x1, #20 ; and x0, x0, #0xfffff (20 bits) -> ubfx x0, x1, #20, #20.
    lsr_x(&code[0], 0, 1, 20);
    and_x_lowmask(&code[4], 0, 0, 20);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: AND mask wider than the LSR-fillable bits.
    //    The UBFX width is capped at datasize - shift.

    // lsr w0, w1, #28 ; and w0, w0, #0xffff (16) > 32-28=4.
    // Suggested ubfx w0, w1, #28, #4. The redundant-zext check also
    // fires (the LSR pins P = 4 <= C = 16, so the AND is a no-op),
    // offering the equivalent "drop the AND" rewrite: two findings.
    lsr_w(&code[0], 0, 1, 28);
    and_w_lowmask(&code[4], 0, 0, 16);
    assert(run_helper_check(code, 8) == 2);

    // -- Negative: non-contiguous-low mask (e.g., #0x6). --

    lsr_w(&code[0], 0, 1, 4);
    and_w_non_contig_lo(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Out of place: the AND writes another register. --

    // lsr w0, w1, #4 ; and w5, w0, #0xff -> ubfx w5, w1, #4, #8, which
    // deletes the LSR: w0 must die. With nothing after the pair the
    // deferral lapses unproven...
    lsr_w(&code[0], 0, 1, 4);
    and_w_lowmask(&code[4], 5, 0, 8);
    assert(run_helper_check(code, 8) == 0);
    // ...with w0 overwritten next it reports...
    assert(run_named_reg_dead(code, 8, 0, lsr_name) == 1);
    // ...and with w0 read first it does not.
    add_w(&code[8], 6, 0, 0);
    assert(run_named_check(code, 12, lsr_name) == 0);

    // -- ASR: within the field the two shifts agree. --

    // asr w0, w1, #8 ; and w0, w0, #0xff -> ubfx w0, w1, #8, #8, and
    // nothing else fires (the ASR bounds nothing for the zext check).
    asr_w(&code[0], 0, 1, 8);
    and_w_lowmask(&code[4], 0, 0, 8);
    assert(run_named_check(code, 8, asr_name) == 1);
    assert(run_helper_check(code, 8) == 1);

    // asr w0, w1, #24 ; and w0, w0, #0xff -- the field reaches the top
    // (24 + 8 = 32): lsr w0, w1, #24.
    asr_w(&code[0], 0, 1, 24);
    and_w_lowmask(&code[4], 0, 0, 8);
    assert(run_named_check(code, 8, asr_name) == 1);

    // asr x4, x4, #63 ; and x4, x4, #1 -> lsr x4, x4, #63: gc's
    // Slicemask(x) & 1.
    asr_x(&code[0], 4, 4, 63);
    and_x_lowmask(&code[4], 4, 4, 1);
    assert(run_named_check(code, 8, asr_name) == 1);

    // asr w0, w1, #24 ; and w0, w0, #0xffff -- bits 8..15 are copies
    // of the sign, which no UBFX produces. NOT flagged (where the LSR
    // arm caps the width).
    asr_w(&code[0], 0, 1, 24);
    and_w_lowmask(&code[4], 0, 0, 16);
    assert(run_helper_check(code, 8) == 0);

    // asr w9, w4, #16 ; and w1, w9, #0xff -> ubfx w1, w4, #16, #8 once
    // w9 dies.
    asr_w(&code[0], 9, 4, 16);
    and_w_lowmask(&code[4], 1, 9, 8);
    assert(run_named_reg_dead(code, 8, 9, asr_name) == 1);

    // asr w0, w1, #4 ; and x0, x0, #0xff -- widths differ.
    asr_w(&code[0], 0, 1, 4);
    and_x_lowmask(&code[4], 0, 0, 8);
    assert(run_helper_check(code, 8) == 0);

    // asr w0, w1, #8 ; ands w0, w0, #0xff -- the flag-setting AND
    // owes its flags. NOT flagged.
    asr_w(&code[0], 0, 1, 8);
    write_le32(&code[4], 0x72001C00u);      // ands w0, w0, #0xff
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: Rn mismatch on consumer. --

    // lsr w0, w1, #4 ; and w0, w5, #0xff -- consumer Rn != lra_rd.
    lsr_w(&code[0], 0, 1, 4);
    and_w_lowmask(&code[4], 0, 5, 8);
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // -- Negative: width mismatch (W LSR + X AND). --

    lsr_w(&code[0], 0, 1, 4);
    and_x_lowmask(&code[4], 0, 0, 8);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: intervening instruction expires lra_active. --

    lsr_w(&code[0], 0, 1, 4);
    movz_w(&code[4], 5, 1);
    and_w_lowmask(&code[8], 0, 0, 8);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: AND without preceding LSR. --

    and_w_lowmask(&code[0], 0, 0, 8);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: LSR with no consumer. --

    lsr_w(&code[0], 0, 1, 4);
    assert(run_helper_check(code, 4) == 0);
}

static void test_and_lsr_to_ubfx(void)
{
    const char *ubfx_name = "AND+LSR foldable into UBFX";
    uint8_t code[16];

    // -- Positives. --

    // Canonical (run base == shift): and w0, w1, #0xff0 (bits [4,11]) ;
    // lsr w0, w0, #4 -> ubfx w0, w1, #4, #8.
    and_run(&code[0], 0, 0, 1, 4, 8);
    lsr_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // Low mask, shift inside the run: and w0, w1, #0xff (bits [0,7]) ;
    // lsr w0, w0, #4 -> ubfx w0, w1, #4, #4.
    and_run(&code[0], 0, 0, 1, 0, 8);
    lsr_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // Run starts below the shift (low mask bits dropped): and w0, w1,
    // #0xff0 (bits [4,11]) ; lsr w0, w0, #6 -> ubfx w0, w1, #6, #6.
    and_run(&code[0], 0, 0, 1, 4, 8);
    lsr_w(&code[4], 0, 0, 6);
    assert(run_helper_check(code, 8) == 1);

    // X-form: and x0, x1, #0xffff00 (bits [8,23]) ; lsr x0, x0, #8
    //   -> ubfx x0, x1, #8, #16.
    and_run(&code[0], 1, 0, 1, 8, 16);
    lsr_x(&code[4], 0, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // Shift at the top of the run (width 1): and w0, w1, #0xff0 ;
    // lsr w0, w0, #11 -> ubfx w0, w1, #11, #1.
    and_run(&code[0], 0, 0, 1, 4, 8);
    lsr_w(&code[4], 0, 0, 11);
    assert(run_helper_check(code, 8) == 1);

    // Aliasing (AND source == destination): and w0, w0, #0xff0 ;
    // lsr w0, w0, #4 -> ubfx w0, w0, #4, #8.
    and_run(&code[0], 0, 0, 0, 4, 8);
    lsr_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // Run starts above the shift (lo > n): the field would land above
    // bit 0, so no single UBFX. and w0, w1, #0xff00 (bits [8,15]) ;
    // lsr w0, w0, #4.
    and_run(&code[0], 0, 0, 1, 8, 8);
    lsr_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // Run entirely shifted out (n > hi): result is always 0 -- the
    // known-bits fold's MOV #0, not a UBFX. and w0, w1, #0xff0 (bits
    // [4,11]) ; lsr w0, w0, #12.
    and_run(&code[0], 0, 0, 1, 4, 8);
    lsr_w(&code[4], 0, 0, 12);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Non-contiguous (replicated) mask 0x0f0f0f0f (esize=8): no single
    // run, so no UBFX. N=0, immr=0, imms=0b110011.
    and_imm_raw(&code[0], 0, 0, 1, 0, 0, 0x33);
    lsr_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // ANDS (flag-setting) must not open the fold: ands w0, w1, #0xff0.
    {
        uint32_t ands = 0x72000000u | (28u << 16) | (7u << 10) | (1u << 5);
        write_le32(&code[0], ands);
    }
    lsr_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // Width mismatch: W-form AND then X-form LSR.
    and_run(&code[0], 0, 0, 1, 4, 8);
    lsr_x(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // LSR Rd != AND Rd (the LSR doesn't write the AND's destination).
    and_run(&code[0], 0, 0, 1, 4, 8);
    lsr_w(&code[4], 5, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // LSR Rn != AND Rd (the LSR reads a different source).
    and_run(&code[0], 0, 0, 1, 4, 8);
    lsr_w(&code[4], 0, 5, 4);
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // -- The gap. --

    // The LSR may sit past instructions that leave w0 and w1 alone:
    // and w0, w1, #0xff0 ; movz w5, #1 ; lsr w0, w0, #4 and the same
    // with a load between (ART's shape) -> ubfx w0, w1, #4, #8.
    and_run(&code[0], 0, 0, 1, 4, 8);
    movz_w(&code[4], 5, 1);
    lsr_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12, ubfx_name) == 1);
    and_run(&code[0], 0, 0, 1, 4, 8);
    ldr_w_uimm0(&code[4], 5, 6);
    lsr_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12, ubfx_name) == 1);

    // A gap that reads the AND's result keeps the AND: mov w5, w0.
    and_run(&code[0], 0, 0, 1, 4, 8);
    mov_w_reg(&code[4], 5, 0);
    lsr_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12, ubfx_name) == 0);

    // A gap that writes the AND's source moves the UBFX's input:
    // movz w1, #1.
    and_run(&code[0], 0, 0, 1, 4, 8);
    movz_w(&code[4], 1, 1);
    lsr_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12, ubfx_name) == 0);

    // A branch in the gap ends straight-line code: cbz w5, +8.
    and_run(&code[0], 0, 0, 1, 4, 8);
    cbz_w(&code[4], 5, 8);
    lsr_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12, ubfx_name) == 0);

    // The window: thirty-two instructions between is too far.
    {
        uint8_t far[136];
        and_run(&far[0], 0, 0, 1, 4, 8);
        for (unsigned i = 1; i <= 32; i++) {
            movz_w(&far[4 * i], 5, 1);
        }
        lsr_w(&far[132], 0, 0, 4);
        assert(run_named_check(far, 136, ubfx_name) == 0);
    }

    // AND writing XZR (Rd=31) does not open the fold.
    and_run(&code[0], 0, 31, 1, 4, 8);
    lsr_w(&code[4], 31, 31, 4);
    assert(run_helper_check(code, 8) == 0);
}

static void test_and_lsr_lsl_fold(void)
{
    // Asserted by name where a UXTW producer appears with distinct
    // registers: check_and_lo32_mov reports that instruction on its
    // own as a low-32 zero-extension, which is a separate and correct
    // finding. These cases are about THIS fold's behaviour.
    const char *ubfiz_name = "zero-extend + LSL foldable into UBFIZ";
    const char *and_ubfiz_name = "AND+LSL foldable into UBFIZ";
    uint8_t code[16];

    // -- Positives: AND low-mask + LSL -> UBFIZ. --

    // and w0, w1, #0xff ; lsl w0, w0, #4 -> ubfiz w0, w1, #4, #8.
    and_w_lowmask(&code[0], 0, 1, 8);
    lsl_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // Width capped: and w0, w1, #0xffff ; lsl w0, w0, #20
    //   -> ubfiz w0, w1, #20, #12 (n + w = 36 > 32).
    and_w_lowmask(&code[0], 0, 1, 16);
    lsl_w(&code[4], 0, 0, 20);
    assert(run_helper_check(code, 8) == 1);

    // Single-bit mask: and w0, w1, #1 ; lsl w0, w0, #4 -> ubfiz #4,#1.
    and_w_lowmask(&code[0], 0, 1, 1);
    lsl_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // X-form: and x0, x1, #0xff ; lsl x0, x0, #8 -> ubfiz x0, x1, #8, #8.
    and_x_lowmask(&code[0], 0, 1, 8);
    lsl_x(&code[4], 0, 0, 8);
    assert(run_helper_check(code, 8) == 1);

    // Aliasing (AND source == destination).
    and_w_lowmask(&code[0], 0, 0, 8);
    lsl_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // -- Positives: LSR + LSL (equal) -> clear low bits via AND. --

    // lsr w0, w1, #4 ; lsl w0, w0, #4 -> and w0, w1, #~0xf.
    lsr_w(&code[0], 0, 1, 4);
    lsl_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // X-form: lsr x0, x1, #12 ; lsl x0, x0, #12.
    lsr_x(&code[0], 0, 1, 12);
    lsl_x(&code[4], 0, 0, 12);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // LSR + LSL with unequal shifts has no single-instruction form.
    lsr_w(&code[0], 0, 1, 4);
    lsl_w(&code[4], 0, 0, 6);
    assert(run_helper_check(code, 8) == 0);

    // LSL Rd != producer dest.
    and_w_lowmask(&code[0], 0, 1, 8);
    lsl_w(&code[4], 5, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // LSL Rn != producer dest (reads a different source).
    and_w_lowmask(&code[0], 0, 1, 8);
    lsl_w(&code[4], 0, 5, 4);
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Width mismatch: W-form AND, X-form LSL.
    and_w_lowmask(&code[0], 0, 1, 8);
    lsl_x(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // Non-low mask (run not based at bit 0): and w0, w1, #0xff0 is a
    // contiguous run [4,11], not a low mask, so the LSL would shift a
    // mid-field -- no UBFIZ. (and w0,w1,#0xff0 ; lsl w0,w0,#4)
    and_run(&code[0], 0, 0, 1, 4, 8);   // mask 0xff0
    lsl_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // ANDS (flag-setting) is not a plain AND-imm and must not open.
    {
        uint32_t ands = 0x72000000u | (7u << 10) | (1u << 5);  // ands w0,w1,#0xff
        write_le32(&code[0], ands);
    }
    lsl_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // AND writing XZR (Rd=31) does not open.
    and_w_lowmask(&code[0], 31, 1, 8);
    lsl_w(&code[4], 31, 31, 4);
    assert(run_helper_check(code, 8) == 0);

    // -- The gap (see test_and_lsr_to_ubfx). --

    // and w0, w1, #0xff ; ldr w5, [x6] ; lsl w0, w0, #4 -> ubfiz.
    and_w_lowmask(&code[0], 0, 1, 8);
    ldr_w_uimm0(&code[4], 5, 6);
    lsl_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12, and_ubfiz_name) == 1);

    // lsr w0, w1, #4 ; movz w5, #1 ; lsl w0, w0, #4 -> bit-clearing AND.
    lsr_w(&code[0], 0, 1, 4);
    movz_w(&code[4], 5, 1);
    lsl_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12,
                           "LSR+LSL foldable into bit-clearing AND") == 1);

    // A gap reading the field, or writing the source, keeps the pair.
    and_w_lowmask(&code[0], 0, 1, 8);
    mov_w_reg(&code[4], 5, 0);
    lsl_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12, and_ubfiz_name) == 0);
    and_w_lowmask(&code[0], 0, 1, 8);
    movz_w(&code[4], 1, 1);
    lsl_w(&code[8], 0, 0, 4);
    assert(run_named_check(code, 12, and_ubfiz_name) == 0);

    // -- Positives: zero-extension (UXT*/MOV) + LSL -> UBFIZ. --

    // uxtb w0, w1 ; lsl w0, w0, #4 -> ubfiz w0, w1, #4, #8.
    uxtb_w(&code[0], 0, 1);
    lsl_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 1);

    // uxth w0, w1 ; lsl w0, w0, #3 -> ubfiz w0, w1, #3, #16.
    uxth_w(&code[0], 0, 1);
    lsl_w(&code[4], 0, 0, 3);
    assert(run_helper_check(code, 8) == 1);

    // uxtw x0, w1 ; lsl x0, x0, #2 -> ubfiz x0, x1, #2, #32.
    uxtw(&code[0], 0, 1);
    lsl_x(&code[4], 0, 0, 2);
    assert(run_named_check(code, 8, ubfiz_name) == 1);

    // .NET 7 form: mov w0, w0 ; lsl x0, x0, #2 -> ubfiz x0, x0, #2, #32.
    // The W-form MOV zero-extends the low 32 bits into the X domain just
    // like UXTW, so the 64-bit shift folds.
    mov_w_reg(&code[0], 0, 0);
    lsl_x(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);

    // Non-self MOV source: mov w2, w1 ; lsl x2, x2, #5 -> ubfiz x2,x1,#5,#32.
    mov_w_reg(&code[0], 2, 1);
    lsl_x(&code[4], 2, 2, 5);
    assert(run_helper_check(code, 8) == 1);

    // Width capped: uxth w0, w1 ; lsl w0, w0, #20 -> ubfiz #20,#12
    // (n + w = 36 > 32, so the field is clipped to 12 surviving bits).
    uxth_w(&code[0], 0, 1);
    lsl_w(&code[4], 0, 0, 20);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives: zero-extension producer. --

    // UXTB records a 32-bit field; an X-form LSL is conservatively left
    // unflagged (the field/shift widths must agree to reuse the close).
    uxtb_w(&code[0], 0, 1);
    lsl_x(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // UXTW feeds the 64-bit domain; a W-form LSL does not close it.
    uxtw(&code[0], 0, 1);
    lsl_w(&code[4], 0, 0, 4);
    assert(run_named_check(code, 8, ubfiz_name) == 0);

    // W-form MOV + W-form LSL: the "field" is the whole register, so this
    // is a redundant MOV, not a UBFIZ -- the X-domain shift is required.
    mov_w_reg(&code[0], 0, 0);
    lsl_w(&code[4], 0, 0, 4);
    assert(run_helper_check(code, 8) == 0);

    // MOV with a WZR source (mov w0, wzr) is a zeroing idiom, not a zext.
    mov_w_reg(&code[0], 0, 31);
    lsl_x(&code[4], 0, 0, 2);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Zero-extension writing the zero register (Rd=31) does not open.
    uxtb_w(&code[0], 31, 1);
    lsl_w(&code[4], 31, 31, 4);
    assert(run_helper_check(code, 8) == 0);

    // LSL Rn reads a different register than the zero-extension wrote.
    uxtb_w(&code[0], 0, 1);
    lsl_w(&code[4], 0, 5, 4);
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // The zero-extension survives a gap that leaves w0 and w1 alone,
    // and not one that branches.
    uxtw(&code[0], 0, 1);
    movz_w(&code[4], 5, 1);
    lsl_x(&code[8], 0, 0, 2);
    assert(run_named_check(code, 12, ubfiz_name) == 1);
    uxtw(&code[0], 0, 1);
    cbz_w(&code[4], 5, 8);
    lsl_x(&code[8], 0, 0, 2);
    assert(run_named_check(code, 12, ubfiz_name) == 0);
}

static void test_mov_reg_self(void)
{
    uint8_t code[8];

    // -- Positive: MOV Xd, Xd is a literal no-op. --

    mov_x(&code[0], 0, 0);          // mov x0, x0
    assert(run_helper_check(code, 4) == 1);

    mov_x(&code[0], 5, 5);          // mov x5, x5
    assert(run_helper_check(code, 4) == 1);

    mov_x(&code[0], 30, 30);        // mov x30, x30
    assert(run_helper_check(code, 4) == 1);

    // -- Negative: MOV Xd, Xm with d != m -- not a no-op. --

    mov_x(&code[0], 0, 1);          // mov x0, x1
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: MOV X0, XZR -- Rm=31, decoder rejects (Rm != Rd). --

    mov_x(&code[0], 0, 31);         // mov x0, xzr
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: MOV XZR, XZR -- Rd=31 excluded (discarded result). --

    mov_x(&code[0], 31, 31);        // mov xzr, xzr
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: MOV Wd, Wd is NOT this check's pattern -- the W-form
    //    has the zero-extension side effect and is handled by
    //    check_redundant_zext when a preceding producer already zeroed
    //    bits 63..32. A lone MOV Wd, Wd should produce 0 findings: the
    //    W-form opens wzx as a producer, but no consumer follows. --

    mov_w_reg(&code[0], 0, 0);      // mov w0, w0 (alone)
    assert(run_helper_check(code, 4) == 0);

    // -- Two adjacent MOV Xd, Xd: each fires independently. --

    mov_x(&code[0], 0, 0);
    mov_x(&code[4], 1, 1);
    assert(run_helper_check(code, 8) == 2);
}

static const char *const kAec = "AND/extend chain foldable to one";
static const char *const kDeadSext =
    "dead sign-extension masked by zero-extension";

static void test_redundant_sext(void)
{
    uint8_t code[16];

    // -- Positive: sign-extending load + matching SXT* (same S, same W). --

    // ldrsb w0, [x1] ; sxtb w0, w0 -- S=8, W=32 on both sides.
    ldrsb_w(&code[0], 0, 1, 0);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrsh w0, [x1] ; sxth w0, w0 -- S=16, W=32.
    ldrsh_w(&code[0], 0, 1, 0);
    sxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrsb x0, [x1] ; sxtb x0, w0 -- S=8, W=64.
    ldrsb_x(&code[0], 0, 1, 0);
    sxtb_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrsh x0, [x1] ; sxth x0, w0 -- S=16, W=64.
    ldrsh_x(&code[0], 0, 1, 0);
    sxth_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrsw x0, [x1] ; sxtw x0, w0 -- S=32, W=64.
    ldrsw_x(&code[0], 0, 1, 0);
    sxtw_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: S_p < S_c, same W. The producer's stricter
    //    sign-extension subsumes the consumer's wider one. --

    // ldrsb w0, [x1] ; sxth w0, w0 -- S_p=8 < S_c=16, W=32.
    ldrsb_w(&code[0], 0, 1, 0);
    sxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrsb x0, [x1] ; sxth x0, w0 -- S_p=8 < S_c=16, W=64.
    ldrsb_x(&code[0], 0, 1, 0);
    sxth_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrsh x0, [x1] ; sxtw x0, w0 -- S_p=16 < S_c=32, W=64.
    ldrsh_x(&code[0], 0, 1, 0);
    sxtw_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: SXT* producer paired with SXT* consumer. --

    // sxtb w0, w1 ; sxtb w0, w0 (same S, same W).
    sxtb_w(&code[0], 0, 1);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxtb x0, w1 ; sxtb x0, w0 -- X-form chain.
    sxtb_x(&code[0], 0, 1);
    sxtb_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Three adjacent SXT*: each consumer fires against the previous. --

    sxtb_w(&code[0], 0, 1);
    sxtb_w(&code[4], 0, 0);
    sxtb_w(&code[8], 0, 0);
    assert(run_helper_check(code, 12) == 2);

    // -- Negative: width mismatch. --

    // ldrsb w0, [x1] ; sxtb x0, w0 -- W=32 vs W=64. Not redundant
    // (the upper 32 bits change), so THIS check stays silent -- but
    // the pair is exactly check_ldr_sext_fold's W-form sign-load
    // re-extension positive (-> ldrsb x0, [x1]), hence 1 finding.
    ldrsb_w(&code[0], 0, 1, 0);
    sxtb_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrsb x0, [x1] ; sxtb w0, w0 -- W=64 vs W=32.
    ldrsb_x(&code[0], 0, 1, 0);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: S_p > S_c (producer wider, consumer narrower). --

    // ldrsh w0, [x1] ; sxtb w0, w0 -- S_p=16 > S_c=8.
    ldrsh_w(&code[0], 0, 1, 0);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // ldrsw x0, [x1] ; sxth x0, w0 -- S_p=32 > S_c=16.
    ldrsw_x(&code[0], 0, 1, 0);
    sxth_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: zero-extending load is not a sign-ext producer. --

    // ldr w0, [x1] ; sxtb w0, w0 -- LDR W zero-extends, not sign-extends.
    ldr_w(&code[0], 0, 1, 0);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: Rd mismatch on consumer. --

    ldrsb_w(&code[0], 0, 1, 0);
    sxtb_w(&code[4], 5, 0);     // consumer Rd != sxt_rd
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: Rn mismatch on consumer (reads a different reg). --

    ldrsb_w(&code[0], 0, 1, 0);
    sxtb_w(&code[4], 0, 5);     // consumer Rn != sxt_rd
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: intervening instruction expires sxt state. --

    ldrsb_w(&code[0], 0, 1, 0);
    movz_w(&code[4], 5, 1);
    sxtb_w(&code[8], 0, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: lone SXTB with no preceding sign-ext producer. --

    sxtb_w(&code[0], 0, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: producer with Rt=31 (LDRSB Wzr). --

    ldrsb_w(&code[0], 31, 1, 0);
    sxtb_w(&code[4], 31, 31);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: SXTB Wzr, Wn (Rd=31 producer skipped). --

    sxtb_w(&code[0], 31, 1);
    sxtb_w(&code[4], 31, 31);
    assert(run_helper_check(code, 8) == 0);

    // -- Interaction: SXT producer also opens zext state, but a UBFM
    //    zero-ext consumer doesn't match SBFM and vice versa. --

    // ldrsb w0, [x1] ; uxtw x0, w0 -- zext (P=32, C=32) fires; sxt
    // does not (UXTW is UBFM, not SBFM).
    ldrsb_w(&code[0], 0, 1, 0);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldrsb x0, [x1] ; sxtb x0, w0 -- sxt fires; zext does not
    // (LDRSB X is not a W-form producer, so wzx not opened).
    ldrsb_x(&code[0], 0, 1, 0);
    sxtb_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Two adjacent independent patterns: both flag. --

    ldrsb_w(&code[0], 0, 1, 0);
    sxtb_w(&code[4], 0, 0);
    ldrsh_w(&code[8], 2, 1, 0);
    sxth_w(&code[12], 2, 2);
    assert(run_helper_check(code, 16) == 2);

    // -- ASR as a sign-extension producer. ASR Rd, Rn, #k yields
    //    S = datasize - k, W = datasize. --

    // asr w0, w1, #24 ; sxtb w0, w0 -- S=8, W=32 on both sides.
    asr_w(&code[0], 0, 1, 24);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // asr w0, w1, #16 ; sxth w0, w0 -- S=16, W=32.
    asr_w(&code[0], 0, 1, 16);
    sxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // asr x0, x1, #56 ; sxtb x0, w0 -- S=8, W=64.
    asr_x(&code[0], 0, 1, 56);
    sxtb_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // asr x0, x1, #48 ; sxth x0, w0 -- S=16, W=64.
    asr_x(&code[0], 0, 1, 48);
    sxth_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // asr x0, x1, #32 ; sxtw x0, w0 -- S=32, W=64.
    asr_x(&code[0], 0, 1, 32);
    sxtw_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: ASR S_p < S_c. asr w0, w1, #25 ; sxtb w0, w0 --
    //    S_p=7 < S_c=8, redundant. --

    asr_w(&code[0], 0, 1, 25);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // asr w0, w1, #24 ; sxth w0, w0 -- S_p=8 < S_c=16, redundant.
    asr_w(&code[0], 0, 1, 24);
    sxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: ASR shift too small to cover the SXT width. --

    // asr w0, w1, #8 ; sxtb w0, w0 -- S_p=24 > S_c=8, not redundant.
    asr_w(&code[0], 0, 1, 8);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // asr w0, w1, #16 ; sxtb w0, w0 -- S_p=16 > S_c=8, not redundant.
    asr_w(&code[0], 0, 1, 16);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: width mismatch with ASR producer. --

    // asr w0, w1, #24 ; sxtb x0, w0 -- W_p=32 vs W_c=64.
    asr_w(&code[0], 0, 1, 24);
    sxtb_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // asr x0, x1, #56 ; sxtb w0, w0 -- W_p=64 vs W_c=32.
    asr_x(&code[0], 0, 1, 56);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Positive: sign-extension dead because a following zero-ext
    //    consumer masks the sign-extended bits. Requires an IN-PLACE
    //    SXT (Rn == Rd): only then is dropping the producer sound, since
    //    Rd's low bits are its own source and survive the removal. Fires
    //    when C_c <= S_p (the consumer clears at least the producer's
    //    sign-extended region). --

    // sxtb w0, w0 ; uxtb w0, w0 -- S=8, C=8: dead.
    sxtb_w(&code[0], 0, 0);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxth w0, w0 ; uxtb w0, w0 -- S=16, C=8: dead.
    sxth_w(&code[0], 0, 0);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxth w0, w0 ; uxth w0, w0 -- S=16, C=16: dead.
    sxth_w(&code[0], 0, 0);
    uxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxtw x0, w0 ; uxtw x0, w0 -- S=32, C=32: dead (X-form pair).
    sxtw_x(&code[0], 0, 0);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxtb x0, w0 ; uxtb w0, w0 -- X-form producer (S=8, W=64) +
    // W-form consumer (C=8, W=32). W-form auto-zero of X[63:32] clears
    // the high half of the sign-ext; UXTB clears bits 31..8. Dead.
    sxtb_x(&code[0], 0, 0);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxtb w0, w0 ; and w0, w0, #0xff -- dead (AND mask C=8 <= S=8).
    sxtb_w(&code[0], 0, 0);
    and_w_ff(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxtw x0, w0 ; mov w0, w0 -- dead (MOV W self C=32 == S=32,
    // and the W-form write clears X[63:32] including sign-ext bits).
    sxtw_x(&code[0], 0, 0);
    mov_w_reg(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: the dead path must NOT drop a producer that writes
    //    fresh data into the low bits the consumer keeps. Removing it
    //    changes the result (and, for a load, discards the memory
    //    access). The single-instruction equivalent re-sources the
    //    consumer / narrows the load -- it is not "delete the producer"
    //    -- so this check leaves them unflagged. For a register
    //    producer that re-sourcing is check_and_ext_chain's rewrite,
    //    which reports each of the next three instead. --

    // sxtb w0, w1 ; uxtb w0, w0 -- Rn != Rd. Net = zext(w1[7:0]);
    // dropping the sxtb makes uxtb read a stale w0 (equivalent would be
    // uxtb w0, w1).
    sxtb_w(&code[0], 0, 1);
    uxtb_w(&code[4], 0, 0);
    assert(run_named_check(code, 8, kDeadSext) == 0);
    assert(run_named_check(code, 8, kAec) == 1);    // -> uxtb w0, w1

    // sxth x0, w1 ; uxth w0, w0 -- Rn != Rd, X-form producer.
    sxth_x(&code[0], 0, 1);
    uxth_w(&code[4], 0, 0);
    assert(run_named_check(code, 8, kDeadSext) == 0);
    assert(run_named_check(code, 8, kAec) == 1);    // -> uxth w0, w1

    // sxtb w0, w1 ; and w0, w0, #0xff -- Rn != Rd, AND-mask consumer.
    sxtb_w(&code[0], 0, 1);
    and_w_ff(&code[4], 0, 0);
    assert(run_named_check(code, 8, kDeadSext) == 0);
    assert(run_named_check(code, 8, kAec) == 1);    // -> and w0, w1, #0xff

    // ldrsb w0, [x1] ; uxtb w0, w0 -- load producer: dropping it loses
    // the memory read (equivalent would be ldrb w0, [x1]).
    ldrsb_w(&code[0], 0, 1, 0);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // ldrsw x0, [x1] ; uxtw x0, w0 -- load producer (equivalent would
    // be ldr w0, [x1]).
    ldrsw_x(&code[0], 0, 1, 0);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: ASR producer must NOT be reported "dead" by the
    //    zero-extension path. ASR Rd, Rn, #k relocates the data bits
    //    (Rn[datasize-1 : k] move down into the low bits); it is not a
    //    pure in-place sign-extension, so masking off the sign region
    //    does not make the ASR removable. The redundant-SXT path above
    //    is still sound for ASR (a following SXT re-extends the same
    //    field in place), but the dead path is not. --

    // asr w0, w1, #24 ; uxtb w0, w0 -- ASR S=8, UXTB C=8. NOT dead:
    // asr+uxtb yields w1[31:24]; dropping the asr (uxtb w0,w1) would
    // yield w1[7:0] -- a different value.
    asr_w(&code[0], 0, 1, 24);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // asr w0, w1, #4 ; uxtb w0, w0 -- ASR S=28, UXTB C=8 <= 28. NOT
    // dead (asr+uxtb yields w1[11:4], not w1[7:0]).
    asr_w(&code[0], 0, 1, 4);
    uxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // asr w0, w1, #4 ; and w0, w0, #0xff -- AND low-mask C=8. NOT dead.
    // It is the ASR+AND fold, though (ubfx w0, w1, #4, #8): asserted
    // by name.
    asr_w(&code[0], 0, 1, 4);
    and_w_ff(&code[4], 0, 0);
    assert(run_named_check(code, 8, kDeadSext) == 0);
    assert(run_named_check(code, 8, "ASR+AND foldable into UBFX") == 1);

    // asr x0, x1, #8 ; uxtw x0, w0 -- X-form ASR S=56, UXTW C=32 <= 56.
    // NOT dead. (The W-form zext check also does not fire: an X-form
    // ASR is not a W-form zero-extending producer.)
    asr_x(&code[0], 0, 1, 8);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: C_c > S_p (sign-extension partially survives). --

    // sxth w0, w1 ; uxtw x0, w0 -- S=16, C=32. UXTW preserves
    // bits 31..16 = sign(bit 15). Sign-ext NOT dead (it actually
    // shows up in the result). But the existing zext check fires
    // (P=32 <= C=32, redundant UXTW). One finding from zext side.
    sxth_w(&code[0], 0, 1);
    uxtw(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxth w0, w1 ; mov w0, w0 -- S=16, MOV W self C=32 > 16.
    // The existing zext check fires (P=32 <= C=32), not my new check.
    sxth_w(&code[0], 0, 1);
    mov_w_reg(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: Rd mismatch / Rn mismatch on consumer. --

    sxtb_w(&code[0], 0, 1);
    uxtb_w(&code[4], 5, 0);   // consumer Rd != sxt_rd
    assert(run_helper_check(code, 8) == 0);

    sxtb_w(&code[0], 0, 1);
    uxtb_w(&code[4], 0, 5);   // consumer Rn != sxt_rd
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // -- Negative: intervening instruction expires sxt state. --

    sxtb_w(&code[0], 0, 1);
    movz_w(&code[4], 5, 1);
    uxtb_w(&code[8], 0, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- General SBFM producers (beyond the SXT* aliases and ASR). --

    // sbfx w0, w1, #4, #8 ; sxtb w0, w0 -- the extracted 8-bit
    // field's sign is already replicated through bit 31 (S_p = 8 <=
    // S_c = 8, W matches).
    sbfx_w(&code[0], 0, 1, 4, 8);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sbfx w0, w1, #4, #8 ; sxth w0, w0 -- S_p = 8 <= S_c = 16: bit
    // 15 is a sign copy, so re-extending from it changes nothing.
    sbfx_w(&code[0], 0, 1, 4, 8);
    sxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sbfx w0, w1, #4, #12 ; sxtb w0, w0 -- S_p = 12 > S_c = 8: bit 7
    // is field data, the SXTB does real work. NOT redundant.
    sbfx_w(&code[0], 0, 1, 4, 12);
    sxtb_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // sbfiz w0, w1, #8, #8 ; sxth w0, w0 -- insertion shape: the
    // placed field tops out at bit 15, whose sign is replicated
    // upward (S_p = 16 <= S_c = 16).
    sbfiz_w(&code[0], 0, 1, 8, 8);
    sxth_w(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // sbfiz w0, w1, #24, #8 ; sxtb w0, w0 -- the placed field reaches
    // bit 31: no sign-replicated region remains (S = datasize), so
    // this is not a producer.
    sbfiz_w(&code[0], 0, 1, 24, 8);
    sxtb_w(&code[4], 0, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // sbfx w0, w1, #4, #8 ; sxtb x0, w0 -- width mismatch (W_p = 32,
    // W_c = 64). NOT redundant.
    sbfx_w(&code[0], 0, 1, 4, 8);
    sxtb_x(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Dead path with a general in-place low-field SBFX. --

    // sbfx w0, w0, #0, #5 ; and w0, w0, #0x1f -- in-place (immr = 0,
    // Rn == Rd) sign-extension of the low 5 bits, then a mask keeping
    // exactly those 5 bits: the sign-extension is dead.
    sbfx_w(&code[0], 0, 0, 0, 5);
    and_w_lowmask(&code[4], 0, 0, 5);
    assert(run_helper_check(code, 8) == 1);

    // sbfx w0, w1, #4, #5 ; and w0, w0, #0x1f -- the SBFX relocates
    // data (lsb != 0), so masking its sign region does not make it
    // removable. NOT flagged.
    sbfx_w(&code[0], 0, 1, 4, 5);
    and_w_lowmask(&code[4], 0, 0, 5);
    assert(run_helper_check(code, 8) == 0);
}

// ANDS (immediate) from raw (N, immr, imms) fields; Rd = 31 is TST.
static void ands_imm_raw(uint8_t out[4], int is64, unsigned rd, unsigned rn,
                         unsigned N, unsigned immr, unsigned imms)
{
    uint32_t op = (is64 ? 0xF2000000u : 0x72000000u)
        | ((N & 1u) << 22)
        | ((immr & 0x3Fu) << 16)
        | ((imms & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_and_ext_chain(void)
{
    uint8_t code[32];

    // -- Narrow, in place: C reads only bits P passes through, and
    //    overwrites P's destination, so it emits on the spot. --

    // and w8, w8, #0xff ; and w8, w8, #0x3f -> and w8, w8, #0x3f
    // (rustc's UTF-8 decoding).
    and_w_ff(&code[0], 8, 8);
    and_run(&code[4], 0, 8, 8, 0, 6);
    assert(run_named_check(code, 8, kAec) == 1);
    assert(run_helper_check(code, 8) == 1);

    // and w8, w9, #0xffff ; and w8, w8, #0x1ff -> and w8, w9, #0x1ff.
    and_w_ffff(&code[0], 8, 9);
    and_run(&code[4], 0, 8, 8, 0, 9);
    assert(run_named_check(code, 8, kAec) == 1);

    // sxtw x0, w1 ; sxtb w0, w0 -> sxtb w0, w1 (the .NET 11 post's
    // TruncateAfterWidening).
    sxtw_x(&code[0], 0, 1);
    sxtb_w(&code[4], 0, 0);
    assert(run_named_check(code, 8, kAec) == 1);
    assert(run_helper_check(code, 8) == 1);

    // uxth w8, w9 ; sxtb w8, w8 -> sxtb w8, w9: a mask passing bits
    // 15..0 feeds an extension reading 7..0.
    uxth_w(&code[0], 8, 9);
    sxtb_w(&code[4], 8, 8);
    assert(run_named_check(code, 8, kAec) == 1);

    // sxth w8, w9 ; and w8, w8, #0xff -> and w8, w9, #0xff.
    sxth_w(&code[0], 8, 9);
    and_w_ff(&code[4], 8, 8);
    assert(run_named_check(code, 8, kAec) == 1);

    // mov w2, w2 ; and w2, w2, #0xfffffff -> and w2, w2, #0xfffffff
    // (SpiderMonkey): the W read ignores what the MOV cleared.
    mov_w_reg(&code[0], 2, 2);
    and_run(&code[4], 0, 2, 2, 0, 28);
    assert(run_named_check(code, 8, kAec) == 1);

    // and x8, x9, #0xffffffff ; sxtw x8, w8 -> sxtw x8, w9. The
    // producer alone is also check_and_lo32_mov's respelling.
    and_x_ff32(&code[0], 8, 9);
    sxtw_x(&code[4], 8, 8);
    assert(run_named_check(code, 8, kAec) == 1);
    assert(run_helper_check(code, 8) == 2);

    // and x8, x9, #0xffffffffff ; ubfx x8, x8, #0, #36 -> ubfx x8, x9,
    // #0, #36: an X-form UBFM consumer inside the mask.
    and_run(&code[0], 1, 8, 9, 0, 40);
    ubfx_x(&code[4], 8, 8, 0, 36);
    assert(run_named_check(code, 8, kAec) == 1);

    // and w8, w9, #0xff ; ands w8, w8, #0xf -> ands w8, w9, #0xf: the
    // same value at the same width, so the same flags.
    and_w_ff(&code[0], 8, 9);
    ands_imm_raw(&code[4], 0, 8, 8, 0, 0, 3);
    assert(run_named_check(code, 8, kAec) == 1);

    // -- Narrow and merge, deferred: a C writing elsewhere needs P's
    //    destination dead, proved by a later overwrite. --

    // mov w0, w2 ; and x19, x0, #0x7fffffff -> and x19, x2, #0x7fffffff.
    mov_w_reg(&code[0], 0, 2);
    and_run(&code[4], 1, 19, 0, 0, 31);
    assert(run_named_reg_dead(code, 8, 0, kAec) == 1);
    assert(run_named_check(code, 8, kAec) == 0);    // no proof: silent

    // and w8, w9, #0xffff ; tst w8, #0x1ff -> tst w9, #0x1ff.
    and_w_ffff(&code[0], 8, 9);
    tst_w_run(&code[4], 8, 8);
    assert(run_named_reg_dead(code, 8, 8, kAec) == 1);

    // and w19, w8, #1 ; and w0, w19, #1 -> and w0, w8, #0x1: equal
    // masks, so C changes nothing -- but it writes elsewhere, and
    // with w19 dead the pair is one AND.
    and_run(&code[0], 0, 19, 8, 0, 1);
    and_run(&code[4], 0, 0, 19, 0, 1);
    assert(run_named_reg_dead(code, 8, 19, kAec) == 1);

    // A read of P's destination before any overwrite keeps P:
    // mov w0, w2 ; and x19, x0, #0x7fffffff ; add x1, x0, #1.
    mov_w_reg(&code[0], 0, 2);
    and_run(&code[4], 1, 19, 0, 0, 31);
    add_x_imm(&code[8], 1, 0, 1);
    assert(run_named_reg_dead(code, 12, 0, kAec) == 0);

    // -- Merge: two masks, one AND of their intersection. --

    // and w9, w20, #0xffffff00 ; and w9, w9, #0xffff
    //   -> and w9, w20, #0xff00.
    and_run(&code[0], 0, 9, 20, 8, 24);
    and_w_ffff(&code[4], 9, 9);
    assert(run_named_check(code, 8, kAec) == 1);

    // and x8, x21, #0xffffffff ; and x8, x8, #0xfffffffffffffffd
    //   -> and w8, w21, #0xfffffffd: only the W form encodes the
    //   intersection, and the W write zero-extends (clang).
    and_x_ff32(&code[0], 8, 21);
    and_run(&code[4], 1, 8, 8, 2, 63);
    assert(run_named_check(code, 8, kAec) == 1);
    assert(run_helper_check(code, 8) == 2);         // + and_lo32_mov

    // and w8, w9, #0xff ; and x10, x8, #0xff00ff00ff00ff
    //   -> and x10, x9, #0xff: an X read of a W result sees zeros above
    //   bit 31.
    and_w_ff(&code[0], 8, 9);
    and_imm_raw(&code[4], 1, 10, 8, 0, 0, 0x27);    // #0x00ff00ff00ff00ff
    assert(run_named_reg_dead(code, 8, 8, kAec) == 1);

    // and w8, w9, #0xf ; ands w8, w8, #0xff -> ands w8, w9, #0xf: an
    // in-place C that changes nothing is normally the redundant-
    // extension checks' to delete, but an ANDS owes its flags, so it
    // absorbs P instead.
    and_run(&code[0], 0, 8, 9, 0, 4);
    ands_imm_raw(&code[4], 0, 8, 8, 0, 0, 7);
    assert(run_named_check(code, 8, kAec) == 1);

    // -- Zero, re-extension, retarget. --

    // and w8, w9, #0xf0 ; and w8, w8, #0xf -> mov w8, #0.
    and_run(&code[0], 0, 8, 9, 4, 4);
    and_run(&code[4], 0, 8, 8, 0, 4);
    assert(run_named_check(code, 8, kAec) == 1);

    // sxtb w8, w9 ; sxtw x8, w8 -> sxtb x8, w9: a wider SXT at a
    // wider width re-extends P's field (not a no-op: the W producer
    // left bits 63..32 zero).
    sxtb_w(&code[0], 8, 9);
    sxtw_x(&code[4], 8, 8);
    assert(run_named_check(code, 8, kAec) == 1);

    // sxtb w9, w9 ; sxtw x8, w9 -> sxtb x8, w9, deferred on w9.
    sxtb_w(&code[0], 9, 9);
    sxtw_x(&code[4], 8, 9);
    assert(run_named_reg_dead(code, 8, 9, kAec) == 1);

    // sxtb w8, w9 ; and x10, x8, #0xffffffff -> sxtb w10, w9: the mask
    // keeps every bit the W producer wrote.
    sxtb_w(&code[0], 8, 9);
    and_x_ff32(&code[4], 10, 8);
    assert(run_named_reg_dead(code, 8, 8, kAec) == 1);

    // -- A chain of three: each link folds against the previous. --
    and_w_ffff(&code[0], 8, 8);
    and_w_ff(&code[4], 8, 8);
    and_run(&code[8], 0, 8, 8, 0, 4);
    assert(run_named_check(code, 12, kAec) == 2);

    // -- Negatives. --

    // In-place C that changes nothing: delete C, which the redundant-
    // extension checks report; this one stays out.
    and_w_ff(&code[0], 8, 8);
    and_w_ff(&code[4], 8, 8);
    assert(run_named_check(code, 8, kAec) == 0);
    assert(run_helper_check(code, 8) == 1);         // redundant zext
    and_w_ff(&code[0], 8, 9);
    and_w_ffff(&code[4], 8, 8);
    assert(run_named_check(code, 8, kAec) == 0);
    assert(run_helper_check(code, 8) == 1);
    sxtb_w(&code[0], 8, 9);
    sxth_w(&code[4], 8, 8);
    assert(run_named_check(code, 8, kAec) == 0);
    assert(run_helper_check(code, 8) == 1);         // redundant sext

    // An in-place SXT whose field an in-place zero-extension keeps:
    // check_redundant_sext's dead arm, not this check.
    sxth_w(&code[0], 0, 0);
    uxtb_w(&code[4], 0, 0);
    assert(run_named_check(code, 8, kAec) == 0);
    assert(run_named_check(code, 8, kDeadSext) == 1);

    // C reads a different register.
    and_w_ff(&code[0], 8, 9);
    and_run(&code[4], 0, 8, 10, 0, 4);
    assert(run_named_check(code, 8, kAec) == 0);

    // Not adjacent.
    and_w_ff(&code[0], 8, 9);
    nop_insn(&code[4]);
    and_run(&code[8], 0, 8, 8, 0, 4);
    assert(run_named_check(code, 12, kAec) == 0);

    // The intersection does not encode: and w8, w9, #0xf0f0f0f0 ;
    // and w8, w8, #0xffffff00 would need #0xf0f0f000.
    and_imm_raw(&code[0], 0, 8, 9, 0, 4, 0x33);     // #0xf0f0f0f0
    and_run(&code[4], 0, 8, 8, 8, 24);
    assert(run_named_check(code, 8, kAec) == 0);

    // An ANDS producer: its flags would go with it.
    ands_imm_raw(&code[0], 0, 8, 9, 0, 0, 7);
    and_run(&code[4], 0, 10, 8, 0, 4);
    assert(run_named_reg_dead(code, 8, 8, kAec) == 0);

    // A TST of an empty intersection still owes Z = 1, N = 0: there is
    // no MOV #0 for flags.
    and_run(&code[0], 0, 8, 9, 4, 4);
    tst_w_run(&code[4], 8, 3);
    assert(run_named_reg_dead(code, 8, 8, kAec) == 0);

    // An ANDS merge that only the W form encodes: N would move from
    // bit 63 to bit 31.
    and_x_ff32(&code[0], 8, 21);
    ands_imm_raw(&code[4], 1, 8, 8, 1, 62, 62);     // #0xfffffffffffffffd
    assert(run_named_check(code, 8, kAec) == 0);

    // An X mask reaching past a W SXT's field: sxtb w8, w9 ;
    // and x10, x8, #0xffff reads sign copies.
    sxtb_w(&code[0], 8, 9);
    and_run(&code[4], 1, 10, 8, 0, 16);
    assert(run_named_reg_dead(code, 8, 8, kAec) == 0);

    // A relocating producer (UBFX with lsb > 0) is not a mask.
    ubfx_w(&code[0], 8, 9, 4, 8);
    and_run(&code[4], 0, 8, 8, 0, 4);
    assert(run_named_check(code, 8, kAec) == 0);

    // AND to SP (Rd = 31 in AND-immediate) is not a consumer, and a
    // ZR source makes the producer a constant, not a mask.
    and_w_ff(&code[0], 8, 9);
    and_run(&code[4], 0, 31, 8, 0, 4);
    assert(run_named_check(code, 8, kAec) == 0);
    and_w_ff(&code[0], 8, 31);
    and_run(&code[4], 0, 8, 8, 0, 4);
    assert(run_named_check(code, 8, kAec) == 0);

    // A MOV consumer is a copy, the copy-chain checks' shape.
    and_w_ff(&code[0], 8, 9);
    mov_w_reg(&code[4], 10, 8);
    assert(run_named_reg_dead(code, 8, 8, kAec) == 0);

    // A branch onto C: the side entry reaches C without P, so C must
    // keep reading P's destination.
    b_(&code[0], 8);
    and_w_ff(&code[4], 8, 8);
    and_run(&code[8], 0, 8, 8, 0, 6);
    assert(run_buffer_check(code, 12) == 0);
    nop_insn(&code[0]);
    assert(run_buffer_check(code, 12) == 1);
}

static void test_redundant_cmp_after_s_variant(void)
{
    uint8_t code[32];

    // The dropped CMP's C differs from the flag-setter's, so where the
    // branch goes must not read the flags either (tools/rwfuzz ran the
    // drop into a target that did): adds w0, w1, w2 ; cmp w0, #0 ;
    // b.eq L ; cmp x9, #0 ; ret ; L: csel x3, x4, x5, hs ; ret -- then
    // with a compare at L.
    {
        const char *name = "redundant zero-CMP/TST after flag-setting ALU";
        adds_w(&code[0], 0, 1, 2);
        cmp_w_imm(&code[4], 0, 0);
        b_cond(&code[8], 0, 12);
        cmp_x_imm(&code[12], 9, 0);
        ret_(&code[16]);
        csel_x(&code[20], 3, 4, 5, 2);
        ret_(&code[24]);
        assert(run_named_zb_check(code, 28, name) == 0);
        cmp_x_imm(&code[20], 6, 0);
        assert(run_named_zb_check(code, 28, name) == 1);
    }

    // -- Positive cases: each fires BOTH the new redundant-CMP finding
    //    AND the existing CMP+B.cond -> CBZ finding, so expect 2. --

    // adds w0, w1, w2 ; cmp w0, #0 ; b.eq +8 ; ret.
    adds_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // subs w0, w1, w2 ; cmp w0, #0 ; b.ne +8 ; ret.
    subs_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 1, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // ands w0, w1, w2 ; cmp w0, #0 ; b.eq +8 ; ret.
    ands_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // bics w0, w1, w2 ; cmp w0, #0 ; b.eq +8 ; ret.
    bics_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // X-form: subs x5, x1, x2 ; cmp x5, #0 ; b.eq +8 ; ret.
    subs_x(&code[0], 5, 1, 2);
    cmp_x_imm(&code[4], 5, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // TST form: adds w0, w1, w2 ; tst w0, w0 ; b.eq +8 ; ret.
    adds_w(&code[0], 0, 1, 2);
    tst_w_reg(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // CMP-with-XZR form: adds w0, w1, w2 ; cmp w0, wzr ; b.eq +8 ; ret.
    adds_w(&code[0], 0, 1, 2);
    cmp_w_reg(&code[4], 0, 31);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // CMN-with-XZR form: adds w0, w1, w2 ; cmn w0, wzr ; b.eq +8 ; ret.
    // Inherited from decode_zero_test: the CMN spelling recomputes the
    // same Z bit, so it is just as redundant after an S-variant ALU.
    adds_w(&code[0], 0, 1, 2);
    cmn_w_reg(&code[4], 0, 31);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // -- Negative for THIS check: non-S-variant ADD. The redundant-CMP
    //    finding needs an S-variant producer, but the pattern is now
    //    check_zero_cmp_to_s_variant's positive (-> adds + drop the
    //    cmp), so the 2 here are its finding plus the CBZ fold. --

    // add w0, w1, w2 (no flag set) ; cmp w0, #0 ; b.eq ; ret.
    add_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // -- Negative: CMP of a different register. --

    // adds w0, w1, w2 ; cmp w5, #0 ; b.eq ; ret -- existing fires for
    // CMP w5 + B.EQ; mine doesn't (Rn != sv_rd).
    adds_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 5, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 1);

    // -- Negative: intervening instruction expires sv_active. --

    // adds w0, w1, w2 ; movz w5, #1 ; cmp w0, #0 ; b.eq ; ret -- the
    // intervening MOV breaks the sv chain. Existing CMP+B.EQ still
    // fires (1 finding).
    adds_w(&code[0], 0, 1, 2);
    movz_w(&code[4], 5, 1);
    cmp_w_imm(&code[8], 0, 0);
    b_cond(&code[12], 0, 8);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 1);

    // -- Negative for redundant-CMP, but positive for sign-bit fold:
    //    adds w0, w1, w2 ; cmp w0, #0 ; b.lt ; ret. The redundant-CMP
    //    check requires B.EQ/B.NE and doesn't fire here (the CMP
    //    legitimately clears V so B.LT tests sign, not signed-overflow).
    //    The CMP-zero+B.LT -> TBNZ-on-sign-bit check DOES fire (the
    //    rewrite is sound: ADDS already set bit 31 = sign of result). --
    adds_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 11 /* LT */, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 1);

    // -- Negative: downstream reads NZCV (adcs after B.eq) -- both
    //    pendings suppressed by liveness scan. --

    // adds w0, w1, w2 ; cmp w0, #0 ; b.eq ; adcs w5, w6, w7.
    adds_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    adcs_w(&code[12], 5, 6, 7);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 0);

    // -- Negative: S-variant writes to XZR (CMN/CMP/TST alias);
    //    sv_active not opened. --

    // adds wzr, w1, w2 ; cmp w0, #0 ; b.eq ; ret -- the first instr
    // is really CMN-like (Rd=31); existing CMP+B.EQ still fires.
    adds_w(&code[0], 31, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    // The Rd = 31 head is a compare whose flags the next compare
    // discards, so check_dead_compare reports it too; name the check
    // under test.
    assert(run_named_zb_check(code, 16,
        "compare-zero branch foldable into CBZ/CBNZ") == 1);

    // -- Negative: width mismatch (W S-variant, X CMP). --

    // adds w0, w1, w2 ; cmp x0, #0 ; b.eq -- mine doesn't fire because
    // CMP's sf differs from ADDS's sf. Existing CMP+B.EQ on X still
    // fires.
    adds_w(&code[0], 0, 1, 2);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 1);

    // -- Negative: lone S-variant; CMP without B.cond; etc. --

    // adds w0, w1, w2 ; ret -- nothing follows. No finding from either.
    adds_w(&code[0], 0, 1, 2);
    ret_(&code[4]);
    assert(run_zb_check(code, 8) == 0);

    // adds w0, w1, w2 ; cmp w0, #0 ; ret -- CMP not followed by
    // B.EQ/B.NE; sv_cmp_active expires; neither check fires.
    adds_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 0);
}

static void test_zero_cmp_to_s_variant(void)
{
    uint8_t code[32];

    // -- Positives: each fires BOTH the S-variant finding AND the
    //    existing CMP/TST + B.cond -> CBZ finding, so expect 2. The
    //    W shifted-register ADD case lives in the sibling's tests. --

    // sub x0, x1, x2 ; cmp x0, #0 ; b.ne +8 ; ret -> subs x0, x1, x2.
    sub_x(&code[0], 0, 1, 2);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 1, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // Immediate form: add x0, x1, #16 ; cmp x0, #0 ; b.eq ; ret
    //   -> adds x0, x1, #16.
    add_x_imm(&code[0], 0, 1, 16);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // Extended-register form: add x0, x1, w2, uxtw ; cmp x0, #0 ;
    // b.eq ; ret -> adds x0, x1, w2, uxtw.
    write_le32(&code[0], 0x8B200000u | (2u << 16) | (2u << 13)
        | (1u << 5) | 0u);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // AND + TST consumer: and w0, w1, w2 ; tst w0, w0 ; b.eq ; ret
    //   -> ands w0, w1, w2 (flag-exact: both TST and ANDS pin
    //   C = V = 0).
    and_w(&code[0], 0, 1, 2);
    write_le32(&code[4], 0x6A00001Fu | (0u << 16) | (0u << 5));
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // BIC: bic w0, w1, w2 ; cmp w0, #0 ; b.ne ; ret -> bics w0, w1, w2.
    bic_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 1, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // NEG alias: sub x0, xzr, x1 ; cmp x0, #0 ; b.eq ; ret
    //   -> negs x0, x1 (the flag-setting NEG spelling).
    sub_x(&code[0], 0, 31, 1);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // -- Negatives: only the CBZ fold (or nothing) fires. --

    // CMP of a different register (mine needs Rn == the ALU's Rd).
    add_x(&code[0], 0, 1, 2);
    cmp_x_imm(&code[4], 5, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 1);

    // Width mismatch (W ALU, X CMP).
    add_w(&code[0], 0, 1, 2);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 1);

    // ADD #0 is check_add_sub_zero's shape, not a fold candidate; the
    // 2 here are its finding plus the CBZ fold.
    add_x_imm(&code[0], 0, 1, 0);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // B.LT consumer: mine needs B.EQ/B.NE (the 1 is the sign-bit
    // TBZ/TBNZ fold's).
    add_x(&code[0], 0, 1, 2);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 11, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 1);

    // Downstream NZCV reader (adcs after the branch): both scans
    // suppress; nothing fires.
    add_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 8);
    adcs_w(&code[12], 5, 6, 7);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 0);

    // A flag-neutral instruction between the ALU and the CMP rides
    // in the gap; the fold fires alongside the CBZ one.
    add_w(&code[0], 0, 1, 2);
    movz_w(&code[4], 5, 1);
    cmp_w_imm(&code[8], 0, 0);
    b_cond(&code[12], 0, 8);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 2);

    // CMP with no branch: RET is a PCS boundary, so the flags die
    // and the fold fires on its own.
    add_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    ret_(&code[8]);
    assert(run_zb_check(code, 12) == 1);

    // CSEL.EQ consumer (reads Z only; a logical producer's CMP
    // rewrite alters just C): the scan passes it and the RET emits.
    and_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    csel_w(&code[8], 3, 4, 5, 0);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 1);

    // A B.cond the scan passes leaves with the altered bits live on its
    // taken edge, so they must die there too (tools/rwfuzz found the
    // fold without that proof): add x0, x1, x2 ; cmp x0, #0 ; b.eq L ;
    // cmp x9, #0 ; ret ; L: csel x3, x4, x5, hs ; ret. The target's
    // HS reads the C the ADDS would compute: nothing fires (the CBZ
    // fold, which proves all four flags dead there, refuses too).
    add_x(&code[0], 0, 1, 2);
    cmp_x_imm(&code[4], 0, 0);
    b_cond(&code[8], 0, 12);
    cmp_x_imm(&code[12], 9, 0);
    ret_(&code[16]);
    csel_x(&code[20], 3, 4, 5, 2);
    ret_(&code[24]);
    assert(run_zb_check(code, 28) == 0);
    // An EQ there reads only Z, which the ADDS computes alike: the fold
    // fires, alone.
    csel_x(&code[20], 3, 4, 5, 0);
    assert(run_zb_check(code, 28) == 1);
    assert(run_named_zb_check(code, 28,
        "ADD/SUB/AND/BIC + zero-CMP foldable to S-variant") == 1);

    // CSEL.HI reads C, which the CMP-to-ANDS rewrite flips: discard.
    and_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    csel_w(&code[8], 3, 4, 5, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 0);

    // CSEL.GE reads V, real for an arithmetic S-variant: discard.
    add_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    csel_w(&code[8], 3, 4, 5, 10);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 0);

    // B.GE after a logical producer passes (ANDS pins V = 0 exactly
    // like the CMP); the sign-branch TBZ fold fires too.
    and_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    b_cond(&code[8], 10, 8);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 2);

    // CCMP.EQ: a safe conditional read that then rewrites all of
    // NZCV -- the proof completes at the CCMP itself.
    and_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 0, 0);
    ccmp_reg(&code[8], 0, 1, 3, 4, 0, 0);
    ret_(&code[12]);
    assert(run_zb_check(code, 16) == 1);

    // A flags writer in the gap kills the pending ALU (the relocated
    // flag-setting would be observed): only the CBZ fold fires.
    add_w(&code[0], 0, 1, 2);
    cmp_w_imm(&code[4], 5, 0);
    cmp_w_imm(&code[8], 0, 0);
    b_cond(&code[12], 0, 8);
    ret_(&code[16]);
    // The gap's compare is dead in its own right (check_dead_compare
    // reports it), so name the check under test.
    assert(run_named_zb_check(code, 20,
        "compare-zero branch foldable into CBZ/CBNZ") == 1);

    // A gap instruction overwriting Rd breaks the pattern (the zero
    // test reads the newer value).
    add_w(&code[0], 0, 1, 2);
    movz_w(&code[4], 0, 7);
    cmp_w_imm(&code[8], 0, 0);
    b_cond(&code[12], 0, 8);
    ret_(&code[16]);
    DECIDED_BRANCHES_UNCOUNTED(DEAD_WRITES_UNCOUNTED(
        assert(run_zb_check(code, 20) == 1);););

    // A read-modify-write of Rd in the gap breaks it just the same
    // (EOR is not itself a producer, so nothing reopens the slot):
    // only the CBZ fold fires.
    add_w(&code[0], 0, 1, 2);
    write_le32(&code[4],
        0x4A000000u | (3u << 16) | (0u << 5) | 0u);    // eor w0, w0, w3
    cmp_w_imm(&code[8], 0, 0);
    b_cond(&code[12], 0, 8);
    ret_(&code[16]);
    assert(run_zb_check(code, 20) == 1);

    // Three gap instructions exceed ZS_GAP_MAX: only the CBZ fold.
    {
        uint8_t long_code[32];
        add_w(&long_code[0], 0, 1, 2);
        movz_w(&long_code[4], 5, 1);
        movz_w(&long_code[8], 6, 1);
        movz_w(&long_code[12], 7, 1);
        cmp_w_imm(&long_code[16], 0, 0);
        b_cond(&long_code[20], 0, 8);
        ret_(&long_code[24]);
        assert(run_zb_check(long_code, 28) == 1);
    }

    // Flag-exact spelling (AND + TST pins C = V = 0 on both sides)
    // emits immediately, indifferent even to a C reader after it.
    and_w(&code[0], 0, 1, 2);
    write_le32(&code[4], 0x6A00001Fu | (0u << 16) | (0u << 5));
    csel_w(&code[8], 3, 4, 5, 8);
    ret_(&code[12]);
    DECIDED_SELECTS_UNCOUNTED(assert(run_zb_check(code, 16) == 1););
}

// CMP Rn, Rm, LSL #amt (X-form): SUBS ZR with a non-zero inline
// shift, for the shift-match tests. The plain forms reuse the
// existing cmp_x_reg / cmp_w_reg encoders.
static void cmp_x_reg_lsl(uint8_t out[4], unsigned rn, unsigned rm,
                          unsigned amt)
{
    write_le32(out, 0xEB00001Fu | ((rm & 0x1Fu) << 16)
        | ((amt & 0x3Fu) << 10) | ((rn & 0x1Fu) << 5));
}

static void test_sub_cmp_fold(void)
{
    uint8_t code[16];

    // SUB-first order: sub x0, x1, x2 ; cmp x1, x2
    //   -> subs x0, x1, x2 (flag; NZCV is bit-identical, so no
    //   liveness gating -- the finding emits at the pair).
    sub_x(&code[0], 0, 1, 2);
    cmp_x_reg(&code[4], 1, 2);
    assert(run_helper_check(code, 8) == 1);

    // CMP-first order: cmp x1, x2 ; sub x0, x1, x2 -> subs x0, x1, x2.
    cmp_x_reg(&code[0], 1, 2);
    sub_x(&code[4], 0, 1, 2);
    assert(run_helper_check(code, 8) == 1);

    // W-form.
    sub_w(&code[0], 0, 1, 2);
    cmp_w_reg(&code[4], 1, 2);
    assert(run_helper_check(code, 8) == 1);

    // Shifted operands must match exactly: sub x0, x1, x2, lsl #3 ;
    // cmp x1, x2, lsl #3 -> subs x0, x1, x2, lsl #3.
    write_le32(&code[0], 0xCB000000u | (2u << 16) | (3u << 10)
        | (1u << 5) | 0u);
    cmp_x_reg_lsl(&code[4], 1, 2, 3);
    assert(run_helper_check(code, 8) == 1);

    // Immediate form: sub x0, x1, #16 ; cmp x1, #16
    //   -> subs x0, x1, #16.
    sub_x_imm(&code[0], 0, 1, 16);
    cmp_x_imm(&code[4], 1, 16);
    assert(run_helper_check(code, 8) == 1);

    // Extended-register form: sub x0, x1, w2, uxtw ;
    // cmp x1, w2, uxtw -> subs x0, x1, w2, uxtw.
    write_le32(&code[0], 0xCB200000u | (2u << 16) | (2u << 13)
        | (1u << 5) | 0u);
    write_le32(&code[4], 0xEB20001Fu | (2u << 16) | (2u << 13)
        | (1u << 5));
    assert(run_helper_check(code, 8) == 1);

    // NEG alias: neg x0, x2 (sub x0, xzr, x2) ; cmp xzr, x2
    //   -> negs x0, x2.
    sub_x(&code[0], 0, 31, 2);
    cmp_x_reg(&code[4], 31, 2);
    assert(run_helper_check(code, 8) == 1);

    // Chain sharing the CMP: sub ; cmp ; sub -- the CMP closes the
    // SUB-first pair and still opens for the CMP-first pair; both
    // folds report.
    sub_x(&code[0], 0, 1, 2);
    cmp_x_reg(&code[4], 1, 2);
    sub_x(&code[8], 5, 1, 2);
    assert(run_helper_check(code, 12) == 2);

    // -- Negatives. --

    // SUB-first with Rd == Rn: the CMP read the difference, not the
    // original operand.
    sub_x(&code[0], 1, 1, 2);
    cmp_x_reg(&code[4], 1, 2);
    assert(run_helper_check(code, 8) == 0);

    // SUB-first with Rd == Rm.
    sub_x(&code[0], 2, 1, 2);
    cmp_x_reg(&code[4], 1, 2);
    assert(run_helper_check(code, 8) == 0);

    // CMP-first with Rd == Rn is fine: the CMP wrote nothing.
    cmp_x_reg(&code[0], 1, 2);
    sub_x(&code[4], 1, 1, 2);
    assert(run_helper_check(code, 8) == 1);

    // Reversed compare operands: subtraction is not symmetric.
    sub_x(&code[0], 0, 1, 2);
    cmp_x_reg(&code[4], 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // Shift amount mismatch.
    sub_x(&code[0], 0, 1, 2);
    cmp_x_reg_lsl(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // Immediate mismatch.
    sub_x_imm(&code[0], 0, 1, 16);
    cmp_x_imm(&code[4], 1, 8);
    assert(run_helper_check(code, 8) == 0);

    // Width mismatch.
    sub_w(&code[0], 0, 1, 2);
    cmp_x_reg(&code[4], 1, 2);
    assert(run_helper_check(code, 8) == 0);

    // SUBS producer: not this fold's shape (nothing to S-ify), but
    // the compare is redundant -- check_subs_cmp_redundant fires
    // instead, so the pair still reports exactly once.
    write_le32(&code[0], 0xEB000000u | (2u << 16) | (1u << 5) | 0u);
    cmp_x_reg(&code[4], 1, 2);
    assert(run_helper_check(code, 8) == 1);

    // Intervening instruction breaks adjacency.
    sub_x(&code[0], 0, 1, 2);
    movz_x(&code[4], 5, 1, 0);
    cmp_x_reg(&code[8], 1, 2);
    assert(run_helper_check(code, 12) == 0);

    // -- ADD + CMN family: CMN Rn, Rm is ADDS ZR, Rn, Rm, the
    //    identical addition, so the same bit-identical-flags
    //    argument applies. --

    // ADD-first: add x0, x1, x2 ; cmn x1, x2 -> adds x0, x1, x2.
    add_x(&code[0], 0, 1, 2);
    write_le32(&code[4], 0xAB00001Fu | (2u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 1);

    // CMN-first: cmn x1, x2 ; add x0, x1, x2 -> adds x0, x1, x2.
    write_le32(&code[0], 0xAB00001Fu | (2u << 16) | (1u << 5));
    add_x(&code[4], 0, 1, 2);
    assert(run_helper_check(code, 8) == 1);

    // Immediate form: add x0, x1, #16 ; cmn x1, #16
    //   -> adds x0, x1, #16.
    add_x_imm(&code[0], 0, 1, 16);
    write_le32(&code[4], 0xB100001Fu | (16u << 10) | (1u << 5));
    assert(run_helper_check(code, 8) == 1);

    // Swapped commutative operands: cmn x2, x1 after add x0, x1, x2
    // sums the same values, so all four flags match adds x0, x1, x2.
    add_x(&code[0], 0, 1, 2);
    write_le32(&code[4], 0xAB00001Fu | (1u << 16) | (2u << 5));
    assert(run_helper_check(code, 8) == 1);

    // Swapped, compare-first order: cmn x2, x1 ; add x0, x1, x2.
    write_le32(&code[0], 0xAB00001Fu | (1u << 16) | (2u << 5));
    add_x(&code[4], 0, 1, 2);
    assert(run_helper_check(code, 8) == 1);

    // W-form swap.
    add_w(&code[0], 0, 1, 2);
    write_le32(&code[4], 0x2B00001Fu | (1u << 16) | (2u << 5));
    assert(run_helper_check(code, 8) == 1);

    // The swap needs plain operands: a shifted ADD sums different
    // values than the swapped plain CMN (x1 + (x2 << 1) vs x2 + x1).
    write_le32(&code[0], 0x8B000400u | (2u << 16) | (1u << 5));
    write_le32(&code[4], 0xAB00001Fu | (1u << 16) | (2u << 5));
    assert(run_helper_check(code, 8) == 0);

    // Subtraction does not commute: sub + swapped cmp never folds.
    sub_x(&code[0], 0, 1, 2);
    write_le32(&code[4], 0xEB00001Fu | (1u << 16) | (2u << 5));
    assert(run_helper_check(code, 8) == 0);

    // ADD-first aliasing applies to the swap too: the CMN read the
    // sum.
    add_x(&code[0], 1, 1, 2);
    write_le32(&code[4], 0xAB00001Fu | (1u << 16) | (2u << 5));
    assert(run_helper_check(code, 8) == 0);

    // Cross-family: ADD + CMP of the same operands is a different
    // computation (the compare subtracts); never folds.
    add_x(&code[0], 0, 1, 2);
    cmp_x_reg(&code[4], 1, 2);
    assert(run_helper_check(code, 8) == 0);

    // SUB + CMN likewise.
    sub_x(&code[0], 0, 1, 2);
    write_le32(&code[4], 0xAB00001Fu | (2u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 0);

    // ADD-first aliasing: the CMN read the sum, not the operand.
    add_x(&code[0], 1, 1, 2);
    write_le32(&code[4], 0xAB00001Fu | (2u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 0);

    // Immediate 0 is excluded across the family: the pair is
    // degenerate and the ADD side's MOV-from-SP alias must not gain
    // an "s" (add x0, sp, #0 renders as mov x0, sp).
    write_le32(&code[0], 0x91000000u | (31u << 5) | 0u);
    write_le32(&code[4], 0xB100001Fu | (31u << 5));
    assert(run_helper_check(code, 8) == 0);
}

// check_dead_compare's finding name; several tests in this file share
// a window with it and count by name rather than in bulk.
#define DC_NAME "compare whose flags are overwritten unread"

static void test_subs_cmp_redundant(void)
{
    uint8_t code[12];

    // subs x0, x1, x2 ; cmp x1, x2: the producer already set exactly
    // these flags; the compare is dropped outright.
    write_le32(&code[0], 0xEB000000u | (2u << 16) | (1u << 5) | 0u);
    write_le32(&code[4], 0xEB00001Fu | (2u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 1);

    // ADDS + CMN family.
    write_le32(&code[0], 0xAB000000u | (2u << 16) | (1u << 5) | 0u);
    write_le32(&code[4], 0xAB00001Fu | (2u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 1);

    // The swapped CMN matches too (commutative sum).
    write_le32(&code[0], 0xAB000000u | (2u << 16) | (1u << 5) | 0u);
    write_le32(&code[4], 0xAB00001Fu | (1u << 16) | (2u << 5));
    assert(run_helper_check(code, 8) == 1);

    // Immediate form: subs x0, x1, #16 ; cmp x1, #16.
    write_le32(&code[0], 0xF1000000u | (16u << 10) | (1u << 5) | 0u);
    write_le32(&code[4], 0xF100001Fu | (16u << 10) | (1u << 5));
    assert(run_helper_check(code, 8) == 1);

    // An adjacent duplicate compare is the Rd = 31 producer case.
    // This is the one window check_dead_compare also sees: it calls
    // the FIRST compare dead where this check calls the second
    // redundant. Both rewrites are correct, so both fire.
    cmp_x_reg(&code[0], 1, 2);
    cmp_x_reg(&code[4], 1, 2);
    assert(run_named_check(code, 8,
        "SUBS + CMP of identical operands: redundant compare") == 1);
    assert(run_named_check(code, 8, DC_NAME) == 1);

    // W-form.
    write_le32(&code[0], 0x6B000000u | (2u << 16) | (1u << 5) | 0u);
    write_le32(&code[4], 0x6B00001Fu | (2u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 1);

    // The compare reads the producer's destination: not the original
    // operands, so nothing is redundant.
    write_le32(&code[0], 0xEB000000u | (2u << 16) | (1u << 5) | 1u);
    write_le32(&code[4], 0xEB00001Fu | (2u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 0);

    // Cross-family: SUBS + CMN of the same operands compares a
    // different computation.
    write_le32(&code[0], 0xEB000000u | (2u << 16) | (1u << 5) | 0u);
    write_le32(&code[4], 0xAB00001Fu | (2u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 0);

    // The swapped CMP never matches: subtraction does not commute.
    write_le32(&code[0], 0xEB000000u | (2u << 16) | (1u << 5) | 0u);
    write_le32(&code[4], 0xEB00001Fu | (1u << 16) | (2u << 5));
    assert(run_helper_check(code, 8) == 0);

    // Different operands: a genuine second compare.
    write_le32(&code[0], 0xEB000000u | (2u << 16) | (1u << 5) | 0u);
    write_le32(&code[4], 0xEB00001Fu | (3u << 16) | (1u << 5));
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction breaks adjacency (the gapped pair is
    // check_value_recompute's: nothing between touched the flags).
    write_le32(&code[0], 0xEB000000u | (2u << 16) | (1u << 5) | 0u);
    movz_x(&code[4], 5, 1, 0);
    write_le32(&code[8], 0xEB00001Fu | (2u << 16) | (1u << 5));
    assert(run_named_check(code, 12,
        "SUBS + CMP of identical operands: redundant compare") == 0);
    assert(run_named_check(code, 12,
        "register already holds the recomputed value") == 1);
}

// check_dead_compare reports through armlint_advance_pending_dc,
// which fires on the OVERWRITING instruction, so several of these
// fragments also trip neighbouring flag checks; run_named_check keeps
// the count honest.
static void test_dead_compare(void)
{
    uint8_t code[160];

    // -- Positive: two compares back to back. The first writes flags
    //    the second throws away before anything reads them. --
    cmp_x_imm(&code[0], 1, 8);
    cmp_x_imm(&code[4], 1, 6);
    assert(run_named_check(code, 8, DC_NAME) == 1);

    // A run of three yields two: each compare but the last is dead.
    cmp_x_imm(&code[0], 1, 8);
    cmp_x_imm(&code[4], 1, 6);
    cmp_x_imm(&code[8], 1, 4);
    assert(run_named_check(code, 12, DC_NAME) == 2);

    // -- Positive: flag-neutral instructions in between do not matter.
    cmp_x_imm(&code[0], 1, 8);
    movz_x(&code[4], 9, 3, 0);
    movz_x(&code[8], 10, 4, 0);
    cmp_x_imm(&code[12], 1, 6);
    assert(run_named_check(code, 16, DC_NAME) == 1);

    // -- Positive: the killer needs only to write all of NZCV; an
    //    S-variant with a live destination does that. --
    cmp_x_imm(&code[0], 1, 8);
    subs_w_imm(&code[4], 3, 4, 7);
    assert(run_named_check(code, 8, DC_NAME) == 1);

    // -- Positive: TST is a compare too (ANDS into the zero register).
    tst_w_reg(&code[0], 1, 2);
    cmp_x_imm(&code[4], 1, 6);
    assert(run_named_check(code, 8, DC_NAME) == 1);

    // -- Positive: CCMP has no destination at all, so a CCMP whose
    //    flags are discarded is equally dead. --
    ccmp_reg(&code[0], 1, 1, 1, 2, 0, 0);
    cmp_x_imm(&code[4], 1, 6);
    assert(run_named_check(code, 8, DC_NAME) == 1);

    // -- Positive: FCMP is not reported itself, but it does overwrite
    //    all four flags, so it retires a preceding compare. --
    cmp_x_imm(&code[0], 1, 8);
    write_le32(&code[4], 0x1E602000u | (1u << 16) | (0u << 5));  // fcmp d0, d1
    assert(run_named_check(code, 8, DC_NAME) == 1);

    // -- Negative: a reader between the two compares. --
    cmp_x_imm(&code[0], 1, 8);
    b_cond(&code[4], 0, 8);                  // b.eq
    cmp_x_imm(&code[8], 1, 6);
    assert(run_named_check(code, 12, DC_NAME) == 0);

    cmp_x_imm(&code[0], 1, 8);
    csel_x(&code[4], 0, 1, 2, 0);
    cmp_x_imm(&code[8], 1, 6);
    assert(run_named_check(code, 12, DC_NAME) == 0);

    // A CCMP reads the flags it conditionally rewrites, so it never
    // proves a preceding compare dead -- it only opens its own.
    cmp_x_imm(&code[0], 1, 8);
    ccmp_reg(&code[4], 1, 1, 1, 2, 0, 0);
    assert(run_named_check(code, 8, DC_NAME) == 0);

    // -- Negative: the terminators. A call and a return both leave
    //    NZCV undefined under the PCS, which is enough for the folds
    //    that keep the compare but not for deleting it outright. --
    cmp_x_imm(&code[0], 1, 8);
    bl_(&code[4], 8);
    assert(run_named_check(code, 8, DC_NAME) == 0);

    cmp_x_imm(&code[0], 1, 8);
    ret_(&code[4]);
    assert(run_named_check(code, 8, DC_NAME) == 0);

    // -- Negative: an unsafe terminator ends the scan; the flags may
    //    be live at a target the scan does not follow. --
    cmp_x_imm(&code[0], 1, 8);
    b_(&code[4], 8);
    cmp_x_imm(&code[8], 1, 6);
    assert(run_named_check(code, 12, DC_NAME) == 0);

    cmp_x_imm(&code[0], 1, 8);
    cbz_w(&code[4], 0, 8);
    cmp_x_imm(&code[8], 1, 6);
    assert(run_named_check(code, 12, DC_NAME) == 0);

    // -- Negative: an S-variant keeping its result is not a compare.
    //    Dropping its S bit is size- and cycle-neutral, so the check
    //    stays out of that half of the family. --
    subs_w_imm(&code[0], 3, 4, 7);
    cmp_x_imm(&code[4], 1, 6);
    assert(run_named_check(code, 8, DC_NAME) == 0);

    // -- Negative: an FCMP is destination-free but excluded, because
    //    deleting it would also drop the FPSR exception bits it sets.
    write_le32(&code[0], 0x1E602000u | (1u << 16) | (0u << 5));  // fcmp d0, d1
    cmp_x_imm(&code[4], 1, 6);
    assert(run_named_check(code, 8, DC_NAME) == 0);

    // -- Negative: the window expires. LIVENESS_WINDOW is 32, so a
    //    compare 33 flag-neutral instructions ahead of the overwrite
    //    is never proven. --
    cmp_x_imm(&code[0], 1, 8);
    for (unsigned i = 0; i < 33; i++) {
        movz_x(&code[4 + 4 * i], 9, (uint16_t)(i + 1), 0);
    }
    cmp_x_imm(&code[4 + 4 * 33], 1, 6);
    assert(run_named_check(code, 4 + 4 * 33 + 4, DC_NAME) == 0);

    // The same fragment one instruction shorter still resolves.
    cmp_x_imm(&code[0], 1, 8);
    for (unsigned i = 0; i < 31; i++) {
        movz_x(&code[4 + 4 * i], 9, (uint16_t)(i + 1), 0);
    }
    cmp_x_imm(&code[4 + 4 * 31], 1, 6);
    assert(run_named_check(code, 4 + 4 * 31 + 4, DC_NAME) == 1);

    // -- Negative: an isolated compare at end of region proves
    //    nothing; the flush must discard it rather than emit. --
    cmp_x_imm(&code[0], 1, 8);
    assert(run_named_check(code, 4, DC_NAME) == 0);
}

static void test_add_sub_zero(void)
{
    uint8_t code[12];

    // -- Positive: Rd != Rn, equivalent to MOV. --

    // add w0, w1, #0
    add_w_imm(&code[0], 0, 1, 0);
    assert(run_helper_check(code, 4) == 1);

    // sub w0, w1, #0
    sub_w_imm(&code[0], 0, 1, 0);
    assert(run_helper_check(code, 4) == 1);

    // add x5, x6, #0 -- X-form.
    add_x_imm(&code[0], 5, 6, 0);
    assert(run_helper_check(code, 4) == 1);

    // sub x5, x6, #0
    sub_x_imm(&code[0], 5, 6, 0);
    assert(run_helper_check(code, 4) == 1);

    // -- Positive: Rd == Rn, completely no-op. --

    // sub x3, x3, #0
    sub_x_imm(&code[0], 3, 3, 0);
    assert(run_helper_check(code, 4) == 1);

    // add w0, w0, #0 still zeroes bits 32..63, so it is a no-op only
    // where they are already known zero (tools/rwfuzz ran the deletion
    // from an x0 with its top half set): mov w0, w1 ; add w0, w0, #0.
    add_w_imm(&code[0], 0, 0, 0);
    assert(run_helper_check(code, 4) == 0);
    mov_w_reg(&code[0], 0, 1);
    add_w_imm(&code[4], 0, 0, 0);
    assert(run_named_check(code, 8, "ADD/SUB #0 is redundant") == 1);

    // -- Negative: imm != 0. --

    // add w0, w1, #1
    add_w_imm(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: Rd = 31 (SP encoding -- MOV-to-SP alias). --

    // add sp, x1, #0
    add_x_imm(&code[0], 31, 1, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: Rn = 31 (SP encoding -- MOV-from-SP alias). --

    // add x0, sp, #0
    add_x_imm(&code[0], 0, 31, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: ADDS (S=1, flag-setting) -- intentional zero-test
    //    that also writes Rd. --

    // adds w0, w1, #0
    subs_w_imm(&code[0], 0, 1, 0);   // SUBS form; same logic for ADDS
    // (We don't have an adds_w_imm helper; SUBS form proves the
    // negative case since both S-variants of imm have S=1 set.)
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: shifted-register ADD (not the immediate form). --

    // add w0, w1, w2 -- not flagged by this check.
    add_w(&code[0], 0, 1, 2);
    assert(run_helper_check(code, 4) == 0);

    // -- Two adjacent: each fires independently. --

    add_w_imm(&code[0], 0, 1, 0);
    sub_w_imm(&code[4], 2, 3, 0);
    assert(run_helper_check(code, 8) == 2);

    // -- Negative: ADRP+ADD #0 page-relative addressing pair (linker
    //    resolved offset to 0); not actionable without re-linking. --

    // adrp x8, 1 ; add x8, x8, #0
    adrp_x(&code[0], 8, 1);
    add_x_imm(&code[4], 8, 8, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Positive: ADRP+ADD #0 with Rd != Rn -- not the canonical
    //    addressing pair, so still flagged. --

    // adrp x8, 1 ; add x9, x8, #0
    adrp_x(&code[0], 8, 1);
    add_x_imm(&code[4], 9, 8, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: ADRP+(intervening MOV)+ADD #0 -- strict adjacency
    //    means the ADD is no longer protected by the ADRP. --

    adrp_x(&code[0], 8, 1);
    movz_x(&code[4], 5, 1, 0);   // intervening
    add_x_imm(&code[8], 8, 8, 0);
    assert(run_helper_check(code, 12) == 1);
}

static void test_self_op(void)
{
    uint8_t code[8];

    // -- Positive: identity AND/ORR (Rd != Rn). --

    // and w0, w1, w1 -> mov w0, w1
    and_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // orr w0, w1, w1 -> mov w0, w1
    orr_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // and x5, x6, x6 -> mov x5, x6 (X-form)
    and_x(&code[0], 5, 6, 6);
    assert(run_helper_check(code, 4) == 1);

    // orr x5, x6, x6
    orr_x(&code[0], 5, 6, 6);
    assert(run_helper_check(code, 4) == 1);

    // -- Positive: zero result EOR/SUB. --

    // eor w0, w1, w1 -> mov w0, wzr
    eor_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // sub w0, w1, w1 -> mov w0, wzr
    sub_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // eor x5, x6, x6
    eor_x(&code[0], 5, 6, 6);
    assert(run_helper_check(code, 4) == 1);

    // sub x5, x6, x6
    sub_x(&code[0], 5, 6, 6);
    assert(run_helper_check(code, 4) == 1);

    // -- Positive: Rd == Rn case still fires. --

    // and w0, w0, w0 (X-form would be a true no-op; W-form also zeros
    // X[63:32] but the canonical idiom is MOV W0, W0).
    and_w(&code[0], 0, 0, 0);
    assert(run_helper_check(code, 4) == 1);

    // -- Negative: ANDS (flag-setting, intentional). --

    ands_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: SUBS (flag-setting). --

    subs_w_imm(&code[0], 0, 1, 0);   // SUBS Wd, Wn, #0 (different
    // encoding from shifted-reg SUBS, but verifies that S-variant
    // SUBs aren't flagged by check_self_op).
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: Rn != Rm (not a self-op). --

    and_w(&code[0], 0, 1, 2);
    assert(run_helper_check(code, 4) == 0);

    // -- Positive: N=1 logical self-ops. --

    // bic w0, w1, w1 -> mov w0, wzr (Rs AND NOT Rs = 0)
    bic_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // orn w0, w1, w1 -> mov w0, #-1 (Rs OR NOT Rs = all-ones)
    orn_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // eon w0, w1, w1 -> mov w0, #-1 (Rs XOR NOT Rs = all-ones)
    eon_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // bic x5, x6, x6 (X-form zero)
    bic_x(&code[0], 5, 6, 6);
    assert(run_helper_check(code, 4) == 1);

    // orn x5, x6, x6 (X-form -1)
    orn_x(&code[0], 5, 6, 6);
    assert(run_helper_check(code, 4) == 1);

    // -- Negative: BICS (N=1, S=1, flag-set is intentional). --

    bics_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: Rd = 31 (result discarded). --

    and_w(&code[0], 31, 1, 1);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: Rn = 31 (ZR operand, not a real self-op). --

    and_w(&code[0], 0, 31, 31);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: ADD Rd, Rs, Rs -- not a self-op identity
    //    (doubles Rs). --

    add_w(&code[0], 0, 1, 1);
    assert(run_helper_check(code, 4) == 0);

    // -- Two adjacent: each fires independently. --

    and_w(&code[0], 0, 1, 1);
    eor_w(&code[4], 2, 3, 3);
    assert(run_helper_check(code, 8) == 2);
}

static void test_umov_lane0_fmov(void)
{
    uint8_t code[4];
    const char *name = "UMOV of lane 0 foldable to FMOV";
    const char *fp16_name = "UMOV of lane 0 foldable to FMOV (FP16)";

    // Lane 0 of the S and D forms reads exactly the bits FMOV reaches
    // through the Sn / Dn views of Vn. No extension needed.
    umov(&code[0], 2, 0, 0, 1);          // umov w0, v1.s[0]
    assert(run_named_check(code, 4, name) == 1);
    umov(&code[0], 3, 0, 0, 1);          // umov x0, v1.d[0]
    assert(run_named_check(code, 4, name) == 1);

    // Any other lane is unreachable: FMOV (general) addresses only the
    // low element, so there is no spelling to fold to.
    for (unsigned i = 1; i < 4; i++) {
        umov(&code[0], 2, i, 0, 1);      // umov w0, v1.s[i]
        assert(run_named_check(code, 4, name) == 0);
    }
    umov(&code[0], 3, 1, 0, 1);          // umov x0, v1.d[1]
    assert(run_named_check(code, 4, name) == 0);

    // The B forms have no FMOV counterpart at any lane -- there is no
    // FMOV Wd, Bn -- so lane 0 does not save them.
    umov(&code[0], 0, 0, 0, 1);          // umov w0, v1.b[0]
    assert(run_check(code, 4) == 0);
    assert(run_fp16_check(code, 4) == 0);

    // Rd = 31 is ZR: the transfer is discarded, so the instruction is
    // dead outright and respelling it is not the advice to give.
    umov(&code[0], 2, 0, 31, 1);
    assert(run_named_check(code, 4, name) == 0);

    // The halfword arm needs FMOV Wd, Hn, which is FEAT_FP16: silent
    // by default, reported under the feature, and under its own name
    // so the two arms stay distinguishable in a summary.
    umov(&code[0], 1, 0, 0, 1);          // umov w0, v1.h[0]
    assert(run_check(code, 4) == 0);
    assert(run_fp16_check(code, 4) == 1);
    assert(run_named_check(code, 4, fp16_name) == 0);

    // The lane restriction still applies with the feature on.
    umov(&code[0], 1, 1, 0, 1);          // umov w0, v1.h[1]
    assert(run_fp16_check(code, 4) == 0);
    umov(&code[0], 1, 0, 31, 1);         // discarded halfword
    assert(run_fp16_check(code, 4) == 0);

    // Enabling FP16 must not disturb the always-live arms.
    umov(&code[0], 2, 0, 0, 1);
    assert(run_fp16_check(code, 4) == 1);
}

static void test_and_lo32_mov(void)
{
    uint8_t code[8];
    const char *name = "low-32 zero-extension foldable to MOV Wd, Wn";

    // Both spellings compute ZeroExtend(Xn[31:0], 64), which is what a
    // W-form register move already does.
    and_x_ff32(&code[0], 0, 1);             // and x0, x1, #0xffffffff
    assert(run_named_check(code, 4, name) == 1);
    uxtw(&code[0], 0, 1);                   // ubfx x0, x1, #0, #32
    assert(run_named_check(code, 4, name) == 1);

    // Rd == Rn is sound but not reported: the rewrite would read
    // "mov w0, w0", whose obvious follow-on is to delete it -- and
    // deleting it is a miscompile, the W-form move still zeroing bits
    // 63:32. check_redundant_zext owns the in-place cases that really
    // are deletable, and says "delete" rather than "respell".
    and_x_ff32(&code[0], 0, 0);
    assert(run_named_check(code, 4, name) == 0);
    uxtw(&code[0], 0, 0);
    assert(run_named_check(code, 4, name) == 0);
    mov_w_reg(&code[0], 0, 1);              // mov w0, w1 -- zeroes 63:32
    and_x_ff32(&code[4], 0, 0);
    assert(run_named_check(code, 8, name) == 0);
    assert(run_named_check(code, 8,
        "redundant zero-extension after zeroing op") == 1);

    // The width must be exactly 32. A narrower mask is a real
    // extraction; the full-width spellings clear nothing at all.
    and_run(&code[0], 1, 0, 1, 0, 16);      // and x0, x1, #0xffff
    assert(run_named_check(code, 4, name) == 0);
    ubfx_x(&code[0], 0, 1, 0, 16);
    assert(run_named_check(code, 4, name) == 0);
    ubfx_x(&code[0], 0, 1, 0, 64);          // renders as lsr x0, x1, #0
    assert(run_named_check(code, 4, name) == 0);

    // A non-zero lsb extracts from the middle, not the low word.
    ubfx_x(&code[0], 0, 1, 4, 32);
    assert(run_named_check(code, 4, name) == 0);

    // W-form: nothing above bit 31 to clear.
    and_run(&code[0], 0, 0, 1, 0, 16);
    assert(run_named_check(code, 4, name) == 0);

    // AND-immediate reads Rd = 31 as SP, while the rewrite's
    // ORR Wd, WZR, Wm reads it as WZR. The encodings disagree about
    // register 31, so an SP destination can never fold.
    and_x_ff32(&code[0], 31, 1);            // and sp, x1, #0xffffffff
    assert(run_named_check(code, 4, name) == 0);

    // UBFM's Rd = 31 really is ZR: the result is discarded, making the
    // instruction dead outright rather than respellable.
    uxtw(&code[0], 31, 1);
    assert(run_named_check(code, 4, name) == 0);

    // A ZR source turns either op into a zero materialization.
    and_x_ff32(&code[0], 0, 31);
    assert(run_named_check(code, 4, name) == 0);
    uxtw(&code[0], 0, 31);
    assert(run_named_check(code, 4, name) == 0);
}



static void test_csel_self(void)
{
    uint8_t code[8];

    // -- Positive: CSEL Rd, Rn, Rn, cond -- cond irrelevant. --

    // csel w0, w1, w1, eq -> mov w0, w1
    csel_w(&code[0], 0, 1, 1, 0 /* EQ */);
    assert(run_helper_check(code, 4) == 1);

    // csel w0, w1, w1, lt
    csel_w(&code[0], 0, 1, 1, 11 /* LT */);
    assert(run_helper_check(code, 4) == 1);

    // csel x5, x6, x6, ne (X-form)
    csel_x(&code[0], 5, 6, 6, 1 /* NE */);
    assert(run_helper_check(code, 4) == 1);

    // -- Negative: CSEL with Rn != Rm. --

    // csel w0, w1, w2, eq -- distinct operands, genuine select.
    csel_w(&code[0], 0, 1, 2, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: CSINC with same operands -- not an identity
    //    (else = Rn + 1; this is CINC alias). --

    csinc_w(&code[0], 0, 1, 1, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: Rd = 31 (result discarded). --

    csel_w(&code[0], 31, 1, 1, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Positive: Rn = 31 (CSEL Rd, ZR, ZR, cond writes zero on
    //    both arms; the rewrite is MOV Rd, #0). LLVM emits it for an
    //    if-converted diamond whose two arms both became zero. --

    csel_w(&code[0], 0, 31, 31, 0);
    assert(run_helper_check(code, 4) == 1);
    csel_x(&code[0], 19, 31, 31, 3 /* LO */);
    assert(run_helper_check(code, 4) == 1);

    // -- Negative: Rd = 31 with ZR operands (a NOP spelling). --

    csel_x(&code[0], 31, 31, 31, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Two adjacent CSEL same-operand: each fires. --

    csel_w(&code[0], 0, 1, 1, 0);
    csel_w(&code[4], 2, 3, 3, 1);
    assert(run_helper_check(code, 8) == 2);
}

// FCSEL: 0001 1110 0 ty 1 Rm cond 11 Rn Rd (ty: 0=S, 1=D, 3=H).
static void fcsel(uint8_t out[4], unsigned type, unsigned rd,
                  unsigned rn, unsigned rm, unsigned cond)
{
    write_le32(out, 0x1E200C00u | ((type & 3u) << 22)
        | ((rm & 0x1Fu) << 16) | ((cond & 0xFu) << 12)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_fcsel_self(void)
{
    uint8_t code[8];

    // fcsel d0, d1, d1, ne -> fmov d0, d1 (flag; both branches are
    // the same bit pattern, so the condition is irrelevant).
    fcsel(&code[0], 1, 0, 1, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // Single precision.
    fcsel(&code[0], 0, 0, 1, 1, 1);
    assert(run_helper_check(code, 4) == 1);

    // Fully self-referential (fcsel d0, d0, d0): still exact -- both
    // spellings rewrite d0 and zero the upper lane.
    fcsel(&code[0], 1, 0, 0, 0, 11);
    assert(run_helper_check(code, 4) == 1);

    // AL condition is no more or less irrelevant than any other.
    fcsel(&code[0], 1, 0, 1, 1, 14);
    assert(run_helper_check(code, 4) == 1);

    // Distinct operands select genuinely different values.
    fcsel(&code[0], 1, 0, 1, 2, 1);
    assert(run_helper_check(code, 4) == 0);

    // Half precision (FEAT_FP16, type 3) is not matched.
    fcsel(&code[0], 3, 0, 1, 1, 1);
    assert(run_helper_check(code, 4) == 0);
}

static bool first_named_finding(const uint8_t *code, size_t code_size,
                                unsigned features, const char *name,
                                armlint_finding *out);

static void test_bfxil_synth(void)
{
    uint8_t code[16];

    // Positives use run_reg_dead(..., <Rt>): the BFXIL/BFI rewrite drops
    // the isolate's temp, so emission is deferred until that temp is
    // proven dead. The helper appends a movz overwrite of it. The temp is
    // register 5 for the BFXIL cases below.

    // -- Positive: canonical order clear -> isolate -> ORR. --

    // and w0, w0, #~0xff ; and w5, w1, #0xff ; orr w0, w0, w5
    // -> bfxil w0, w1, #0, #8
    and_w_highmask(&code[0], 0, 0, 8);
    and_w_lowmask(&code[4], 5, 1, 8);
    orr_w(&code[8], 0, 0, 5);
    assert(run_reg_dead(code, 12, 5) == 1);

    // -- Positive: reverse order (isolate first). --

    // and w5, w1, #0xff ; and w0, w0, #~0xff ; orr w0, w0, w5
    and_w_lowmask(&code[0], 5, 1, 8);
    and_w_highmask(&code[4], 0, 0, 8);
    orr_w(&code[8], 0, 0, 5);
    assert(run_reg_dead(code, 12, 5) == 1);

    // -- Positive: ORR with commuted operands (Rd, Rt, Rd). --

    and_w_highmask(&code[0], 0, 0, 8);
    and_w_lowmask(&code[4], 5, 1, 8);
    orr_w(&code[8], 0, 5, 0);   // commuted
    assert(run_reg_dead(code, 12, 5) == 1);

    // -- Positive: X-form. --

    and_x_highmask(&code[0], 0, 0, 16);
    and_x_lowmask(&code[4], 5, 1, 16);
    orr_x(&code[8], 0, 0, 5);
    assert(run_reg_dead(code, 12, 5) == 1);

    // -- The window is the two words before the ORR. Isolate, clear,
    //    isolate, ORR folds the last three, not from the first isolate,
    //    whose word the rewrite would otherwise delete while the ORR
    //    stayed (tools/rwfuzz ran that): and w6, w2, #0x7f ; and w1,
    //    w1, #~0x7f ; and w7, w5, #0x7f ; orr w1, w1, w7 ; mov w7, #0. --
    {
        uint8_t seq[20];
        armlint_finding f;
        and_w_lowmask(&seq[0], 6, 2, 7);
        and_w_highmask(&seq[4], 1, 1, 7);
        and_w_lowmask(&seq[8], 7, 5, 7);
        orr_w(&seq[12], 1, 1, 7);
        movz_w(&seq[16], 7, 0);
        assert(first_named_finding(seq, 20, 0,
                                   "BFXIL synthesis via AND-AND-ORR", &f));
        assert(f.start_offset == 4 && f.insn_count == 3);
        assert(strcmp(f.detail, "-> bfxil w1, w5, #0, #7") == 0);
    }

    // -- Negative (the temp-liveness guard): the isolate's temp is live
    //    after the ORR, so the fold must NOT fire -- dropping the isolate
    //    would break the later read of the temp. and w0,w0,#~0xff ;
    //    and w5,w1,#0xff ; orr w0,w0,w5 ; add w9,w9,w5 (reads w5). --
    and_w_highmask(&code[0], 0, 0, 8);
    and_w_lowmask(&code[4], 5, 1, 8);
    orr_w(&code[8], 0, 0, 5);
    add_w(&code[12], 9, 9, 5);   // reads w5 (the temp) -> live
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: width mismatch. --

    and_w_highmask(&code[0], 0, 0, 8);
    and_w_lowmask(&code[4], 5, 1, 16);   // different width
    orr_w(&code[8], 0, 0, 5);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: ORR Rd doesn't match clear's Rd. --

    and_w_highmask(&code[0], 0, 0, 8);
    and_w_lowmask(&code[4], 5, 1, 8);
    orr_w(&code[8], 7, 0, 5);   // Rd=7 doesn't match clear's Rd=0
    assert(run_helper_check(code, 12) == 0);

    // -- Negative for BFXIL: aliasing -- Rt == clear.Rd. The ORR
    //    that closes the (broken) BFXIL pattern must be ORR W0, W0,
    //    W0 because both clear.Rd and isolate.Rt are W0; that ORR
    //    is itself a self-op identity and fires check_self_op (1
    //    finding). The BFXIL check correctly rejects via alias_ok,
    //    so the only finding is the self-op one. --
    and_w_highmask(&code[0], 0, 0, 8);
    and_w_lowmask(&code[4], 0, 1, 8);   // Rt == clear.Rd
    orr_w(&code[8], 0, 0, 0);
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 12) == 1););

    // -- Negative: aliasing -- Rt == Rs (isolate modifies source). --

    and_w_highmask(&code[0], 0, 0, 8);
    and_w_lowmask(&code[4], 1, 1, 8);   // Rt == Rs == w1
    orr_w(&code[8], 0, 0, 1);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: aliasing -- Rs == clear.Rd (degenerate). --

    and_w_highmask(&code[0], 0, 0, 8);
    and_w_lowmask(&code[4], 5, 0, 8);   // Rs == clear.Rd
    orr_w(&code[8], 0, 0, 5);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 12) == 0););

    // -- Negative: clear is not in-place (Rd != Rn). --

    // and w7, w0, #~0xff -- "clear" but writes to w7, not w0. Not
    // the canonical clear-Rd-in-place pattern.
    uint8_t clear_not_inplace[4];
    {
        unsigned imms = 31u - 8u, immr = 32u - 8u;
        uint32_t op = 0x12000000u | (immr << 16) | (imms << 10)
            | (0u << 5) | 7u;   // Rn=0, Rd=7
        clear_not_inplace[0] = op & 0xff;
        clear_not_inplace[1] = (op >> 8) & 0xff;
        clear_not_inplace[2] = (op >> 16) & 0xff;
        clear_not_inplace[3] = (op >> 24) & 0xff;
    }
    memcpy(&code[0], clear_not_inplace, 4);
    and_w_lowmask(&code[4], 5, 1, 8);
    orr_w(&code[8], 7, 7, 5);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: intervening instruction (strict adjacency). --

    and_w_highmask(&code[0], 0, 0, 8);
    movz_w(&code[4], 6, 0x42);
    and_w_lowmask(&code[8], 5, 1, 8);
    orr_w(&code[12], 0, 0, 5);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: ORR alone (no preceding ANDs). --

    orr_w(&code[0], 0, 0, 5);
    assert(run_helper_check(code, 4) == 0);

    // ===== BFI generalization (field at lsb > 0). =====

    // -- Positive: BFI X-form. clear [8,16) ; ubfiz x2,x1,#8,#8 ; orr
    //    x0,x0,x2 -> bfi x0, x1, #8, #8. (Temp x2, hence run_reg_dead
    //    ..., 2.) --
    and_x_field_clear(&code[0], 0, 0, 8, 8);
    ubfiz_x(&code[4], 2, 1, 8, 8);
    orr_x(&code[8], 0, 0, 2);
    assert(run_reg_dead(code, 12, 2) == 1);

    // -- Positive: reversed order (isolate first), W-form. Temp w4. --
    ubfiz_w(&code[0], 4, 5, 4, 4);
    and_w_field_clear(&code[4], 3, 3, 4, 4);
    orr_w(&code[8], 3, 3, 4);
    assert(run_reg_dead(code, 12, 4) == 1);

    // -- Positive: ORR commuted (Rd, Rt, Rd). Temp x2. --
    and_x_field_clear(&code[0], 0, 0, 8, 8);
    ubfiz_x(&code[4], 2, 1, 8, 8);
    orr_x(&code[8], 0, 2, 0);   // commuted
    assert(run_reg_dead(code, 12, 2) == 1);

    // -- Positive: field reaches the top of the register (lsb+w ==
    //    datasize). The UBFIZ encodes identically to LSL #56; the
    //    encoding-based match still applies. Temp x2. --
    and_x_field_clear(&code[0], 0, 0, 56, 8);
    ubfiz_x(&code[4], 2, 1, 56, 8);
    orr_x(&code[8], 0, 0, 2);
    assert(run_reg_dead(code, 12, 2) == 1);

    // -- Negative: position mismatch (clear at lsb 8, isolate at lsb 4). --
    and_x_field_clear(&code[0], 0, 0, 8, 8);
    ubfiz_x(&code[4], 2, 1, 4, 8);
    orr_x(&code[8], 0, 0, 2);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: width mismatch (clear w=8, isolate w=4). --
    and_x_field_clear(&code[0], 0, 0, 8, 8);
    ubfiz_x(&code[4], 2, 1, 8, 4);
    orr_x(&code[8], 0, 0, 2);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: aliasing -- Rt == Rs (isolate modifies the source). --
    and_x_field_clear(&code[0], 0, 0, 8, 8);
    ubfiz_x(&code[4], 1, 1, 8, 8);   // Rt == Rs == x1
    orr_x(&code[8], 0, 0, 1);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: isolate is not in-place clear but clear writes a
    //    separate temp (Rd != Rn) -- not the in-place clear pattern. --
    and_x_field_clear(&code[0], 7, 0, 8, 8);   // clear writes x7, reads x0
    ubfiz_x(&code[4], 2, 1, 8, 8);
    orr_x(&code[8], 7, 7, 2);
    assert(run_helper_check(code, 12) == 0);
}

static void test_and_orr_shift_bfi(void)
{
    uint8_t code[16];

    // -- Positive: the UTF-8 continuation-byte shape. and w8, w8, #0x3f ;
    //    orr w8, w8, w10, lsl #6 -> bfi w8, w10, #6, #26. The ORR
    //    overwrites the masked value, so nothing defers. --
    and_w_lowmask(&code[0], 8, 8, 6);
    orr_w_sh(&code[4], 8, 8, 10, 0, 6);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: X-form. -> bfi x8, x10, #6, #58 --
    and_x_lowmask(&code[0], 8, 8, 6);
    orr_x_sh(&code[4], 8, 8, 10, 0, 6);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: a single-bit field at the top, the largest W-form
    //    shift. and w8, w8, #0x7fffffff ; orr w8, w8, w10, lsl #31
    //    -> bfi w8, w10, #31, #1 --
    and_w_lowmask(&code[0], 8, 8, 31);
    orr_w_sh(&code[4], 8, 8, 10, 0, 31);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: the LSR mirror. and w8, w8, #0xffffffc0 ;
    //    orr w8, w8, w10, lsr #26 -> bfxil w8, w10, #26, #6 --
    and_w_highmask(&code[0], 8, 8, 6);
    orr_w_sh(&code[4], 8, 8, 10, 1, 26);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: the AND is not in place (and w8, w9, #0x3f); the
    //    insert would first need w8 to hold w9. --
    and_w_lowmask(&code[0], 8, 9, 6);
    orr_w_sh(&code[4], 8, 8, 10, 0, 6);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: the ORR is not in place (orr w11, w8, w10, lsl #6);
    //    w8 keeps the masked value. --
    and_w_lowmask(&code[0], 8, 8, 6);
    orr_w_sh(&code[4], 11, 8, 10, 0, 6);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: mask narrower than the shift (#0x1f under lsl #6):
    //    bit 5 is cleared here but BFI would keep it. --
    and_w_lowmask(&code[0], 8, 8, 5);
    orr_w_sh(&code[4], 8, 8, 10, 0, 6);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: mask wider than the shift (#0x7f under lsl #6): bit 6
    //    is merged here but BFI would overwrite it. --
    and_w_lowmask(&code[0], 8, 8, 7);
    orr_w_sh(&code[4], 8, 8, 10, 0, 6);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: Rm is the masked register (orr w8, w8, w8, lsl #6);
    //    the ORR reads the masked value, which BFI would not. Named, in
    //    case another check has an opinion about the self-referencing
    //    ORR. --
    and_w_lowmask(&code[0], 8, 8, 6);
    orr_w_sh(&code[4], 8, 8, 8, 0, 6);
    assert(run_named_check(code, 8, "BFI synthesis via AND-ORR") == 0);

    // -- Negative: Rm is ZR; nothing is merged (the ZR-operand check
    //    owns that spelling). --
    and_w_lowmask(&code[0], 8, 8, 6);
    orr_w_sh(&code[4], 8, 8, 31, 0, 6);
    assert(run_named_check(code, 8, "BFI synthesis via AND-ORR") == 0);

    // -- Negative: ASR brings in sign bits no insert expresses. --
    and_w_lowmask(&code[0], 8, 8, 6);
    orr_w_sh(&code[4], 8, 8, 10, 2, 6);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: width mismatch (W-form AND, X-form ORR). --
    and_w_lowmask(&code[0], 8, 8, 6);
    orr_x_sh(&code[4], 8, 8, 10, 0, 6);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: ANDS -- the rewrite would lose its flags.
    //    ands w8, w8, #0x3f is 0x72001508. --
    write_le32(&code[0], 0x72001508u);
    orr_w_sh(&code[4], 8, 8, 10, 0, 6);
    assert(run_named_check(code, 8, "BFI synthesis via AND-ORR") == 0);

    // -- Negative: strict adjacency. --
    and_w_lowmask(&code[0], 8, 8, 6);
    nop_insn(&code[4]);
    orr_w_sh(&code[8], 8, 8, 10, 0, 6);
    assert(run_helper_check(code, 12) == 0);

    // -- Side entry, through the buffer harness that builds the
    //    branch-target map: a branch onto the ORR skips the AND, so the
    //    driver's gate refuses; the same branch onto the AND enters the
    //    window at its top and the fold stands. --
    and_w_lowmask(&code[0], 8, 8, 6);
    orr_w_sh(&code[4], 8, 8, 10, 0, 6);
    cbz_cbnz(&code[8], 1, 0, 9, -1);   // cbz x9, back to the ORR
    assert(run_buffer_check(code, 12) == 0);
    cbz_cbnz(&code[8], 1, 0, 9, -2);   // cbz x9, back to the AND
    assert(run_buffer_check(code, 12) == 1);
}

// Run instruction words through every check with the buffer set (the
// pair forwarding scan reads it), counting findings named `name` and
// copying the first one's detail.
static int run_fwd_words(const uint32_t *words, size_t n, const char *name,
                         char *detail)
{
    uint8_t code[128];
    assert(n * 4u <= sizeof(code));
    for (size_t i = 0; i < n; i++) {
        write_le32(&code[4u * i], words[i]);
    }
    detail[0] = '\0';
    return run_named_buffer_check(code, n * 4u, name, detail,
                                  ARMLINT_FINDING_DETAIL_LEN);
}

// The coalescer's LDP/STP findings name the forwarding they would cost
// on Apple cores where one of the pair's slots is in flight: a store
// just before an LDP to one of its slots, a load just after an STP of
// one, through the same base with nothing moving it in between.
static void test_pair_forwarding_caveat(void)
{
    char d[ARMLINT_FINDING_DETAIL_LEN];
    const char *ldp = "adjacent LDRs foldable into LDP";
    const char *stp = "adjacent STRs foldable into STP";
    const uint32_t NOP = 0xD503201Fu, RET = 0xD65F03C0u;

    // JavaScriptCore's frame-slot reload: stored, then read back as
    // half of the pair.
    const uint32_t jsc[] = {
        0xF81D03A0u,    // stur x0, [x29, #-0x30]
        0xF85D03A0u,    // ldur x0, [x29, #-0x30]
        0xF85D83A1u,    // ldur x1, [x29, #-0x28]
        RET,
    };
    assert(run_fwd_words(jsc, 4, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [x29, #-48] (Apple cores: the store "
                     "1 instruction earlier would not forward to the pair)")
           == 0);

    // No store before it: the plain rendering.
    const uint32_t plain[] = { NOP, 0xF85D03A0u, 0xF85D83A1u, RET };
    assert(run_fwd_words(plain, 4, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [x29, #-48]") == 0);

    // A store through another base register is not traced, even where
    // it may alias.
    const uint32_t other_base[] = {
        0xF81D0380u,    // stur x0, [x28, #-0x30]
        0xF85D03A0u, 0xF85D83A1u, RET,
    };
    assert(run_fwd_words(other_base, 4, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [x29, #-48]") == 0);

    // A write to the base in between: the store's slot is elsewhere.
    const uint32_t moved[] = {
        0xF81D03A0u,    // stur x0, [x29, #-0x30]
        0xD10043BDu,    // sub  x29, x29, #16
        0xF85D03A0u, 0xF85D83A1u, RET,
    };
    assert(run_fwd_words(moved, 5, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [x29, #-48]") == 0);

    // The youngest store to the slots is a pair: the loads forward no
    // better unfolded.
    const uint32_t younger_pair[] = {
        0xF81D03A0u,    // stur x0, [x29, #-0x30]
        0xA93D1BA5u,    // stp  x5, x6, [x29, #-0x30]
        0xF85D03A0u, 0xF85D83A1u, RET,
    };
    assert(run_fwd_words(younger_pair, 5, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [x29, #-48]") == 0);

    // A branch target at the pair: another path arrives without the
    // store.
    const uint32_t entered[] = {
        0x14000002u,    // b    +8 (onto the first load)
        0xF81D03A0u,    // stur x0, [x29, #-0x30]
        0xF85D03A0u, 0xF85D83A1u, RET,
    };
    assert(run_fwd_words(entered, 5, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [x29, #-48]") == 0);

    // Writeback stores: a push's slot is the new base, a post-indexed
    // store's is the old one.
    const uint32_t push[] = {
        0xF81F0FE0u,    // str  x0, [sp, #-16]!
        0xF94003E0u,    // ldr  x0, [sp]
        0xF94007E1u,    // ldr  x1, [sp, #8]
        RET,
    };
    assert(run_fwd_words(push, 4, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [sp, #0] (Apple cores: the store 1 "
                     "instruction earlier would not forward to the pair)")
           == 0);
    const uint32_t post[] = {
        0xF80107E0u,    // str  x0, [sp], #16
        0xF85F03E1u,    // ldur x1, [sp, #-16]
        0xF85F83E2u,    // ldur x2, [sp, #-8]
        RET,
    };
    assert(run_fwd_words(post, 4, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x1, x2, [sp, #-16] (Apple cores: the store 1 "
                     "instruction earlier would not forward to the pair)")
           == 0);

    // The window is sixteen instructions: fifteen NOPs between leave
    // the store at the edge, sixteen put it out of reach.
    uint32_t far[20];
    far[0] = 0xF81D03A0u;
    for (unsigned i = 1; i <= 15u; i++) {
        far[i] = NOP;
    }
    far[16] = 0xF85D03A0u;
    far[17] = 0xF85D83A1u;
    far[18] = RET;
    assert(run_fwd_words(far, 19, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [x29, #-48] (Apple cores: the store "
                     "16 instructions earlier would not forward to the "
                     "pair)") == 0);
    uint32_t farther[21];
    farther[0] = 0xF81D03A0u;
    for (unsigned i = 1; i <= 16u; i++) {
        farther[i] = NOP;
    }
    farther[17] = 0xF85D03A0u;
    farther[18] = 0xF85D83A1u;
    farther[19] = RET;
    assert(run_fwd_words(farther, 20, ldp, d) == 1);
    assert(strcmp(d, "-> ldp x0, x1, [x29, #-48]") == 0);

    // STP: a later single load of part of either slot.
    const uint32_t spill[] = {
        0xF9000BE2u,    // str  x2, [sp, #16]
        0xF9000FE3u,    // str  x3, [sp, #24]
        0x91000529u,    // add  x9, x9, #1
        0xB94017E4u,    // ldr  w4, [sp, #20]
        RET,
    };
    assert(run_fwd_words(spill, 5, stp, d) == 1);
    assert(strcmp(d, "-> stp x2, x3, [sp, #16] (Apple cores: the pair "
                     "would not forward to the load 2 instructions later)")
           == 0);

    // A later store to the slot comes first: the load forwards from it.
    const uint32_t restored[] = {
        0xF9000BE2u, 0xF9000FE3u,
        0xF9000BE9u,    // str  x9, [sp, #16]
        0xF9400BE4u,    // ldr  x4, [sp, #16]
        RET,
    };
    assert(run_fwd_words(restored, 5, stp, d) == 1);
    assert(strcmp(d, "-> stp x2, x3, [sp, #16]") == 0);

    // A pair load of the slots, and a return before any load: no note.
    const uint32_t pair_back[] = {
        0xF9000BE2u, 0xF9000FE3u,
        0xA94117E4u,    // ldp  x4, x5, [sp, #16]
        RET,
    };
    assert(run_fwd_words(pair_back, 4, stp, d) == 1);
    assert(strcmp(d, "-> stp x2, x3, [sp, #16]") == 0);
    const uint32_t returned[] = {
        0xF9000BE2u, 0xF9000FE3u, RET,
        0xB94017E4u,    // ldr  w4, [sp, #20]
    };
    assert(run_fwd_words(returned, 4, stp, d) == 1);
    assert(strcmp(d, "-> stp x2, x3, [sp, #16]") == 0);
}

static void test_ldp_stp_coalesce(void)
{
    uint8_t code[24];

    // -- Positive: adjacent loads (W-form). --

    // ldr w0, [x2, #0] ; ldr w1, [x2, #4] -> ldp w0, w1, [x2, #0]
    ldr_w(&code[0], 0, 2, 0);
    ldr_w(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // ldr w0, [x2, #4] ; ldr w1, [x2, #8] -> ldp at byte 4.
    ldr_w(&code[0], 0, 2, 1);
    ldr_w(&code[4], 1, 2, 2);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: adjacent loads (X-form). --

    // ldr x0, [x2, #0] ; ldr x1, [x2, #8] -> ldp x0, x1, [x2, #0]
    ldr_x(&code[0], 0, 2, 0);
    ldr_x(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: adjacent stores. --

    // str w0, [x2, #0] ; str w1, [x2, #4] -> stp w0, w1, [x2, #0]
    str_w(&code[0], 0, 2, 0);
    str_w(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // str x0, [x2, #16] ; str x1, [x2, #24] -> stp x0, x1, [x2, #16]
    str_x(&code[0], 0, 2, 2);
    str_x(&code[4], 1, 2, 3);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: store with first Rt == Rn is OK (no aliasing
    //    concern for stores). --

    str_w(&code[0], 2, 2, 0);   // STR W2, [X2, #0]
    str_w(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: 4 consecutive LDRs become 2 LDPs (non-overlapping). --

    ldr_w(&code[0], 0, 2, 0);
    ldr_w(&code[4], 1, 2, 1);
    ldr_w(&code[8], 3, 2, 2);
    ldr_w(&code[12], 4, 2, 3);
    assert(run_helper_check(code, 16) == 2);

    // -- Positive: LDR at the highest in-range offset (imm12 = 63
    //    for W-form -> byte 252). --

    ldr_w(&code[0], 0, 2, 63);
    ldr_w(&code[4], 1, 2, 64);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: first imm12 > 63 (out of LDP imm7 range). --

    ldr_w(&code[0], 0, 2, 64);
    ldr_w(&code[4], 1, 2, 65);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: different base register. --

    ldr_w(&code[0], 0, 2, 0);
    ldr_w(&code[4], 1, 3, 1);   // Rn = x3, not x2
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: non-adjacent offsets. --

    ldr_w(&code[0], 0, 2, 0);
    ldr_w(&code[4], 1, 2, 2);   // skips imm12=1
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: mixed W and X (size mismatch). --

    ldr_w(&code[0], 0, 2, 0);
    ldr_x(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: load + store (direction mismatch). --

    ldr_w(&code[0], 0, 2, 0);
    str_w(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: same Rt for both LDRs (LDP Rt1 != Rt2 required). --

    ldr_w(&code[0], 0, 2, 0);
    ldr_w(&code[4], 0, 2, 1);   // Rt2 == Rt1 == w0
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: load with first Rt == Rn (aliasing). --

    ldr_x(&code[0], 2, 2, 0);   // first LDR clobbers base x2
    ldr_x(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: intervening instruction (strict adjacency). --

    ldr_w(&code[0], 0, 2, 0);
    movz_w(&code[4], 5, 1);
    ldr_w(&code[8], 1, 2, 1);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: lone LDR. --

    ldr_w(&code[0], 0, 2, 0);
    assert(run_helper_check(code, 4) == 0);

    // -- Positive: adjacent LDRSWs become LDPSW. --

    // ldrsw x0, [x2, #0] ; ldrsw x1, [x2, #4] -> ldpsw x0, x1, [x2, #0]
    ldrsw_x(&code[0], 0, 2, 0);
    ldrsw_x(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: LDPSW at the highest in-range offset (imm12 = 63
    //    for word transfer -> byte 252). --

    ldrsw_x(&code[0], 0, 2, 63);
    ldrsw_x(&code[4], 1, 2, 64);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: first LDRSW imm12 > 63. --

    ldrsw_x(&code[0], 0, 2, 64);
    ldrsw_x(&code[4], 1, 2, 65);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: kind mismatch -- LDR (zext) does not pair with
    //    LDRSW (sext). --

    ldr_w(&code[0], 0, 2, 0);
    ldrsw_x(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    ldrsw_x(&code[0], 0, 2, 0);
    ldr_w(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: same Rt for both LDRSWs. --

    ldrsw_x(&code[0], 0, 2, 0);
    ldrsw_x(&code[4], 0, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: LDRSW load aliasing (first Rt == Rn). --

    ldrsw_x(&code[0], 2, 2, 0);   // first LDRSW clobbers base x2
    ldrsw_x(&code[4], 1, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // -- Positive: reverse-order LDRs (higher offset first) fold
    //    into LDP with swapped Rt order. --

    // ldr w1, [x2, #4] ; ldr w0, [x2, #0] -> ldp w0, w1, [x2, #0]
    ldr_w(&code[0], 1, 2, 1);
    ldr_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldr x1, [x2, #8] ; ldr x0, [x2, #0] -> ldp x0, x1, [x2, #0]
    ldr_x(&code[0], 1, 2, 1);
    ldr_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: reverse-order STRs. --

    // str w1, [x2, #4] ; str w0, [x2, #0] -> stp w0, w1, [x2, #0]
    str_w(&code[0], 1, 2, 1);
    str_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: reverse-order LDRSWs fold into LDPSW. --

    // ldrsw x1, [x2, #4] ; ldrsw x0, [x2, #0] -> ldpsw x0, x1, [x2, #0]
    ldrsw_x(&code[0], 1, 2, 1);
    ldrsw_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: reverse-order at boundary (lower imm12 = 63). --

    // ldr w1, [x2, #256] ; ldr w0, [x2, #252] -> ldp at byte 252
    ldr_w(&code[0], 1, 2, 64);
    ldr_w(&code[4], 0, 2, 63);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: reverse-order with lower imm12 = 64 (out of imm7
    //    range). The HIGHER offset would be encodable, but the LDP
    //    uses the LOWER address as the base + imm7. --

    ldr_w(&code[0], 1, 2, 65);
    ldr_w(&code[4], 0, 2, 64);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: reverse-order load aliasing -- pending (first in
    //    source order, at higher offset) Rt == Rn clobbers base
    //    before second LDR runs. --

    ldr_x(&code[0], 2, 2, 1);   // first LDR clobbers base x2
    ldr_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: reverse-order with same Rt. --

    ldr_w(&code[0], 0, 2, 1);
    ldr_w(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Positive: reverse-order store where second STR's Rt == Rn
    //    is fine (stores don't have the aliasing concern). --

    str_w(&code[0], 1, 2, 1);
    str_w(&code[4], 2, 2, 0);   // second STR uses Rt = x2 (the base)
    assert(run_helper_check(code, 8) == 1);

    // -- SIMD&FP pairs: S/D/Q have LDP/STP forms; B/H do not. --

    // ldr d0, [x1] ; ldr d1, [x1, #8] -> ldp d0, d1, [x1] (flag).
    ldr_d_fp(&code[0], 0, 1, 0);
    ldr_d_fp(&code[4], 1, 1, 1);
    assert(run_helper_check(code, 8) == 1);

    // str q0, [x1] ; str q1, [x1, #16] -> stp q0, q1, [x1] (flag).
    str_q_fp(&code[0], 0, 1, 0);
    str_q_fp(&code[4], 1, 1, 1);
    assert(run_helper_check(code, 8) == 1);

    // str s0, [x1] ; str s1, [x1, #4] -> stp s0, s1, [x1] (flag).
    str_s_fp(&code[0], 0, 1, 0);
    str_s_fp(&code[4], 1, 1, 1);
    assert(run_helper_check(code, 8) == 1);

    // ldr s2, [x1, #4] ; ldr s3, [x1] -- reverse order (flag).
    ldr_s_fp(&code[0], 2, 1, 1);
    ldr_s_fp(&code[4], 3, 1, 0);
    assert(run_helper_check(code, 8) == 1);

    // ldr d3, [x3] ; ldr d4, [x3, #8] -- an FP Rt numerically equal
    // to the integer base is NOT a base clobber (different register
    // files); must still flag.
    ldr_d_fp(&code[0], 3, 3, 0);
    ldr_d_fp(&code[4], 4, 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // Size mismatch: D then S does not pair.
    ldr_d_fp(&code[0], 0, 1, 0);
    ldr_s_fp(&code[4], 1, 1, 2);
    assert(run_helper_check(code, 8) == 0);

    // Class mismatch: FP then integer does not pair.
    ldr_d_fp(&code[0], 0, 1, 0);
    ldr_x(&code[4], 1, 1, 1);
    assert(run_helper_check(code, 8) == 0);

    // Same destination register: LDP requires Rt1 != Rt2.
    ldr_d_fp(&code[0], 0, 1, 0);
    ldr_d_fp(&code[4], 0, 1, 1);
    assert(run_helper_check(code, 8) == 0);

    // Direction mismatch: FP load then FP store.
    ldr_d_fp(&code[0], 0, 1, 0);
    str_d_fp(&code[4], 1, 1, 1);
    assert(run_helper_check(code, 8) == 0);

    // B and H loads have no pair encoding.
    ldr_b_fp(&code[0], 0, 1, 0);
    ldr_b_fp(&code[4], 1, 1, 1);
    assert(run_helper_check(code, 8) == 0);
    ldr_h_fp(&code[0], 0, 1, 0);
    ldr_h_fp(&code[4], 1, 1, 1);
    assert(run_helper_check(code, 8) == 0);

    // Range: the lower scaled offset must fit LDP's imm7 (<= 63).
    ldr_d_fp(&code[0], 0, 1, 64);
    ldr_d_fp(&code[4], 1, 1, 65);
    assert(run_helper_check(code, 8) == 0);

    // -- Positive: two adjacent W-form zero stores consolidate into a
    //    single STR XZR rather than STP WZR, WZR. --

    // str wzr, [x2, #8] ; str wzr, [x2, #12] -> str xzr, [x2, #8]
    str_w(&code[0], 31, 2, 2);
    str_w(&code[4], 31, 2, 3);
    assert(run_helper_check(code, 8) == 1);

    // Reverse order folds the same way.
    str_w(&code[0], 31, 2, 3);
    str_w(&code[4], 31, 2, 2);
    assert(run_helper_check(code, 8) == 1);

    // Odd 4-byte slot (byte offset 4) still folds (-> STUR XZR).
    str_w(&code[0], 31, 2, 1);
    str_w(&code[4], 31, 2, 2);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: X-form zero stores span 16 bytes -- no
    //    single-GPR-store form -- so they take the ordinary STP path,
    //    folding to the canonical 16-byte zero store STP XZR, XZR. --

    str_x(&code[0], 31, 2, 0);
    str_x(&code[4], 31, 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: a mixed pair (only one WZR source) still coalesces
    //    into a plain STP; the zero operand must render as WZR. --

    str_w(&code[0], 31, 2, 0);   // str wzr, [x2, #0]
    str_w(&code[4], 0, 2, 1);    // str w0,  [x2, #4]  -> stp wzr, w0
    assert(run_helper_check(code, 8) == 1);

    // -- Positive: repeated STORE source. STP has no Rt1 != Rt2
    //    restriction (only loads are CONSTRAINED UNPREDICTABLE), so
    //    storing the same register twice pairs fine. --

    // str x5, [x2, #0] ; str x5, [x2, #8] -> stp x5, x5, [x2, #0]
    str_x(&code[0], 5, 2, 0);
    str_x(&code[4], 5, 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // W-form.
    str_w(&code[0], 5, 2, 0);
    str_w(&code[4], 5, 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // Reverse order.
    str_x(&code[0], 5, 2, 1);
    str_x(&code[4], 5, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // FP D-form.
    str_d_fp(&code[0], 0, 1, 0);
    str_d_fp(&code[4], 0, 1, 1);
    assert(run_helper_check(code, 8) == 1);

    // Repeated LOAD destination still never folds: LDP with
    // Rt1 == Rt2 is CONSTRAINED UNPREDICTABLE.
    ldr_x(&code[0], 5, 2, 0);
    ldr_x(&code[4], 5, 2, 1);
    assert(run_helper_check(code, 8) == 0);
}

// MOVI Vd.4S, #0 (Q=1, 32-bit element, imm8=0): 0x4f000400 | Rd.
static void movi_zero_4s(uint8_t out[4], unsigned rd)
{
    write_le32(out, 0x4F000400u | (rd & 0x1Fu));
}

// MOVI Vd.2D, #0 (op=1, cmode=0b1110): 0x6f00e400 | Rd.
static void movi_zero_2d(uint8_t out[4], unsigned rd)
{
    write_le32(out, 0x6F00E400u | (rd & 0x1Fu));
}

// MOVI Vd.8B, #0 (Q=0, 8-bit element): 0x0f00e400 | Rd.
static void movi_zero_8b(uint8_t out[4], unsigned rd)
{
    write_le32(out, 0x0F00E400u | (rd & 0x1Fu));
}

// MOVI Vd.4S, #1 -- a non-zero modified immediate (defgh = 1).
static void movi_one_4s(uint8_t out[4], unsigned rd)
{
    write_le32(out, 0x4F000400u | (1u << 5) | (rd & 0x1Fu));
}

// MVNI Vd.4S, #0 (op=1, cmode=0b0000) -- materializes all-ones, not zero.
static void mvni_zero_4s(uint8_t out[4], unsigned rd)
{
    write_le32(out, 0x6F000400u | (rd & 0x1Fu));
}

// Advanced SIMD three-same integer compare:
//   0 Q U 01110 size 1 Rm opcode 1 Rn Rd.
static void simd_cmp_int(uint8_t out[4], unsigned q, unsigned u,
                         unsigned size, unsigned opcode,
                         unsigned rd, unsigned rn, unsigned rm)
{
    write_le32(out, 0x0E200400u
        | ((q & 1u) << 30) | ((u & 1u) << 29) | ((size & 3u) << 22)
        | ((rm & 0x1Fu) << 16) | ((opcode & 0x1Fu) << 11)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// Advanced SIMD three-same FP compare:
//   0 Q U 01110 E sz 1 Rm 11100 1 Rn Rd.
static void simd_cmp_fp(uint8_t out[4], unsigned q, unsigned u,
                        unsigned ebit, unsigned sz,
                        unsigned rd, unsigned rn, unsigned rm)
{
    write_le32(out, 0x0E20E400u
        | ((q & 1u) << 30) | ((u & 1u) << 29) | ((ebit & 1u) << 23)
        | ((sz & 1u) << 22) | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_simd_cmp_zero(void)
{
    uint8_t code[12];

    // -- Positives: zeroing MOVI + vector compare -> compare-with-#0. --

    // movi v16.4s,#0 ; cmeq v16.4s,v16.4s,v0.4s -> cmeq v16.4s,v0.4s,#0.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 2, 0x11, 16, 16, 0);   // cmeq, zero in Vn
    assert(run_helper_check(code, 8) == 1);

    // Zero in Vm: CMEQ is symmetric, still cmeq.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 2, 0x11, 16, 0, 16);   // cmeq v16,v0,v16
    assert(run_helper_check(code, 8) == 1);

    // CMGE, zero in Vm -> cmge ...,#0.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 0, 2, 0x07, 16, 0, 16);   // cmge v16,v0,v16
    assert(run_helper_check(code, 8) == 1);

    // CMGE, zero in Vn -> flips to cmle ...,#0.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 0, 2, 0x07, 16, 16, 0);   // cmge v16,v16,v0
    assert(run_helper_check(code, 8) == 1);

    // CMGT, zero in Vn -> flips to cmlt ...,#0.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 0, 2, 0x06, 16, 16, 0);   // cmgt v16,v16,v0
    assert(run_helper_check(code, 8) == 1);

    // FP: FCMGT, zero in Vm -> fcmgt ...,#0.0.
    movi_zero_4s(&code[0], 16);
    simd_cmp_fp(&code[4], 1, 1, 1, 0, 16, 0, 16);       // fcmgt v16,v0,v16
    assert(run_helper_check(code, 8) == 1);

    // FP: FCMGE, zero in Vn -> flips to fcmle.
    movi_zero_4s(&code[0], 16);
    simd_cmp_fp(&code[4], 1, 1, 0, 0, 16, 16, 0);       // fcmge v16,v16,v0
    assert(run_helper_check(code, 8) == 1);

    // MOVI Vd.2D,#0 producer (op=1 form) feeding a 2D compare.
    movi_zero_2d(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 3, 0x11, 16, 16, 0);   // cmeq v16.2d,...
    assert(run_helper_check(code, 8) == 1);

    // Producer arrangement need not match the compare: 8B zero -> 16B cmeq.
    movi_zero_8b(&code[0], 3);
    simd_cmp_int(&code[4], 1, 1, 0, 0x11, 3, 3, 7);     // cmeq v3.16b,v3,v7
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // A non-zero MOVI does not open.
    movi_one_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 2, 0x11, 16, 16, 0);
    assert(run_helper_check(code, 8) == 0);

    // MVNI (all-ones) does not open.
    mvni_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 2, 0x11, 16, 16, 0);
    assert(run_helper_check(code, 8) == 0);

    // Compare does not overwrite the zero register (Vd != Vz): the zero is
    // not proven dead, so no fold.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 2, 0x11, 5, 16, 0);    // cmeq v5,v16,v0
    assert(run_helper_check(code, 8) == 0);

    // Vd == Vz but the zero register is not a compare source.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 2, 0x11, 16, 17, 0);   // cmeq v16,v17,v0
    assert(run_helper_check(code, 8) == 0);

    // Both sources are the zero vector (compare of zero against zero).
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 2, 0x11, 16, 16, 16);  // cmeq v16,v16,v16
    assert(run_helper_check(code, 8) == 0);

    // Unsigned CMHI has no compare-with-#0 form -> not matched.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 1, 2, 0x06, 16, 0, 16);   // cmhi v16,v0,v16
    assert(run_helper_check(code, 8) == 0);

    // Bitwise CMTST -> not matched.
    movi_zero_4s(&code[0], 16);
    simd_cmp_int(&code[4], 1, 0, 2, 0x11, 16, 0, 16);   // cmtst v16,v0,v16
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction expires the pending zero vector.
    movi_zero_4s(&code[0], 16);
    write_le32(&code[4], 0xD503201Fu);                  // nop
    simd_cmp_int(&code[8], 1, 1, 2, 0x11, 16, 16, 0);
    assert(run_helper_check(code, 12) == 0);
}

static void test_stp_wzr_to_str_xzr(void)
{
    uint8_t code[4];

    // -- Positive: STP WZR, WZR (signed offset, no writeback) folds to a
    //    single STR/STUR XZR. The W-form imm7 is scaled by 4. --

    // stp wzr, wzr, [x2, #16]  -> str xzr, [x2, #16]   (8-aligned)
    stp_w_soff(&code[0], 31, 31, 2, 4);
    assert(run_helper_check(code, 4) == 1);

    // stp wzr, wzr, [x3, #4]   -> stur xzr, [x3, #4]   (odd slot)
    stp_w_soff(&code[0], 31, 31, 3, 1);
    assert(run_helper_check(code, 4) == 1);

    // stp wzr, wzr, [x5, #-8]  -> stur xzr, [x5, #-8]  (negative offset)
    stp_w_soff(&code[0], 31, 31, 5, -2);
    assert(run_helper_check(code, 4) == 1);

    // stp wzr, wzr, [sp]       -> str xzr, [sp]        (SP base)
    stp_w_soff(&code[0], 31, 31, 31, 0);
    assert(run_helper_check(code, 4) == 1);

    // -- Negative: the 64-bit STP XZR, XZR zeroes 16 bytes and has no
    //    single-store equivalent. --

    stp_x_soff(&code[0], 31, 31, 2, 2);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: only one source is the zero register. --

    stp_w_soff(&code[0], 0, 31, 2, 4);   // stp w0,  wzr
    assert(run_helper_check(code, 4) == 0);
    stp_w_soff(&code[0], 31, 0, 2, 4);   // stp wzr, w0
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: the load form (LDP) is not a store. (LDP WZR, WZR
    //    itself is CONSTRAINED UNPREDICTABLE and will not decode, so use
    //    distinct destinations.) --

    ldp_w_soff(&code[0], 0, 1, 2, 4);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: writeback forms update the base, so they are not
    //    equivalent to a plain STR. Pre-index (mode 011) base 0x29800000,
    //    post-index (mode 001) base 0x28800000. --

    encode_pair_soff(&code[0], 0x29800000u, 31, 31, 2, 4);  // pre-index
    assert(run_helper_check(code, 4) == 0);
    encode_pair_soff(&code[0], 0x28800000u, 31, 31, 2, 4);  // post-index
    assert(run_helper_check(code, 4) == 0);
}

// MUL Wd, Wn, Wm encoding (MADD with Ra=11111). Base 0x1B007C00.
static void mul_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x1B007C00u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// MUL Xd, Xn, Xm encoding. Base 0x9B007C00.
static void mul_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x9B007C00u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// SMULL Xd, Wn, Wm (SMADDL with Ra=11111). Base 0x9B207C00.
static void smull_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x9B207C00u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// UMULL Xd, Wn, Wm (UMADDL with Ra=11111). Base 0x9BA07C00.
static void umull_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x9BA07C00u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// SMADDL Xd, Wn, Wm, Xa with explicit Xa != XZR. Base 0x9B200000.
// Used to confirm a real (non-alias) SMADDL is not itself flagged.
static void smaddl_x(uint8_t out[4], unsigned rd, unsigned rn,
                     unsigned rm, unsigned ra)
{
    uint32_t op = 0x9B200000u
        | ((rm & 0x1Fu) << 16)
        | ((ra & 0x1Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// MADD Xd, Xn, Xm, Xa with explicit Xa != XZR. Base 0x9B000000.
static void madd_x(uint8_t out[4], unsigned rd, unsigned rn,
                   unsigned rm, unsigned ra)
{
    uint32_t op = 0x9B000000u
        | ((rm & 0x1Fu) << 16)
        | ((ra & 0x1Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_mul_strength_reduce(void)
{
    uint8_t code[16];

    // Positives use run_x0_dead: the fold deletes the MOV, so it is
    // deferred until the constant register (x0) is proven dead. The
    // helper appends a movz x0, #1 overwrite so the scan can emit.

    // movz x0, #8 ; mul x3, x2, x0  -> lsl x3, x2, #3  (power of 2).
    movz_x(&code[0], 0, 8, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // movz x0, #8 ; mul x3, x0, x2  -> lsl x3, x2, #3  (Rn == mov_rd).
    movz_x(&code[0], 0, 8, 0);
    mul_x(&code[4], 3, 0, 2);
    assert(run_x0_dead(code, 8) == 1);

    // W form: movz w0, #4 ; mul w3, w2, w0  -> lsl w3, w2, #2.
    movz_w(&code[0], 0, 4);
    mul_w(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // 2^N + 1: movz x0, #3 ; mul x3, x2, x0  -> add x3, x2, x2, lsl #1.
    movz_x(&code[0], 0, 3, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // 2^N + 1: movz x0, #5 ; mul x3, x2, x0  -> add x3, x2, x2, lsl #2.
    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // 2^N + 1: movz x0, #9 ; mul x3, x2, x0  -> add x3, x2, x2, lsl #3.
    movz_x(&code[0], 0, 9, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Large power-of-2: movz x0, #1, lsl #32 ; mul x3, x2, x0
    //                              -> lsl x3, x2, #32.
    movz_x(&code[0], 0, 1, 2);
    mul_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // 2^16 + 1: movz x0, #1, lsl #16 ; movk x0, #1 ; mul x3, x2, x0
    //                              -> add x3, x2, x2, lsl #16.
    // The MUL strength reduction fires, and so does
    // check_movz_movk_bitmask: 0x10001 is no 64-bit bitmask immediate,
    // but it is a 32-bit one, and orr w0, wzr, #0x10001 zero-extends
    // into x0.
    movz_x(&code[0], 0, 1, 1);
    movk_x(&code[4], 0, 1, 0);
    mul_x(&code[8], 3, 2, 0);
    assert(run_x0_dead(code, 12) == 2);

    // Negative: the constant register is live after the MUL, so the fold
    // must not fire -- deleting the MOV would break the later read.
    // movz x0,#8 ; mul x3,x2,x0 ; add x5,x6,x0 (reads x0). No trailing
    // overwrite, so the deferred finding is (correctly) never emitted.
    movz_x(&code[0], 0, 8, 0);
    mul_x(&code[4], 3, 2, 0);
    add_x(&code[8], 5, 6, 0);   // reads x0 -> live
    assert(run_helper_check(code, 12) == 0);

    // Negative: both operands from MOV (Rn == Rm == mov_rd). The LSL
    // rewrite (lsl x3, x0, #3 = 64) is valid only while the MOV
    // stays, so the chain the finding spans could never be deleted --
    // and the real rewrite for squaring a known constant is
    // materializing the folded value. Suppressed.
    movz_x(&code[0], 0, 8, 0);
    mul_x(&code[4], 3, 0, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Negative: 2^N - 1 case (7) is intentionally not folded.
    movz_x(&code[0], 0, 7, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: arbitrary non-pow2 / non-(2^N+1) constant.
    movz_x(&code[0], 0, 10, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: identity (C == 1).
    movz_x(&code[0], 0, 1, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: zero (C == 0).
    movz_x(&code[0], 0, 0, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: width mismatch -- 64-bit MOV, 32-bit MUL.
    movz_x(&code[0], 0, 8, 0);
    mul_w(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: width mismatch -- 32-bit MOV, 64-bit MUL.
    movz_w(&code[0], 0, 8);
    mul_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: MUL does not read the MOV destination.
    movz_x(&code[0], 0, 8, 0);
    mul_x(&code[4], 3, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // Negative: an intervening non-MOV closes the chain.
    movz_x(&code[0], 0, 8, 0);
    add_x(&code[4], 5, 5, 6);  // arbitrary unrelated insn
    mul_x(&code[8], 3, 2, 0);
    assert(run_helper_check(code, 12) == 0);

    // Negative: MUL with Rd = XZR discards the result.
    movz_x(&code[0], 0, 8, 0);
    mul_x(&code[4], 31, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: MADD with explicit Ra != XZR (not the MUL alias).
    movz_x(&code[0], 0, 8, 0);
    madd_x(&code[4], 3, 2, 0, 4);  // Ra = X4
    assert(run_helper_check(code, 8) == 0);

    // Bare MUL with no preceding MOV: no finding.
    mul_x(&code[0], 3, 2, 0);
    assert(run_helper_check(code, 4) == 0);

    // Negative: both MUL operands are the MOV destination (squaring
    // the constant). The shift/add rewrite would still read x0, so
    // the MOV could never be deleted.
    movz_x(&code[0], 0, 4, 0);
    mul_x(&code[4], 3, 0, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Same for the 2^N + 1 path (rewrite reads the operand twice).
    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 3, 0, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););
}

// MNEG Xd, Xn, Xm encoding (MSUB with Ra=11111). Base 0x9B00FC00.
static void mneg_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x9B00FC00u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// MNEG Wd, Wn, Wm. Base 0x1B00FC00.
static void mneg_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x1B00FC00u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// The forward register-liveness scan must treat a read-modify-write of
// the watched register as a READ (the deferred fold's register is still
// live), never as a kill: MOVK preserves its destination's other
// halfwords and BFI its uninvolved bits, so deleting the deferred
// producer would change their results. Capstone's operand flags cannot
// be taken at face value in either direction -- it marks the pure
// overwrites of the bitfield class (UBFX/LSR/...) read+write exactly
// like BFM proper, and reports NO flags at all on the atomics' register
// operands -- so insn_reg_access arbitrates from the raw encoding.
static void test_rmw_read_not_a_kill(void)
{
    uint8_t code[16];

    // mov x0, #5 ; mul x2, x1, x0 ; movk x0, #1, lsl #16 -- the MOVK
    // reads x0's other halfwords, so the deferred MUL strength
    // reduction must be discarded, not emitted.
    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 2, 1, 0);
    movk_x(&code[8], 0, 1, 1);
    assert(run_helper_check(code, 12) == 0);

    // Same with BFI as the read-modify-write: bfi x0, x1, #8, #8.
    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 2, 1, 0);
    write_le32(&code[8], 0xB3781C20u);
    assert(run_helper_check(code, 12) == 0);

    // Controls: genuine overwrites still emit the deferred finding --
    // both a MOVZ and a bitfield-class pure overwrite (ubfx x0, x3,
    // #1, #1), whose destination Capstone also marks read+write.
    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 2, 1, 0);
    movz_x(&code[8], 0, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 2, 1, 0);
    write_le32(&code[8], 0xD3410460u);   // ubfx x0, x3, #1, #1
    assert(run_helper_check(code, 12) == 1);

    // Atomics carry no operand access flags; the raw-encoding fallback
    // must stop the scan when one touches the watched register.

    // swp x0, x9, [x2] stores x0 to memory -- a read.
    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 2, 1, 0);
    write_le32(&code[8], 0xF8208049u);
    movz_x(&code[12], 0, 1, 0);
    assert(run_helper_check(code, 16) == 0);

    // cas x0, x9, [x2] compares against x0 -- a read.
    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 2, 1, 0);
    write_le32(&code[8], 0xC8A07C49u);
    movz_x(&code[12], 0, 1, 0);
    assert(run_helper_check(code, 16) == 0);

    // casp x0, x1, x2, x3, [x4] reads the PAIR x0:x1; watching x1
    // must also stop the scan.
    movz_x(&code[0], 1, 5, 0);
    mul_x(&code[4], 2, 3, 1);
    write_le32(&code[8], 0x48207C82u);
    movz_x(&code[12], 1, 1, 0);
    assert(run_helper_check(code, 16) == 0);

    // Control: an atomic not touching the watched register does not
    // stop the scan; the later overwrite emits.
    movz_x(&code[0], 0, 5, 0);
    mul_x(&code[4], 2, 1, 0);
    write_le32(&code[8], 0xF8258049u);   // swp x5, x9, [x2]
    movz_x(&code[12], 0, 1, 0);
    assert(run_helper_check(code, 16) == 1);
}

// MSUB Xd, Xn, Xm, Xa with explicit Xa != XZR. Base 0x9B008000.
static void msub_x(uint8_t out[4], unsigned rd, unsigned rn,
                   unsigned rm, unsigned ra)
{
    uint32_t op = 0x9B008000u
        | ((rm & 0x1Fu) << 16)
        | ((ra & 0x1Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_mneg_strength_reduce(void)
{
    uint8_t code[16];

    // Positives use run_x0_dead: the fold deletes the MOV, so emission is
    // deferred until the constant register (x0) is proven dead; the
    // helper appends a movz x0, #1 overwrite.

    // C = 1: movz x0, #1 ; mneg x3, x2, x0  -> neg x3, x2.
    movz_x(&code[0], 0, 1, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // C = 2^N (power of 2): movz x0, #8 ; mneg x3, x2, x0
    //                              -> neg x3, x2, lsl #3.
    movz_x(&code[0], 0, 8, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Commutativity (Rn == mov_rd): movz x0, #2 ; mneg x3, x0, x2
    //                              -> neg x3, x2, lsl #1.
    movz_x(&code[0], 0, 2, 0);
    mneg_x(&code[4], 3, 0, 2);
    assert(run_x0_dead(code, 8) == 1);

    // W form: movz w0, #4 ; mneg w3, w2, w0  -> neg w3, w2, lsl #2.
    movz_w(&code[0], 0, 4);
    mneg_w(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // C = 2^N - 1: movz x0, #3 ; mneg x3, x2, x0
    //                              -> sub x3, x2, x2, lsl #2.
    movz_x(&code[0], 0, 3, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // C = 2^N - 1: movz x0, #7 ; mneg x3, x2, x0
    //                              -> sub x3, x2, x2, lsl #3.
    movz_x(&code[0], 0, 7, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // C = 2^N - 1: movz x0, #15 ; mneg x3, x2, x0
    //                              -> sub x3, x2, x2, lsl #4.
    movz_x(&code[0], 0, 15, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Large power-of-2 via shifted MOVZ: 2^32.
    movz_x(&code[0], 0, 1, 2);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Negative: 2^N + 1 (5) is intentionally not folded for MNEG.
    movz_x(&code[0], 0, 5, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: 2^N + 1 (9).
    movz_x(&code[0], 0, 9, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: arbitrary constant (10).
    movz_x(&code[0], 0, 10, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: C = 0.
    movz_x(&code[0], 0, 0, 0);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: width mismatch.
    movz_w(&code[0], 0, 8);
    mneg_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: MNEG does not read the MOV destination.
    movz_x(&code[0], 0, 8, 0);
    mneg_x(&code[4], 3, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // Negative: intervening unrelated instruction closes the chain.
    movz_x(&code[0], 0, 8, 0);
    add_x(&code[4], 5, 5, 6);
    mneg_x(&code[8], 3, 2, 0);
    assert(run_helper_check(code, 12) == 0);

    // Negative: MSUB with explicit Ra != XZR (not the MNEG alias).
    movz_x(&code[0], 0, 8, 0);
    msub_x(&code[4], 3, 2, 0, 4);  // Ra = X4
    assert(run_helper_check(code, 8) == 0);

    // Sanity: an MUL pattern (bit 15 = 0) does NOT fire as MNEG.
    // movz x0, #8 ; mul x3, x2, x0 -- should fire as MUL strength
    // reduction (1 finding), but NOT as MNEG. Total findings == 1.
    movz_x(&code[0], 0, 8, 0);
    mul_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Negative: both MNEG operands are the MOV destination. The
    // rewrite would still read x0, so the MOV could never be deleted.
    movz_x(&code[0], 0, 8, 0);
    mneg_x(&code[4], 3, 0, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););
}

// UDIV Xd, Xn, Xm encoding. Base 0x9AC00800.
static void udiv_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x9AC00800u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// UDIV Wd, Wn, Wm encoding. Base 0x1AC00800.
static void udiv_w(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x1AC00800u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// SDIV Xd, Xn, Xm encoding. Base 0x9AC00C00 (opcode2 = 000011).
// Used only to verify SDIV does NOT match check_udiv_strength_reduce.
static void sdiv_x(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x9AC00C00u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_udiv_strength_reduce(void)
{
    uint8_t code[16];

    // Positives use run_x0_dead: the fold deletes the MOV, so emission is
    // deferred until the constant register (x0) is proven dead; the
    // helper appends a movz x0, #1 overwrite. (The Rd == mov_rd case
    // below instead overwrites x0 itself, so it needs no helper.)

    // movz x0, #8 ; udiv x3, x2, x0  -> lsr x3, x2, #3.
    movz_x(&code[0], 0, 8, 0);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // W form: movz w0, #4 ; udiv w3, w2, w0  -> lsr w3, w2, #2.
    movz_w(&code[0], 0, 4);
    udiv_w(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Larger power-of-2: movz x0, #1024 ; udiv x3, x2, x0
    //                              -> lsr x3, x2, #10.
    movz_x(&code[0], 0, 1024, 0);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Large power-of-2 via shifted MOVZ: movz x0, #1, lsl #32 ; ...
    movz_x(&code[0], 0, 1, 2);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // 0x10000 (pow2 in upper half) via a single shifted MOVZ.
    // movz x0, #1, lsl #16 ; udiv x3, x2, x0  -> lsr x3, x2, #16.
    movz_x(&code[0], 0, 1, 1);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Rd == mov_rd is fine: rewrite clobbers x0 with a value still
    // derived from x0 the divisor -- and that clobber is itself the
    // overwrite that proves the constant dead, so no helper is needed.
    // movz x0, #8 ; udiv x0, x2, x0  -> lsr x0, x2, #3.
    movz_x(&code[0], 0, 8, 0);
    udiv_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // Negative: Rn == mov_rd (the constant divided by itself). The
    // LSR rewrite (lsr x3, x0, #3 = 1) is valid only while the MOV
    // stays, so the chain the finding spans could never be deleted --
    // and the real rewrite for C / C is mov x3, #1. Suppressed.
    movz_x(&code[0], 0, 8, 0);
    udiv_x(&code[4], 3, 0, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Negative: non-power-of-2 (C = 3).
    movz_x(&code[0], 0, 3, 0);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: non-power-of-2 (C = 10).
    movz_x(&code[0], 0, 10, 0);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: 2^N - 1 (C = 7).
    movz_x(&code[0], 0, 7, 0);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: identity (C = 1).
    movz_x(&code[0], 0, 1, 0);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: zero divisor (C = 0).
    movz_x(&code[0], 0, 0, 0);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: UDIV is not commutative. mov_rd == Rn (dividend) is
    // NOT a foldable pattern -- the constant would need a reciprocal.
    // movz x0, #8 ; udiv x3, x0, x2 -- x2 unrelated.
    movz_x(&code[0], 0, 8, 0);
    udiv_x(&code[4], 3, 0, 2);
    assert(run_helper_check(code, 8) == 0);

    // Negative: UDIV does not read the MOV destination at all.
    movz_x(&code[0], 0, 8, 0);
    udiv_x(&code[4], 3, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // Negative: width mismatch -- 64-bit MOV, 32-bit UDIV.
    movz_x(&code[0], 0, 8, 0);
    udiv_w(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: width mismatch -- 32-bit MOV, 64-bit UDIV.
    movz_w(&code[0], 0, 8);
    udiv_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: an intervening non-MOV closes the chain.
    movz_x(&code[0], 0, 8, 0);
    add_x(&code[4], 5, 5, 6);
    udiv_x(&code[8], 3, 2, 0);
    assert(run_helper_check(code, 12) == 0);

    // Negative: Rd = XZR discards the result.
    movz_x(&code[0], 0, 8, 0);
    udiv_x(&code[4], 31, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: Rn = XZR makes the dividend always zero.
    movz_x(&code[0], 0, 8, 0);
    udiv_x(&code[4], 3, 31, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Negative: dividend is the MOV destination itself (the constant
    // divided by itself). The LSR rewrite would still read x0, so
    // the MOV could never be deleted.
    movz_x(&code[0], 0, 8, 0);
    udiv_x(&code[4], 3, 0, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Negative: SDIV by 2^N is NOT equivalent to ASR (wrong rounding
    // on negative dividends). Same encoding block, opcode2 = 000011.
    movz_x(&code[0], 0, 8, 0);
    sdiv_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Bare UDIV with no preceding MOV: no finding.
    udiv_x(&code[0], 3, 2, 0);
    assert(run_helper_check(code, 4) == 0);
}

// CMP Xn, Xm (shifted-register form: SUBS XZR, Xn, Xm, LSL #0).
// Base 0xEB00001F (sf=1, op=1=SUB, S=1, shift=00, bit21=0, Rd=11111).
static void cmp_x_reg_sr(uint8_t out[4], unsigned rn, unsigned rm)
{
    uint32_t op = 0xEB00001Fu
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}

// CMN Xn, Xm (ADDS XZR, Xn, Xm, LSL #0). Base 0xAB00001F.
static void cmn_x_reg_sr(uint8_t out[4], unsigned rn, unsigned rm)
{
    uint32_t op = 0xAB00001Fu
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5);
    write_le32(out, op);
}


static void test_mov_cage_orr_add(void)
{
    uint8_t code[16];

    // movz x16, #0x11 ; orr x0, x28, x16 -> add x0, x28, #0x11 (the V8
    // undefined-root load). Only under the V8CAGE bit; silent without
    // it. The CLI's -m v8 mask (both V8 bits) arms it the same way.
    movz_x(&code[0], 16, 0x11, 0);
    orr_x(&code[4], 0, 28, 16);
    assert(run_v8cage_reg_dead(code, 8, 16) == 1);
    assert(run_reg_dead(code, 8, 16) == 0);
    movz_x(&code[8], 16, 1, 0);
    assert(run_features_check(code, 12, ARMLINT_FEATURE_V8) == 1);

    // Commuted spelling: orr x0, x16, x28.
    movz_x(&code[0], 16, 0x11, 0);
    orr_x(&code[4], 0, 16, 28);
    assert(run_v8cage_reg_dead(code, 8, 16) == 1);

    // LSL #12-form immediate: 0x5000 encodes as add #0x5, lsl #12.
    movz_x(&code[0], 16, 0x5000, 0);
    orr_x(&code[4], 0, 28, 16);
    assert(run_v8cage_reg_dead(code, 8, 16) == 1);

    // Base is not the cage register (x27): silent even with the feature.
    movz_x(&code[0], 16, 0x11, 0);
    orr_x(&code[4], 0, 27, 16);
    assert(run_v8cage_reg_dead(code, 8, 16) == 0);

    // Offset outside the ADD immediate range (0x12340000): silent.
    movz_x(&code[0], 16, 0x1234, 1);
    orr_x(&code[4], 0, 28, 16);
    assert(run_v8cage_reg_dead(code, 8, 16) == 0);

    // 32-bit ORR form: the invariant argument is 64-bit only; silent.
    movz_x(&code[0], 16, 0x11, 0);
    orr_w(&code[4], 0, 28, 16);
    assert(run_v8cage_reg_dead(code, 8, 16) == 0);

    // The scratch stays live (read after the ORR): the deferred
    // finding must not be emitted.
    movz_x(&code[0], 16, 0x11, 0);
    orr_x(&code[4], 0, 28, 16);
    add_x(&code[8], 1, 2, 16);
    assert(run_v8cage_reg_dead(code, 12, 16) == 0);
}

// check_mov_cmp_branch_bvs: INT_MIN or INT_MAX, compared for equality
// and branched on. Counted by name -- a two-instruction chain reaching
// INT32_MAX is also a "suboptimal MOVZ/MOVK sequence", and the
// negatives hand their shapes to the sibling folds.
static const char *const kBvs =
    "MOV + CMP + B.EQ/NE against INT_MIN/INT_MAX foldable to B.VS/B.VC";

// The B.VS fold proves NZCV and the constant register (x0 in every case
// here) dead where its branch goes, as well as on the fall-through: so
// each fragment's B.conds are sent to a block planted past its end that
// kills both -- adds x0, x1, x2 ; ret -- and the case runs with the
// scanned buffer. The array needs eight spare bytes.
static int run_bvs(uint8_t *code, size_t len)
{
    for (size_t i = 0; i < len; i += 4) {
        uint32_t w = (uint32_t)code[i] | (uint32_t)code[i + 1] << 8
            | (uint32_t)code[i + 2] << 16 | (uint32_t)code[i + 3] << 24;
        if ((w & 0xFF000010u) == 0x54000000u) {
            b_cond(&code[i], w & 0xFu, (int32_t)(len - i));
        }
    }
    encode_sr(&code[len], 0xAB000000u, 0, 1, 2);
    ret_(&code[len + 4]);
    return run_named_buffer_check(code, len + 8, kBvs, NULL, 0);
}

static void test_mov_cmp_branch_bvs(void)
{
    uint8_t code[40];

    // -- Positives: INT64_MIN (movz x0, #0x8000, lsl #48) --

    // movz ; cmp x2, x0 ; b.eq ; movz x0, #1 (x0 dead) ; adds w3, w4,
    // w5 (NZCV dead) ; ret -> cmp xzr, x2 ; b.vs.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 1);

    // The proofs land in either order; b.ne -> b.vc.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 1, 8);
    adds_w(&code[12], 3, 4, 5);
    movz_x(&code[16], 0, 2, 0);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 1);

    // One instruction settles both: adds x0, x1, x2 overwrites the
    // constant register and NZCV at once.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    encode_sr(&code[12], 0xAB000000u, 0, 1, 2);
    ret_(&code[16]);
    assert(run_bvs(code, 20) == 1);

    // Once the register is dead, RET proves NZCV dead (terminator).
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    ret_(&code[16]);
    assert(run_bvs(code, 20) == 1);

    // The constant in the Rn slot: equality is symmetric.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 0, 2);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 1);

    // W form: movz w0, #0x8000, lsl #16 (INT32_MIN) ; cmp w2, w0 ;
    // b.ne -> cmp wzr, w2 ; b.vc.
    movz_w_hw(&code[0], 0, 0x8000, 1);
    cmp_w_reg(&code[4], 2, 0);
    b_cond(&code[8], 1, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 1);

    // INT64_MAX (movn x0, #0x8000, lsl #48) -> cmn x2, #1 ; b.vs.
    movn_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 1);

    // INT32_MAX (movn w0, #0x8000, lsl #16) -> cmn w2, #1 ; b.vc.
    movn_w_hw(&code[0], 0, 0x8000, 1);
    cmp_w_reg(&code[4], 2, 0);
    b_cond(&code[8], 1, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 1);

    // A two-instruction chain: movz w0, #0xffff ; movk w0, #0x7fff,
    // lsl #16 (INT32_MAX) ; cmp w2, w0 ; b.eq.
    movz_w(&code[0], 0, 0xffff);
    movk_w(&code[4], 0, 0x7fff, 1);
    cmp_w_reg(&code[8], 2, 0);
    b_cond(&code[12], 0, 8);
    movz_x(&code[16], 0, 2, 0);
    adds_w(&code[20], 3, 4, 5);
    ret_(&code[24]);
    assert(run_bvs(code, 28) == 1);

    // Thirty-one undecided instructions fit the thirty-two-instruction
    // window; thirty-two expire it.
    for (int fill = 31; fill <= 32; fill++) {
        uint8_t big[12 + 32 * 4 + 12 + 8];
        movz_x(&big[0], 0, 0x8000, 3);
        cmp_x_reg(&big[4], 2, 0);
        b_cond(&big[8], 0, 8);
        for (int i = 0; i < fill; i++) {
            movz_w(&big[12 + i * 4], 5, (uint16_t)(i + 1));
        }
        size_t at = 12 + (size_t)fill * 4;
        movz_x(&big[at], 0, 1, 0);
        adds_w(&big[at + 4], 3, 4, 5);
        ret_(&big[at + 8]);
        assert(run_bvs(big, at + 12)
               == (fill == 31 ? 1 : 0));
    }

    // The branch's target reads what the rewrite changes: the flags
    // (the rewrite agrees on V alone), or the constant it never makes.
    // tools/rwfuzz ran the fold into the first.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 12);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    csel_x(&code[20], 6, 7, 8, 11);     // L: csel x6, x7, x8, lt
    ret_(&code[24]);
    assert(run_named_buffer_check(code, 28, kBvs, NULL, 0) == 0);
    add_x(&code[20], 6, 0, 7);          // L: add x6, x0, x7
    assert(run_named_buffer_check(code, 28, kBvs, NULL, 0) == 0);
    encode_sr(&code[20], 0xAB000000u, 0, 1, 2); // L: adds x0, x1, x2
    assert(run_named_buffer_check(code, 28, kBvs, NULL, 0) == 1);

    // -- Negatives --

    // An add/sub-encodable constant is the CMP-immediate fold's.
    movz_x(&code[0], 0, 100, 0);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // So is a sign-crossed one: movn x0, #4 is -5, cmn x2, #5.
    movn_x(&code[0], 0, 4, 0);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // No immediate form of any kind: 0x1234.
    movz_x(&code[0], 0, 0x1234, 0);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // A bitmask immediate that is neither extreme -- the general
    // eor + cbz form, TODO.md's: movz w0, #0xffff, and the chain movz
    // w0, #0xffff ; movk w0, #0x3fff, lsl #16 (0x3fffffff).
    movz_w(&code[0], 0, 0xffff);
    cmp_w_reg(&code[4], 2, 0);
    b_cond(&code[8], 1, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);
    movz_w(&code[0], 0, 0xffff);
    movk_w(&code[4], 0, 0x3fff, 1);
    cmp_w_reg(&code[8], 2, 0);
    b_cond(&code[12], 0, 8);
    movz_x(&code[16], 0, 2, 0);
    adds_w(&code[20], 3, 4, 5);
    ret_(&code[24]);
    assert(run_bvs(code, 28) == 0);

    // The W sign bit in an X chain (movz x0, #0x8000, lsl #16) is
    // not the X sign bit.
    movz_x(&code[0], 0, 0x8000, 1);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // All-ones (movn x0, #0) is cmn #1's; zero is the MOV #0 fold's.
    movn_x(&code[0], 0, 0, 0);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);
    movz_x(&code[0], 0, 0, 0);
    assert(run_bvs(code, 24) == 0);

    // An ordered condition (b.lo) needs the subtraction.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 3, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // Width mismatch: a W chain (INT32_MIN) feeding an X compare.
    movz_w_hw(&code[0], 0, 0x8000, 1);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // The other operand ZR, or the constant register itself.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 31, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);
    cmp_x_reg(&code[4], 0, 0);
    assert(run_bvs(code, 24) == 0);

    // Not adjacent: a NOP between the CMP and the branch.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    nop_insn(&code[8]);
    b_cond(&code[12], 0, 8);
    movz_x(&code[16], 0, 2, 0);
    adds_w(&code[20], 3, 4, 5);
    ret_(&code[24]);
    assert(run_bvs(code, 28) == 0);

    // NZCV read after the branch (b.lt), even with the register dead.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    movz_x(&code[12], 0, 2, 0);
    b_cond(&code[16], 11, 8);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // The instruction that kills the register reads NZCV: csel w0,
    // w1, w2, lo. The break wins over the settled proof.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    csel_w(&code[12], 0, 1, 2, 3);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // The constant register read after the branch: add x3, x2, x0.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    add_x(&code[12], 3, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // A call before the register dies discards: NZCV is dead across
    // it, but the register scan makes no PCS assumption.
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 8);
    bl_(&code[12], 0x100);
    movz_x(&code[16], 0, 2, 0);
    ret_(&code[20]);
    assert(run_bvs(code, 24) == 0);

    // Side entry: a branch into the CMP refuses the finding; one to
    // the chain's first instruction is fine (run_buffer_check builds
    // the branch-target map).
    movz_x(&code[0], 0, 0x8000, 3);
    cmp_x_reg(&code[4], 2, 0);
    b_cond(&code[8], 0, 12);            // b.eq L
    movz_x(&code[12], 0, 2, 0);
    adds_w(&code[16], 3, 4, 5);
    encode_sr(&code[20], 0xAB000000u, 0, 1, 2); // L: adds x0: both die
    cbz_cbnz(&code[24], 1, 0, 9, -5);   // cbz x9, the CMP
    ret_(&code[28]);
    assert(run_named_buffer_check(code, 32, kBvs, NULL, 0) == 0);
    cbz_cbnz(&code[24], 1, 0, 9, -6);   // cbz x9, the chain's start
    assert(run_named_buffer_check(code, 32, kBvs, NULL, 0) == 1);

    // -- Other consumers, as words with the buffer set. --
    static const struct {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // cmp x2, x0 ; csel x3, xzr, x4, eq ; mov x0, #1 ; adds ; ret
        { { 0xD2F00000u, 0xEB00005Fu, 0x9A8403E3u, 0xD2800020u, 0x2B0700C5u,
            0xD65F03C0u }, 6, 1, "-> cmp xzr, x2 ; csel x3, xzr, x4, vs" },
        // cset w0, ne writes the constant register (an alias prints the
        // inverse of its encoded condition; the text decides).
        { { 0xD2F00000u, 0xEB00005Fu, 0x1A9F07E0u, 0x2B0700C5u, 0xD65F03C0u },
          5, 1, "-> cmp xzr, x2 ; cset w0, vc" },
        // A CCMP against the constant register, then its b.eq: Z of the
        // failure flags (#4) becomes V (#1). The branch lands on adds
        // x0, x1, x2, where the constant and the flags both die.
        { { 0xD2F00000u, 0xEB00005Fu, 0xFA401064u, 0x54000040u, 0xD2800020u,
            0xAB020020u, 0xD65F03C0u }, 7, 1,
          "-> cmp xzr, x2 ; ccmp xzr, x3, #1, vc ; b.vs 0x14" },
        // INT_MAX: the CCMP becomes a CCMN #1, the consumer a CSEL.
        { { 0x92F00000u, 0xEB00005Fu, 0xFA401064u, 0x9A8710C5u, 0xD2800020u,
            0x2B0700C5u, 0xD65F03C0u }, 7, 1,
          "-> cmn x2, #1 ; ccmn x3, #1, #1, vc ; csel x5, x6, x7, vc" },
        // Negatives: a CCMP that only reads the flags (its branch ends
        // the register scan); a CCMP on another condition; a select
        // reading the constant register; a second CCMP where the
        // consumer must be.
        { { 0xD2F00000u, 0xEB00005Fu, 0xFA441060u, 0x54000040u, 0xD2800020u,
            0xD65F03C0u }, 6, 0, NULL },
        { { 0xD2F00000u, 0xEB00005Fu, 0xFA44B060u, 0x54000040u, 0xD2800020u,
            0xD65F03C0u }, 6, 0, NULL },
        { { 0xD2F00000u, 0xEB00005Fu, 0x9A840003u, 0xD2800020u, 0x2B0700C5u,
            0xD65F03C0u }, 6, 0, NULL },
        { { 0xD2F00000u, 0xEB00005Fu, 0xFA401064u, 0xFA4010A4u, 0x54000060u,
            0xD2800020u, 0x2B0700C5u, 0xD65F03C0u }, 8, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("bvs consumer", i, kBvs, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_mov_add_sub_imm_fold(void)
{
    uint8_t code[16];

    // Positives use run_x0_dead: the fold deletes the MOV, so emission is
    // deferred until the constant register (x0) is proven dead; the
    // helper appends a movz x0, #1 overwrite. (The CMP/CMN aliases have
    // Rd = 31, so they defer too and likewise need the overwrite.)

    // movz x0, #100 ; add x3, x2, x0  -> add x3, x2, #100.
    movz_x(&code[0], 0, 100, 0);
    add_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Commutativity: movz x0, #100 ; add x3, x0, x2.
    movz_x(&code[0], 0, 100, 0);
    add_x(&code[4], 3, 0, 2);
    assert(run_x0_dead(code, 8) == 1);

    // W form: movz w0, #50 ; add w3, w2, w0.
    movz_w(&code[0], 0, 50);
    add_w(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // ADDS variant: movz x0, #100 ; adds x3, x2, x0  -> adds x3, x2, #100.
    movz_x(&code[0], 0, 100, 0);
    encode_sr(&code[4], 0xAB000000u, 3, 2, 0);  // ADDS X3, X2, X0
    assert(run_x0_dead(code, 8) == 1);

    // SUB: movz x0, #100 ; sub x3, x2, x0  -> sub x3, x2, #100.
    movz_x(&code[0], 0, 100, 0);
    sub_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // SUBS: movz x0, #100 ; subs x3, x2, x0  -> subs x3, x2, #100.
    movz_x(&code[0], 0, 100, 0);
    subs_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // CMP (SUBS XZR, ...): movz x0, #100 ; cmp x2, x0  -> cmp x2, #100.
    movz_x(&code[0], 0, 100, 0);
    cmp_x_reg_sr(&code[4], 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // CMN (ADDS XZR, ...): movz x0, #100 ; cmn x2, x0  -> cmn x2, #100.
    movz_x(&code[0], 0, 100, 0);
    cmn_x_reg_sr(&code[4], 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // imm12 boundary: C = 0xFFF (= 4095) fits without shift.
    movz_x(&code[0], 0, 0xFFF, 0);
    add_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // imm12 << 12: C = 0x1000 fits with sh=1.
    movz_x(&code[0], 0, 0x1000, 0);
    add_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // imm12 << 12 top boundary: C = 0xFFF000 fits with sh=1. A
    // single MOVZ can't reach 0xFFF000 (12-bit offset within a
    // 16-bit slot doesn't align to the shift granularity), so the
    // value is built with a MOVZ + MOVK chain. The chain is itself
    // a bitmask immediate (a contiguous 12-bit run), so this run
    // also produces a check_movz_movk_bitmask finding -- the assert
    // counts both: the MOV+ADD fold plus the bitmask shrink. The
    // dual finding is deliberate; it documents the cross-check
    // interaction at this exact boundary.
    movz_x(&code[0], 0, 0xF000, 0);          // x0 = 0xF000
    movk_x(&code[4], 0, 0xFF, 1);            // x0 = 0x00FF_F000
    add_x(&code[8], 3, 2, 0);
    // The bitmask-shrink finding emits immediately at the ADD; the
    // MOV+ADD fold is deferred and emits at the appended x0 overwrite.
    assert(run_x0_dead(code, 12) == 2);

    // imm12 << 12 above boundary: C = 0x1000000 doesn't fit
    // (alignment is fine, but (C >> 12) = 0x1000 > 0xFFF). Use a
    // single MOVZ #0x100, lsl #16 to avoid triggering the bitmask
    // check (single MOV does not produce a "suboptimal sequence"
    // finding because mov_close requires >= 2 chain entries).
    movz_x(&code[0], 0, 0x100, 1);           // x0 = 0x0100_0000
    add_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: C = 4097 doesn't fit (not <= 4095, not a multiple of 4096).
    movz_x(&code[0], 0, 0x1001, 0);
    add_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: SUB with Rn from MOV (would need reverse-subtract).
    movz_x(&code[0], 0, 100, 0);
    sub_x(&code[4], 3, 0, 2);  // SUB X3, X0, X2 -- Rn = X0 (from MOV)
    assert(run_helper_check(code, 8) == 0);

    // C = 0 is intentionally not folded by check_mov_add_sub_imm_fold
    // (the rewrite "ADD Rd, Rn, #0" is the MOV-or-no-op case). But
    // check_mov_zero_to_xzr DOES fire on this pattern with a different
    // rewrite suggestion ("use XZR for the second operand"), so the
    // overall finding count is 1 -- once X0 is dead after the consumer.
    movz_x(&code[0], 0, 0, 0);
    add_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Negative: width mismatch (MOV W, ADD X).
    movz_w(&code[0], 0, 100);
    add_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: width mismatch (MOV X, ADD W).
    movz_x(&code[0], 0, 100, 0);
    add_w(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADD does not read the MOV destination.
    movz_x(&code[0], 0, 100, 0);
    add_x(&code[4], 3, 2, 1);  // X1 instead of X0
    assert(run_helper_check(code, 8) == 0);

    // Negative: intervening instruction closes the chain.
    movz_x(&code[0], 0, 100, 0);
    add_x(&code[4], 5, 5, 6);  // unrelated insn
    add_x(&code[8], 3, 2, 0);
    assert(run_helper_check(code, 12) == 0);

    // Negative: non-S ADD with Rd = XZR (dead code, skip).
    movz_x(&code[0], 0, 100, 0);
    add_x(&code[4], 31, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: shifted ADD (imm6 != 0) doesn't fold.
    // ADD X3, X2, X0, LSL #2 -- imm6=2.
    movz_x(&code[0], 0, 100, 0);
    uint32_t op_lsl2 = 0x8B000000u | (0u << 16) | (2u << 10) | (2u << 5) | 3u;
    code[4] = op_lsl2 & 0xff;
    code[5] = (op_lsl2 >> 8) & 0xff;
    code[6] = (op_lsl2 >> 16) & 0xff;
    code[7] = (op_lsl2 >> 24) & 0xff;
    assert(run_helper_check(code, 8) == 0);

    // Negative: both ADD operands are the MOV destination. The
    // immediate rewrite would still read x0, so the MOV could never
    // be deleted.
    movz_x(&code[0], 0, 100, 0);
    add_x(&code[4], 3, 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // SUB of the constant register against itself: silent here (same
    // reason); only the self-op identity check flags the SUB.
    movz_x(&code[0], 0, 100, 0);
    sub_x(&code[4], 3, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // CMP of the constant register against itself (SUBS ZR via the
    // S-variant path): also suppressed.
    movz_x(&code[0], 0, 100, 0);
    cmp_x_reg_sr(&code[4], 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Sign-crossed folds: a negative constant whose magnitude
    //    encodes folds into the opposite-sign consumer. Exact for
    //    every flag: SUBS of -C and ADDS of #C perform the identical
    //    65-bit sum. --

    // mov x8, #-5 ; add x0, x1, x8 ; (x8 dies) -> sub x0, x1, #5.
    movn_x(&code[0], 8, 4, 0);
    add_x(&code[4], 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // mov x8, #-5 ; sub x0, x1, x8 -> add x0, x1, #5.
    movn_x(&code[0], 8, 4, 0);
    sub_x(&code[4], 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // CMP alias: mov x8, #-5 ; cmp x0, x8 -> cmn x0, #5.
    movn_x(&code[0], 8, 4, 0);
    write_le32(&code[4], 0xEB00001Fu | (8u << 16) | (0u << 5));
    assert(run_reg_dead(code, 8, 8) == 1);

    // CMN alias: mov x8, #-5 ; cmn x0, x8 -> cmp x0, #5.
    movn_x(&code[0], 8, 4, 0);
    write_le32(&code[4], 0xAB00001Fu | (8u << 16) | (0u << 5));
    assert(run_reg_dead(code, 8, 8) == 1);

    // W-form: mov w8, #-5 ; add w0, w1, w8 -> sub w0, w1, #5.
    movn_w(&code[0], 8, 4);
    add_w(&code[4], 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Shifted magnitude: mov x8, #-0x5000 ; add x0, x1, x8
    //   -> sub x0, x1, #0x5000 (magnitude fits imm12 << 12).
    movn_x(&code[0], 8, 0x4FFF, 0);
    add_x(&code[4], 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Negative magnitude that fits no encoding (0x1001): no fold in
    // either direction.
    movn_x(&code[0], 8, 0x1000, 0);
    add_x(&code[4], 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 0);
}

static void test_mov_add_sub_split(void)
{
    const char *name = "MOV + ADD/SUB foldable to two immediate ADD/SUBs";
    // mov w9, #0xdeb8 ; movk w9, #0x1, lsl #16: w9 = 0x1deb8, the
    // rustc field offset the fold was found on. KILL overwrites x9.
    enum {
        MOVZ_W = 0x529BD709u, MOVK_W = 0x72A00029u, KILL = 0xD29A3DA9u,
    };
    static const struct {
        uint32_t words[5];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // The ADD overwrites the constant register: emitted at once.
        { { MOVZ_W, MOVK_W, 0x8B090009u }, 3, 1,
          "-> add x9, x0, #0x1d, lsl #12 ; add x9, x9, #0xeb8 "
          "(a cycle more: x0 passes two dependent adds)" },
        // Into another register, once x9 is overwritten unread; not
        // when it is read again, nor when nothing proves it dead.
        { { MOVZ_W, MOVK_W, 0x8B090015u, KILL }, 4, 1,
          "-> add x21, x0, #0x1d, lsl #12 ; add x21, x21, #0xeb8 "
          "(a cycle more: x0 passes two dependent adds)" },
        { { MOVZ_W, MOVK_W, 0x8B090015u, 0x8B090036u }, 4, 0, NULL },
        { { MOVZ_W, MOVK_W, 0x8B090015u }, 3, 0, NULL },
        // ADD takes the constant in either operand, SUB only in Rm.
        { { MOVZ_W, MOVK_W, 0x8B000135u, KILL }, 4, 1,
          "-> add x21, x0, #0x1d, lsl #12 ; add x21, x21, #0xeb8 "
          "(a cycle more: x0 passes two dependent adds)" },
        { { MOVZ_W, MOVK_W, 0xCB090015u, KILL }, 4, 1,
          "-> sub x21, x0, #0x1d, lsl #12 ; sub x21, x21, #0xeb8 "
          "(a cycle more: x0 passes two dependent subs)" },
        { { MOVZ_W, MOVK_W, 0xCB000135u, KILL }, 4, 0, NULL },
        // mov x9, #-0x1deb8: a negative constant splits into the
        // opposite operation.
        { { 0x929BD6E9u, 0xF2BFFFC9u, 0x8B090015u, KILL }, 4, 1,
          "-> sub x21, x0, #0x1d, lsl #12 ; sub x21, x21, #0xeb8 "
          "(a cycle more: x0 passes two dependent subs)" },
        { { 0x929BD6E9u, 0xF2BFFFC9u, 0xCB090015u, KILL }, 4, 1,
          "-> add x21, x0, #0x1d, lsl #12 ; add x21, x21, #0xeb8 "
          "(a cycle more: x0 passes two dependent adds)" },
        // mov w9, #-0x1deb8 is negative to a W ADD, but an X ADD reads
        // it zero-extended: 0xfffe2148, which no two immediates reach.
        { { 0x129BD6E9u, 0x72BFFFC9u, 0x0B090015u, KILL }, 4, 1,
          "-> sub w21, w0, #0x1d, lsl #12 ; sub w21, w21, #0xeb8 "
          "(a cycle more: w0 passes two dependent subs)" },
        { { 0x129BD6E9u, 0x72BFFFC9u, 0x8B090015u, KILL }, 4, 0, NULL },
        // A W ADD reads an X chain's low half: all three MOVs go.
        { { 0xD29BD709u, 0xF2A00029u, 0xF2C24689u, 0x0B090015u, KILL }, 5,
          1, "-> add w21, w0, #0x1d, lsl #12 ; add w21, w21, #0xeb8 "
          "(a cycle more: w0 passes two dependent adds)" },
        // mov w9, #0x125678, into a W ADD in place and a W SUB.
        { { 0x528ACF09u, 0x72A00249u, 0x0B090000u, KILL }, 4, 1,
          "-> add w0, w0, #0x125, lsl #12 ; add w0, w0, #0x678 "
          "(a cycle more: w0 passes two dependent adds)" },
        { { 0x528ACF09u, 0x72A00249u, 0x4B090015u, KILL }, 4, 1,
          "-> sub w21, w0, #0x125, lsl #12 ; sub w21, w21, #0x678 "
          "(a cycle more: w0 passes two dependent subs)" },
        // The flag-setting forms set the flags of the whole sum.
        { { MOVZ_W, MOVK_W, 0xAB090015u, KILL }, 4, 0, NULL },
        // mov w9, #0x1234 is one instruction: two ADDs save nothing.
        { { 0x52824689u, 0x8B090015u, KILL }, 3, 0, NULL },
        // 0x1235678 is past 2^24.
        { { 0x528ACF09u, 0x72A02469u, 0x8B090015u, KILL }, 4, 0, NULL },
        // 0x1ffff is a bitmask immediate: check_movz_movk_bitmask's.
        { { 0x529FFFE9u, MOVK_W, 0x8B090015u, KILL }, 4, 0, NULL },
        // 0x12000 is one immediate (0x12, lsl #12).
        { { 0x52840009u, MOVK_W, 0x8B090015u, KILL }, 4, 0, NULL },
        // A shifted constant, the constant twice, a gap, a write to
        // ZR, and ZR as the other operand.
        { { MOVZ_W, MOVK_W, 0x8B090815u, KILL }, 4, 0, NULL },
        { { MOVZ_W, MOVK_W, 0x8B090135u, KILL }, 4, 0, NULL },
        { { MOVZ_W, MOVK_W, 0xCA040063u, 0x8B090015u, KILL }, 5, 0, NULL },
        { { MOVZ_W, MOVK_W, 0x8B09001Fu, KILL }, 4, 0, NULL },
        { { MOVZ_W, MOVK_W, 0x8B0903F5u, KILL }, 4, 0, NULL },
        // An SP base takes the extended-register form: VIXL's sum of
        // a pair's offset and SP, in place, and a SUB into another
        // register.
        // add x9, sp, x9
        { { MOVZ_W, MOVK_W, 0x8B2963E9u }, 3, 1,
          "-> add x9, sp, #0x1d, lsl #12 ; add x9, x9, #0xeb8 "
          "(a cycle more: sp passes two dependent adds)" },
        // sub x21, sp, x9
        { { MOVZ_W, MOVK_W, 0xCB2963F5u, KILL }, 4, 1,
          "-> sub x21, sp, #0x1d, lsl #12 ; sub x21, x21, #0xeb8 "
          "(a cycle more: sp passes two dependent subs)" },
        // Not into SP, which would hold a partial sum; nor a shifted
        // or sign-extended constant; nor the flag-setting form.
        // add sp, sp, x9; add x21, sp, x9, lsl #2; add x21, sp, w9, sxtw; adds x21, sp, x9
        { { MOVZ_W, MOVK_W, 0x8B2963FFu, KILL }, 4, 0, NULL },
        { { MOVZ_W, MOVK_W, 0x8B296BF5u, KILL }, 4, 0, NULL },
        { { MOVZ_W, MOVK_W, 0x8B29C3F5u, KILL }, 4, 0, NULL },
        { { MOVZ_W, MOVK_W, 0xAB2963F5u, KILL }, 4, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("mov_add_sub_split", i, name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}


static void test_cheap_const_copy(void)
{
    const char *live_zero =
        "MOV of live zero constant foldable to MOV from ZR";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    uint8_t code[16];

    // The move-resolver argument-homing shape: movz w1, #1 ; mov x2, x1.
    // The value rematerializes as one instruction at 64 bits, so the
    // dependent copy should be an independent mov x2, #1. Both registers
    // stay live (both are call arguments), so no deadness gate applies
    // and no overwrite appendix is needed.
    movz_w(&code[0], 1, 1);
    mov_x_reg(&code[4], 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // Same-width W copy.
    movz_w(&code[0], 1, 1);
    mov_w_reg(&code[4], 2, 1);
    assert(run_helper_check(code, 8) == 1);

    // MOVN producer: mov x3, #-1 ; mov x4, x3.
    movn_x(&code[0], 3, 0, 0);
    mov_x_reg(&code[4], 4, 3);
    assert(run_helper_check(code, 8) == 1);

    // W MOVN + X copy: the copy reads 0xffffffff zero-extended, still a
    // one-instruction constant (logical immediate) at 64 bits.
    movn_w(&code[0], 5, 0);
    mov_x_reg(&code[4], 6, 5);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // W MOVN #0x1234 + X copy: 0xffffedcb zero-extends to a value that
    // needs two instructions at 64 bits -- the copy is the cheapest form.
    movn_w(&code[0], 5, 0x1234);
    mov_x_reg(&code[4], 6, 5);
    assert(run_helper_check(code, 8) == 0);

    // Multi-instruction chain (MOVZ+MOVK): rematerializing would cost
    // more, and a linker-patched address sequence must keep the copy.
    movz_x(&code[0], 7, 0x6789, 0);
    movk_x(&code[4], 7, 0x2345, 1);
    mov_x_reg(&code[8], 8, 7);
    assert(run_helper_check(code, 12) == 0);

    // Zero chain: MOV #0 -> ZR territory. Exactly one finding (that
    // check's, deferred until x0 is dead) -- this check must not add a
    // second one.
    movz_w(&code[0], 0, 0);
    mov_x_reg(&code[4], 10, 0);
    assert(run_x0_dead(code, 8) == 1);
    assert(run_named_reg_dead(code, 8, 0, live_zero) == 0);

    // The zero read again after the copy: the MOV stays, and only the
    // copy reads ZR instead.
    movz_w(&code[0], 0, 0);
    mov_x_reg(&code[4], 10, 0);
    mov_x_reg(&code[8], 11, 0);
    assert(run_named_buffer_check(code, 12, live_zero, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> mov x10, xzr") == 0);

    // W copy.
    movz_w(&code[0], 0, 0);
    mov_w_reg(&code[4], 10, 0);
    mov_x_reg(&code[8], 11, 0);
    assert(run_named_buffer_check(code, 12, live_zero, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> mov w10, wzr") == 0);

    // An intervening instruction closes the chain.
    movz_w(&code[0], 11, 7);
    add_w(&code[4], 12, 13, 14);
    mov_x_reg(&code[8], 15, 11);
    assert(run_helper_check(code, 12) == 0);

    // Copy of a register other than the chain destination.
    movz_w(&code[0], 1, 5);
    mov_x_reg(&code[4], 2, 3);
    assert(run_helper_check(code, 8) == 0);

    // Self-copy is check_mov_reg_self territory, not a rematerialization.
    movz_w(&code[0], 1, 5);
    mov_x_reg(&code[4], 1, 1);
    assert(run_helper_check(code, 8) == 1);  // mov x1, x1: self-MOV finding only
}

// check_load_copy_fold: a load whose value is copied elsewhere, the
// loaded register then dead, loads straight into the copy's destination.
static void test_load_copy_fold(void)
{
    const char *name = "LDR + MOV of the loaded value foldable into the load";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    uint8_t code[24];

    // -- Positives. Each ends with movz w0, #1, which kills the loaded
    //    register so the deferred finding commits. --

    // ldr w0, [x1] ; mov x22, x0 -> ldr w22, [x1]: a W load zero-extends,
    // so an X copy of it is the W load's own value.
    ldr_w_uimm0(&code[0], 0, 1);
    mov_x(&code[4], 22, 0);
    movz_w(&code[8], 0, 1);
    assert(run_named_buffer_check(code, 12, name, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> ldr w22, [x1]") == 0);

    // ldr x0, [x1] ; mov x22, x0 -> ldr x22, [x1].
    ldr_x_uimm0(&code[0], 0, 1);
    mov_x(&code[4], 22, 0);
    movz_w(&code[8], 0, 1);
    assert(run_named_check(code, 12, name) == 1);

    // ldr w0, [x1] ; mov w22, w0: a W copy of a W load.
    ldr_w_uimm0(&code[0], 0, 1);
    mov_w_reg(&code[4], 22, 0);
    movz_w(&code[8], 0, 1);
    assert(run_named_check(code, 12, name) == 1);

    // One instruction between that leaves w0 and x22 alone.
    ldr_w_uimm0(&code[0], 0, 1);
    movz_w(&code[4], 5, 1);
    mov_x(&code[8], 22, 0);
    movz_w(&code[12], 0, 1);
    assert(run_named_check(code, 16, name) == 1);

    // The destination is the load's base: ldr w0, [x22] ; mov x22, x0 ->
    // ldr w22, [x22] (a load reads its address before writing Rt).
    ldr_w_uimm0(&code[0], 0, 22);
    mov_x(&code[4], 22, 0);
    movz_w(&code[8], 0, 1);
    assert(run_named_check(code, 12, name) == 1);

    // -- Negatives. --

    // The loaded register is read after the copy: mov x5, x0.
    ldr_w_uimm0(&code[0], 0, 1);
    mov_x(&code[4], 22, 0);
    mov_x(&code[8], 5, 0);
    assert(run_named_check(code, 12, name) == 0);

    // A W copy of an X load keeps only the low half; that needs a
    // different load.
    ldr_x_uimm0(&code[0], 0, 1);
    mov_w_reg(&code[4], 22, 0);
    movz_w(&code[8], 0, 1);
    assert(run_named_check(code, 12, name) == 0);

    // A gap that reads the destination (mov x5, x22), writes it (movz
    // w22, #1), or reads the loaded register (mov w5, w0).
    ldr_w_uimm0(&code[0], 0, 1);
    mov_x(&code[4], 5, 22);
    mov_x(&code[8], 22, 0);
    movz_w(&code[12], 0, 1);
    assert(run_named_check(code, 16, name) == 0);
    ldr_w_uimm0(&code[0], 0, 1);
    movz_w(&code[4], 22, 1);
    mov_x(&code[8], 22, 0);
    movz_w(&code[12], 0, 1);
    assert(run_named_check(code, 16, name) == 0);
    ldr_w_uimm0(&code[0], 0, 1);
    mov_w_reg(&code[4], 5, 0);
    mov_x(&code[8], 22, 0);
    movz_w(&code[12], 0, 1);
    assert(run_named_check(code, 16, name) == 0);

    // A load into the destination in the gap: ldr w22, [x2].
    ldr_w_uimm0(&code[0], 0, 1);
    ldr_w_uimm0(&code[4], 22, 2);
    mov_x(&code[8], 22, 0);
    movz_w(&code[12], 0, 1);
    assert(run_named_check(code, 16, name) == 0);

    // Three instructions between is too far; a branch between ends it.
    ldr_w_uimm0(&code[0], 0, 1);
    movz_w(&code[4], 5, 1);
    movz_w(&code[8], 6, 1);
    movz_w(&code[12], 7, 1);
    mov_x(&code[16], 22, 0);
    movz_w(&code[20], 0, 1);
    assert(run_named_check(code, 24, name) == 0);
    ldr_w_uimm0(&code[0], 0, 1);
    cbz_w(&code[4], 5, 8);
    mov_x(&code[8], 22, 0);
    movz_w(&code[12], 0, 1);
    assert(run_named_check(code, 16, name) == 0);
}

static void test_reg_copy_chain(void)
{
    uint8_t code[16];

    // The move-resolver fan-out shape: mov x1, x0 ; mov x24, x1 -- the
    // second copy can read x0 directly.
    mov_x_reg(&code[0], 1, 0);
    mov_x_reg(&code[4], 24, 1);
    assert(run_helper_check(code, 8) == 1);

    // Same at W width.
    mov_w_reg(&code[0], 1, 0);
    mov_w_reg(&code[4], 24, 1);
    assert(run_helper_check(code, 8) == 1);

    // A W read of an X copy sees the low half of the same value.
    mov_x_reg(&code[0], 1, 0);
    mov_w_reg(&code[4], 24, 1);
    assert(run_helper_check(code, 8) == 1);

    // An X read of a W copy observes the zeroed upper half, which x0
    // does not guarantee -- no finding.
    mov_w_reg(&code[0], 1, 0);
    mov_x_reg(&code[4], 24, 1);
    assert(run_helper_check(code, 8) == 0);

    // Full-width copy-back: x1 still holds the value, the second copy
    // is a deletable no-op.
    mov_x_reg(&code[0], 22, 1);
    mov_x_reg(&code[4], 1, 22);
    assert(run_helper_check(code, 8) == 1);

    // W copy-back also zeroes the upper half -- skipped.
    mov_w_reg(&code[0], 22, 1);
    mov_w_reg(&code[4], 1, 22);
    assert(run_helper_check(code, 8) == 0);

    // Fan-out from the same source is already independent -- the second
    // copy reads x0, not x1.
    mov_x_reg(&code[0], 1, 0);
    mov_x_reg(&code[4], 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Three-copy chain: one finding per rewritable link.
    mov_x_reg(&code[0], 1, 0);
    mov_x_reg(&code[4], 2, 1);
    mov_x_reg(&code[8], 3, 2);
    assert(run_helper_check(code, 12) == 2);

    // A non-copy between the two breaks adjacency.
    mov_x_reg(&code[0], 1, 0);
    add_x(&code[4], 9, 9, 9);
    mov_x_reg(&code[8], 24, 1);
    assert(run_helper_check(code, 12) == 0);

    // FP chains: fmov d2, d0 ; fmov d3, d2, and the S read of a D copy.
    fmov_d_reg(&code[0], 2, 0);
    fmov_d_reg(&code[4], 3, 2);
    assert(run_helper_check(code, 8) == 1);

    fmov_d_reg(&code[0], 2, 0);
    fmov_s_reg(&code[4], 3, 2);
    assert(run_helper_check(code, 8) == 1);

    // A D read of an S copy -- upper half not guaranteed; no finding.
    fmov_s_reg(&code[0], 2, 0);
    fmov_d_reg(&code[4], 3, 2);
    assert(run_helper_check(code, 8) == 0);

    // An FP copy-back is never full width: fmov d0, d1 zeroes bits
    // 64..127 of v0, which deleting it would keep (tools/rwfuzz found
    // the deletion) -- no finding.
    fmov_d_reg(&code[0], 1, 0);
    fmov_d_reg(&code[4], 0, 1);
    assert(run_helper_check(code, 8) == 0);

    // GPR and FP copies do not chain across register files.
    mov_x_reg(&code[0], 1, 0);
    fmov_d_reg(&code[4], 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // A copy from ZR is a constant materialization -- the MOV #0
    // check's territory (which defers on the register's deadness and
    // stays silent here) -- and never a chain producer.
    mov_x_reg(&code[0], 1, 31);
    mov_x_reg(&code[4], 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // Side entry between the copies: a branch target on the second
    // copy suppresses the finding (central side-entry gate, needs the
    // buffer-aware harness for the branch-target map).
    mov_x_reg(&code[0], 1, 0);
    mov_x_reg(&code[4], 24, 1);
    cbz_cbnz(&code[8], 1, 0, 9, -1);   // cbz x9, back to the second copy
    assert(run_buffer_check(code, 12) == 0);
}

static void test_copy_add_sub_fold(void)
{
    uint8_t code[16];
    const char *name = "MOV + ADD/SUB foldable to the original source";

    // The SpiderMonkey Baseline frame-pointer shape: the subtract can
    // read the copied source, and overwriting x19 kills the copy.
    mov_x_reg(&code[0], 19, 29);
    sub_x_imm(&code[4], 19, 19, 0x48);
    assert(run_named_check(code, 8, name) == 1);

    // ADD consumer, W width.
    mov_w_reg(&code[0], 1, 0);
    add_w_imm(&code[4], 1, 1, 4);
    assert(run_named_check(code, 8, name) == 1);

    // A W consumer of an X copy reads the low half of the same value.
    mov_x_reg(&code[0], 1, 0);
    add_w_imm(&code[4], 1, 1, 4);
    assert(run_named_check(code, 8, name) == 1);

    // An X consumer of a W copy observes the zeroed upper half -- no
    // finding.
    mov_w_reg(&code[0], 1, 0);
    add_x_imm(&code[4], 1, 1, 4);
    assert(run_named_check(code, 8, name) == 0);

    // The shifted immediate (sh=1, LSL #12) folds unchanged.
    mov_x_reg(&code[0], 1, 0);
    encode_addsub_imm(&code[4], 0x91400000u, 1, 1, 1);
    assert(run_named_check(code, 8, name) == 1);

    // The SP-read alias as the producer: mov x20, sp ; add #16.
    encode_addsub_imm(&code[0], 0x91000000u, 20, 31, 0);
    add_x_imm(&code[4], 20, 20, 16);
    assert(run_named_check(code, 8, name) == 1);

    // An SP-writing MOV never opens: the transient SP value is
    // architecturally observable.
    encode_addsub_imm(&code[0], 0x91000000u, 31, 0, 0);   // mov sp, x0
    encode_addsub_imm(&code[4], 0x91000000u, 31, 31, 16); // add sp, sp, #16
    assert(run_named_check(code, 8, name) == 0);

    // #0 consumers are the ADD/SUB #0 check's row.
    mov_x_reg(&code[0], 1, 0);
    add_x_imm(&code[4], 1, 1, 0);
    assert(run_named_check(code, 8, name) == 0);

    // The consumer must be in-place on the copy's destination: not on
    // another register, not on the copy's source, and not Rn-only (the
    // copy may stay live there; both instructions would remain).
    mov_x_reg(&code[0], 1, 0);
    add_x_imm(&code[4], 2, 2, 4);
    assert(run_named_check(code, 8, name) == 0);
    mov_x_reg(&code[0], 1, 0);
    add_x_imm(&code[4], 0, 0, 4);
    assert(run_named_check(code, 8, name) == 0);
    mov_x_reg(&code[0], 1, 0);
    add_x_imm(&code[4], 2, 1, 4);
    assert(run_named_check(code, 8, name) == 0);

    // Copies from ZR are constant materializations, not producers.
    mov_x_reg(&code[0], 1, 31);
    add_x_imm(&code[4], 1, 1, 4);
    assert(run_named_check(code, 8, name) == 0);

    // The S-variants are excluded with the shared decoder.
    mov_w_reg(&code[0], 1, 0);
    subs_w_imm(&code[4], 1, 1, 4);
    assert(run_named_check(code, 8, name) == 0);

    // A non-consumer between the two breaks adjacency.
    mov_x_reg(&code[0], 1, 0);
    movz_x(&code[4], 9, 1, 0);
    add_x_imm(&code[8], 1, 1, 4);
    assert(run_named_check(code, 12, name) == 0);

    // Side entry onto the consumer suppresses the finding (central
    // side-entry gate, needs the buffer-aware harness).
    mov_x_reg(&code[0], 1, 0);
    add_x_imm(&code[4], 1, 1, 4);
    cbz_cbnz(&code[8], 1, 0, 9, -1);   // cbz x9, back to the add
    assert(run_buffer_check(code, 12) == 0);
}

static void test_sp_mov_overwritten(void)
{
    uint8_t code[16];
    const char *name = "MOV to SP overwritten unread";

    // The JIT sync-then-lower-sync shape: sp is rewritten from x20
    // without ever being read.
    encode_addsub_imm(&code[0], 0x91000000u, 31, 20, 0);   // mov sp, x20
    encode_addsub_imm(&code[4], 0xD1000000u, 31, 20, 16);  // sub sp, x20, #16
    assert(run_named_check(code, 8, name) == 1);

    // Back-to-back duplicate syncs.
    encode_addsub_imm(&code[0], 0x91000000u, 31, 20, 0);
    encode_addsub_imm(&code[4], 0x91000000u, 31, 20, 0);
    assert(run_named_check(code, 8, name) == 1);

    // A run of three reports one finding per dead link.
    encode_addsub_imm(&code[0], 0x91000000u, 31, 20, 0);
    encode_addsub_imm(&code[4], 0x91000000u, 31, 20, 0);
    encode_addsub_imm(&code[8], 0x91000000u, 31, 20, 0);
    assert(run_named_check(code, 12, name) == 2);

    // W form: mov wsp, w0 ; sub wsp, w1, #4.
    encode_addsub_imm(&code[0], 0x11000000u, 31, 0, 0);
    encode_addsub_imm(&code[4], 0x51000000u, 31, 1, 4);
    assert(run_named_check(code, 8, name) == 1);

    // The overwriter must not read sp: add sp, sp, #16 keeps the MOV
    // live.
    encode_addsub_imm(&code[0], 0x91000000u, 31, 20, 0);
    encode_addsub_imm(&code[4], 0x91000000u, 31, 31, 16);
    assert(run_named_check(code, 8, name) == 0);

    // An intervening instruction breaks adjacency (a gap-tolerant
    // variant is recorded, not done).
    encode_addsub_imm(&code[0], 0x91000000u, 31, 20, 0);
    movz_x(&code[4], 9, 1, 0);
    encode_addsub_imm(&code[8], 0xD1000000u, 31, 20, 16);
    assert(run_named_check(code, 12, name) == 0);

    // Ordinary-register movs are not this check's producers.
    mov_x_reg(&code[0], 19, 29);
    sub_x_imm(&code[4], 19, 19, 0x48);
    assert(run_named_check(code, 8, name) == 0);

    // Deleting the FIRST instruction needs no side-entry gate: a
    // branch onto the overwriter still yields the finding (contrast
    // with the two-instruction folds above).
    encode_addsub_imm(&code[0], 0x91000000u, 31, 20, 0);
    encode_addsub_imm(&code[4], 0xD1000000u, 31, 20, 16);
    cbz_cbnz(&code[8], 1, 0, 9, -1);   // cbz x9, back to the sub
    assert(run_buffer_check(code, 12) == 1);
}

// Run check_value_recompute over instruction words with the buffer set
// (branch targets and the move-wide peek need it), counting findings
// named `name` and copying the first one's detail.
static int run_lvn_words(const uint32_t *words, size_t n, const char *name,
                         char *detail, size_t detail_size)
{
    uint8_t code[64];
    assert(n * 4u <= sizeof(code));
    memcpy(code, words, n * 4u);
    return run_named_buffer_check(code, n * 4u, name, detail, detail_size);
}

static void test_value_recompute(void)
{
    uint8_t code[16];
    const char *name = "register already holds the recomputed value";
    const char *adrp_name =
        "ADR/ADRP of an address its register already holds";

    // The irregexp lookahead shape: input+pos re-formed while x16, x0
    // and x2 are all untouched (the compare only writes flags).
    add_x(&code[0], 16, 0, 2);
    cmp_x_imm(&code[4], 1, 0x30);
    add_x(&code[8], 16, 0, 2);
    assert(run_named_check(code, 12, name) == 1);

    // Adjacent duplicate, and one finding per recompute in a run.
    add_x(&code[0], 16, 0, 2);
    add_x(&code[4], 16, 0, 2);
    assert(run_named_check(code, 8, name) == 1);
    add_x(&code[0], 16, 0, 2);
    add_x(&code[4], 16, 0, 2);
    add_x(&code[8], 16, 0, 2);
    assert(run_named_check(code, 12, name) == 2);

    // SUB and W spellings.
    sub_x(&code[0], 5, 6, 7);
    sub_x(&code[4], 5, 6, 7);
    assert(run_named_check(code, 8, name) == 1);
    add_w(&code[0], 16, 0, 2);
    add_w(&code[4], 16, 0, 2);
    assert(run_named_check(code, 8, name) == 1);

    // A width change computes a different value.
    add_w(&code[0], 16, 0, 2);
    add_x(&code[4], 16, 0, 2);
    assert(run_named_check(code, 8, name) == 0);

    // A write to a source register, or to the destination, ends the
    // match.
    add_x(&code[0], 16, 0, 2);
    movz_x(&code[4], 0, 1, 0);
    add_x(&code[8], 16, 0, 2);
    assert(run_named_check(code, 12, name) == 0);
    add_x(&code[0], 16, 0, 2);
    movz_x(&code[4], 16, 1, 0);
    add_x(&code[8], 16, 0, 2);
    assert(run_named_check(code, 12, name) == 0);

    // A destination that is also an input changes per execution.
    add_x(&code[0], 0, 0, 2);
    add_x(&code[4], 0, 0, 2);
    assert(run_named_check(code, 8, name) == 0);

    // A call between the two may write anything.
    add_x(&code[0], 16, 0, 2);
    bl_(&code[4], 16);
    add_x(&code[8], 16, 0, 2);
    assert(run_named_check(code, 12, name) == 0);

    // Side entry onto the recompute: the first ADD never executed on
    // the entering path (buffer-aware harness for the target map).
    add_x(&code[0], 16, 0, 2);
    add_x(&code[4], 16, 0, 2);
    cbz_cbnz(&code[8], 1, 0, 9, -1);   // cbz x9, back to the second add
    DEAD_WRITES_UNCOUNTED(assert(run_buffer_check(code, 12) == 0););

    static const struct {
        uint32_t words[4];
        unsigned n;
        bool adrp;
        int expect;
        const char *detail;
    } cases[] = {
        // add x16, x0, x2 ; cmp x1, #0x30 ; add x16, x0, x2
        { { 0x8B020010u, 0xF100C03Fu, 0x8B020010u }, 3, false, 1,
          "-> delete; x16 already holds this value (set 0x8 bytes back)" },
        // Constants: the JIT scratch rematerialized, one value through
        // two spellings (mov w8, #-1 ; mov x8, #0xffffffff), and a value
        // an ADD of a known one produced (movz x1, #5 ; add x2, x1, #3 ;
        // movz x2, #8), a W and an X MOVZ of one value.
        { { 0xD2919410u, 0x8B100324u, 0xD2919410u }, 3, false, 1, NULL },
        { { 0x12800008u, 0xB2407FE8u }, 2, false, 1,
          "-> delete; x8 already holds this value (set 0x4 bytes back)" },
        { { 0xD28000A1u, 0x91000C22u, 0xD2800102u }, 3, false, 1, NULL },
        { { 0x528000A8u, 0xD28000A8u }, 2, false, 1, NULL },
        // A compare repeated past the branch that read it: cmp x26, #5 ;
        // b.lo ; strb w19, [x8, #4] ; cmp x26, #5.
        { { 0xF100175Fu, 0x54000063u, 0x39001113u, 0xF100175Fu }, 4, false, 1,
          "-> delete; NZCV already holds these flags (set 0xc bytes back)" },
        // ...but not when nothing read the first (check_dead_compare
        // deletes that one), not adjacent (check_subs_cmp_redundant),
        // and not after another compare changed the flags.
        { { 0xF100141Fu, 0x8B030041u, 0xF100141Fu }, 3, false, 0, NULL },
        { { 0xF100141Fu, 0xF100141Fu }, 2, false, 0, NULL },
        { { 0xF100141Fu, 0x54000060u, 0xF100083Fu, 0xF100141Fu }, 4, false, 0,
          NULL },
        // A copy restored across a branch: mov x19, x0 ; cbz x1 ;
        // mov x0, x19. The adjacent copy-back is check_reg_copy_chain's.
        { { 0xAA0003F3u, 0xB4000041u, 0xAA1303E0u }, 3, false, 1,
          "-> delete; x0 already holds this value (set 0x8 bytes back)" },
        { { 0xAA0003F3u, 0xAA1303E0u }, 2, false, 0, NULL },
        // Equality through a copy: mov x2, x1 ; add x3, x2, #8 ;
        // add x3, x1, #8.
        { { 0xAA0103E2u, 0x91002043u, 0x91002023u }, 3, false, 1, NULL },
        // Operand order and immediates are part of the operation.
        { { 0xCB020020u, 0xCB010040u }, 2, false, 0, NULL },
        { { 0x91004020u, 0x91008020u }, 2, false, 0, NULL },
        // SP: mov sp, x20 ; str x5, [x20] ; mov x0, x5 ; mov sp, x20.
        // An adjacent repeat is check_sp_mov_overwritten's.
        { { 0x9100029Fu, 0xF9000285u, 0xAA0503E0u, 0x9100029Fu }, 4, false, 1,
          "-> delete; sp already holds this value (set 0xc bytes back)" },
        { { 0x9100029Fu, 0x9100029Fu }, 2, false, 0, NULL },
        // A W copy zero-extends: mov w1, w0 ; mov w0, w1 changes x0
        // whenever its top half was set.
        { { 0x2A0003E1u, 0x2A0103E0u }, 2, false, 0, NULL },
        // ADRP of a page x8 holds, reported apart; an ADRP value never
        // matches an absolute constant (it moves with the image).
        { { 0x90000008u, 0xF9400109u, 0x90000008u }, 3, true, 1,
          "-> delete; x8 already holds this value (set 0x8 bytes back)" },
        { { 0x90000008u, 0xD2800008u }, 2, false, 0, NULL },
        { { 0x90000008u, 0xD2800008u }, 2, true, 0, NULL },
        // Patch sites: a MOVZ the next word continues, and a MOVK, are
        // never reported, whatever they change.
        { { 0xD2800010u, 0xF9000010u, 0xD2800010u, 0xF2A00010u }, 4, false, 0,
          NULL },
        { { 0xD2824690u, 0xF2AACF10u, 0xF2AACF10u }, 3, false, 0, NULL },
        // The self-MOV and the in-place ADD #0 belong to their checks.
        { { 0xAA0003E0u, 0x91000021u }, 2, false, 0, NULL },
        // UDF and system instructions end the region; NOP does not.
        { { 0x8B020010u, 0x00000000u, 0x8B020010u }, 3, false, 0, NULL },
        { { 0x8B020010u, 0xD51B4201u, 0x8B020010u }, 3, false, 0, NULL },
        { { 0x8B020010u, 0xD503201Fu, 0x8B020010u }, 3, false, 1, NULL },
        // A flag reader's number includes the flags': csel x0, x1, x2,
        // eq repeats only while NZCV is unchanged.
        { { 0x9A820020u, 0xEB04007Fu, 0x9A820020u }, 3, false, 0, NULL },
        { { 0x9A820020u, 0x8B0700C5u, 0x9A820020u }, 3, false, 1, NULL },
        // Three sources: madd x0, x1, x2, x3, with and without x3
        // changing between.
        { { 0x9B020C20u, 0x9B020C20u }, 2, false, 1, NULL },
        { { 0x9B020C20u, 0x91000463u, 0x9B020C20u }, 3, false, 0, NULL },
        // A flag-setting ALU repeats when both results are unchanged:
        // adds x16, x0, x2 ; b.eq ; adds x16, x0, x2.
        { { 0xAB020010u, 0x54000040u, 0xAB020010u }, 3, false, 1,
          "-> delete; x16 and NZCV already hold these results "
          "(set 0x8 bytes back)" },
        // SUBS then its compare: adjacent is check_subs_cmp_redundant's,
        // past a flag read it is this check's.
        { { 0xEB020020u, 0xEB02003Fu }, 2, false, 0, NULL },
        { { 0xEB020020u, 0x8B0700C5u, 0x54000041u, 0xEB02003Fu }, 4, false, 1,
          NULL },
        // Writes Capstone 5 flags poorly still end the match: an LSE
        // atomic's loaded register, a post-index base.
        { { 0x8B020010u, 0xF8230120u, 0x8B020010u }, 3, false, 0, NULL },
        { { 0x8B020010u, 0xF8408445u, 0x8B020010u }, 3, false, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("value_recompute", i, cases[i].adrp ? adrp_name : name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_dead_write(void)
{
    static const struct {
        uint32_t words[5];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov x3, #7 ; ldr x4, [x0] ; ldr x3, [x1]: the load kills the
        // MOV's value unread.
        { { 0xD28000E3u, 0xF9400004u, 0xF9400023u }, 3, 1,
          "-> delete; x3 is overwritten before any read" },
        // Adjacent, W form: sub w4, w4, #8 ; ldr w4, [x10, #4].
        { { 0x51002084u, 0xB9400544u }, 2, 1,
          "-> delete; w4 is overwritten before any read" },
        // A W write kills the whole register: mov x0, #1 ; mov w0, #2.
        { { 0xD2800020u, 0x52800040u }, 2, 1, NULL },
        // Another check's negative: lsl w0, w1, #4 ; lsr w0, w5, #12.
        { { 0x531C6C20u, 0x530C7CA0u }, 2, 1, NULL },
        // One load kills two: mov x1, #1 ; mov x2, #2 ; ldp x1, x2, [x0] ;
        // nop -- the second finding reports on the next instruction.
        { { 0xD2800021u, 0xD2800042u, 0xA9400801u, 0xD503201Fu }, 4, 2, NULL },
        // A plain MOVZ is a producer; one the next word continues with a
        // MOVK (a JIT patch site's shape), and the MOVK, are not.
        { { 0xD2800030u, 0xD2800070u }, 2, 1, NULL },
        { { 0xD2800030u, 0xF2A00050u, 0xD2800070u }, 3, 0, NULL },
        // A branch target between the two does not matter: only the
        // first instruction goes (mov x3, #7 ; add ; mov x3, #8 ;
        // cbz x9 back to the add).
        { { 0xD28000E3u, 0x8B0700C5u, 0xD2800103u, 0xB4FFFFC9u }, 4, 1, NULL },
        // NOP is transparent.
        { { 0xD28000E3u, 0xD503201Fu, 0xD2800103u }, 3, 1, NULL },
        // Reads keep the value live: an ALU source, a stored register,
        // an LSE atomic's Rs, the killer's own source, a load's base.
        { { 0xD28000E3u, 0x91000464u, 0xD2800103u }, 3, 0, NULL },
        { { 0xD28000E3u, 0xF9000003u, 0xD2800103u }, 3, 0, NULL },
        { { 0xD28000E3u, 0xF8230004u, 0xD2800103u }, 3, 0, NULL },
        { { 0xD2800020u, 0x91000800u }, 2, 0, NULL },
        { { 0x91002041u, 0xA9400C21u }, 2, 0, NULL },
        // Leaving straight-line code leaves it unproven: a conditional
        // branch (and BC.cond), a system call (x16 is its number on
        // Darwin), a system instruction.
        { { 0xD28000E3u, 0xB4000060u, 0xD2800103u }, 3, 0, NULL },
        { { 0xD28000E3u, 0x54000070u, 0xD2800103u }, 3, 0, NULL },
        { { 0xD2800030u, 0xD4001001u, 0xD2800050u }, 3, 0, NULL },
        { { 0xD28000E3u, 0xD51B4201u, 0xD2800103u }, 3, 0, NULL },
        // Not producers: a flag setter, an SP write.
        { { 0xAB020023u, 0xD2800023u }, 2, 0, NULL },
        { { 0x9100029Fu, 0x910002BFu }, 2, 0, NULL },
        // A recompute of the value is check_value_recompute's, as the
        // killer (add x4, x25, #0xc8 ; ldur ; add x4, x25, #0xc8) and as
        // the producer (mov x3, #7 ; str x3 ; mov x3, #7 ; mov x3, #8).
        { { 0x91032324u, 0xF85D03A2u, 0x91032324u }, 3, 0, NULL },
        { { 0xD28000E3u, 0xF9000003u, 0xD28000E3u, 0xD2800103u }, 4, 0, NULL },
        // GCC's stack-protector clears, dead or not, stay: the set
        // (ldr x1, [x0] ; str x1, [sp, #40] ; mov x1, #0 ; mov w1,
        // #0x28) and the test (ldr x2, [sp, #40] ; ldr x3, [x1] ;
        // subs x2, x2, x3 ; mov x3, #0 ; mov x3, #5), and the set's
        // ILP32 form (ldr w1 ; str w1 ; mov w1, #0 ; mov w1, #0x28).
        { { 0xF9400001u, 0xF90017E1u, 0xD2800001u, 0x52800501u }, 4, 0, NULL },
        { { 0xF94017E2u, 0xF9400023u, 0xEB030042u, 0xD2800003u,
            0xD28000A3u }, 5, 0, NULL },
        { { 0xB9400001u, 0xB9002BE1u, 0x52800001u, 0x52800501u }, 4, 0, NULL },
        // Not the template: the stored register is not the one loaded
        // (ldr x2, [x0] ; str x1, [sp, #40] ; mov x1, #0 ; mov w1,
        // #0x28), or a NOP sits before the MOV.
        { { 0xF9400002u, 0xF90017E1u, 0xD2800001u, 0x52800501u }, 4, 1, NULL },
        { { 0xF9400001u, 0xF90017E1u, 0xD503201Fu, 0xD2800001u,
            0x52800501u }, 5, 1, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("dead_write", i, kDeadWrite, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }

    // The window: thirty-one undecided instructions fit, thirty-two
    // expire it. (No write in the filler is dead itself.)
    for (int fill = 31; fill <= 32; fill++) {
        uint8_t big[4 + 32 * 4 + 4];
        movz_x(&big[0], 3, 7, 0);
        for (int i = 0; i < fill; i++) {
            window_filler(&big[4 + i * 4], (unsigned)i);
        }
        size_t at = 4 + (size_t)fill * 4;
        movz_x(&big[at], 3, 8, 0);
        assert(run_named_buffer_check(big, at + 4, kDeadWrite, NULL, 0)
               == (fill == 31 ? 1 : 0));
    }
}

static void test_cmp_cmn_w(void)
{
    const char *name = "MOV + CMP of a 32-bit value against 2^32-k "
                       "foldable to W-form CMN";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    static const struct {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // lsr x1, x0, #32 ; mov w8, #-1 ; cmp x1, x8 ; b.ne L ;
        // mov x8, #0 ; cmp x2, #3 ; L: mov x8, #1 ; cmn x2, #3 -- the
        // constant and the flags die on both edges.
        { { 0xD360FC01u, 0x12800008u, 0xEB08003Fu, 0x54000061u, 0xD2800008u,
            0xF1000C5Fu, 0xD2800028u, 0xB1000C5Fu }, 8, 1,
          "-> cmn w1, #0x1 (drop mov w8, #-1)" },
        // A reader of N or V (b.lt) sees what the fold changes.
        { { 0xD360FC01u, 0x12800008u, 0xEB08003Fu, 0x5400006Bu, 0xD2800008u,
            0xF1000C5Fu, 0xD2800028u, 0xB1000C5Fu }, 8, 0, NULL },
        // The constant read on the fall-through, or at the target.
        { { 0xD360FC01u, 0x12800008u, 0xEB08003Fu, 0x54000061u, 0x91000509u,
            0xF1000C5Fu, 0xD2800028u, 0xB1000C5Fu }, 8, 0, NULL },
        { { 0xD360FC01u, 0x12800008u, 0xEB08003Fu, 0x54000061u, 0xD2800008u,
            0xF1000C5Fu, 0x91000503u, 0xB1000C5Fu }, 8, 0, NULL },
        // The taken edge reaches a b.lt before the flags die.
        { { 0xD360FC01u, 0x12800008u, 0xEB08003Fu, 0x54000061u, 0xD2800008u,
            0xF1000C5Fu, 0xD2800028u, 0x5400004Bu }, 8, 0, NULL },
        // x1's top half unknown.
        { { 0x12800008u, 0xEB08003Fu, 0x54000061u, 0xD2800008u, 0xF1000C5Fu,
            0xD2800028u, 0xB1000C5Fu }, 7, 0, NULL },
        // k = 4097 does not encode; k = 0x10000 does, shifted.
        { { 0xD360FC01u, 0x12820008u, 0xEB08003Fu, 0x54000061u, 0xD2800008u,
            0xF1000C5Fu, 0xD2800028u, 0xB1000C5Fu }, 8, 0, NULL },
        { { 0xD360FC01u, 0x52BFFFE8u, 0xEB08003Fu, 0x54000061u, 0xD2800008u,
            0xF1000C5Fu, 0xD2800028u, 0xB1000C5Fu }, 8, 1, NULL },
        // A W copy zero-extends; HS reads C, which the fold keeps:
        // mov w1, w0 ; mov w9, #-2 ; cmp x1, x9 ; cset w0, hs ; ...
        { { 0x2A0003E1u, 0x12800029u, 0xEB09003Fu, 0x1A9F37E0u, 0xD2800009u,
            0xF1000C5Fu }, 6, 1, "-> cmn w1, #0x2 (drop mov w9, #-2)" },
        // A call before the constant dies may read it.
        { { 0xD360FC01u, 0x12800008u, 0xEB08003Fu, 0x54000061u, 0x94000000u,
            0xF1000C5Fu, 0xD2800028u, 0xB1000C5Fu }, 8, 0, NULL },
        // Not adjacent.
        { { 0xD360FC01u, 0x12800008u, 0xD503201Fu, 0xEB08003Fu, 0x54000061u,
            0xD2800008u, 0xF1000C5Fu, 0xD2800028u }, 8, 0, NULL },
        // An X-form ORR constant, an EQ select, a load killing the
        // constant and a CCMP on NE rewriting the flags.
        { { 0xD360FC01u, 0xB2407FE8u, 0xEB08003Fu, 0x9A830040u, 0xF94000A8u,
            0xFA431840u }, 6, 1, NULL },
        // CBZ leaves for a target where both die too.
        { { 0xD360FC01u, 0x12800008u, 0xEB08003Fu, 0xB4000062u, 0xD2800008u,
            0xF1000C5Fu, 0xF9400088u, 0xF100105Fu }, 8, 1, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        detail[0] = '\0';
        int got = run_lvn_words(cases[i].words, cases[i].n, name, detail,
                                sizeof(detail));
        if (got != cases[i].expect
                || (cases[i].detail != NULL
                    && strcmp(detail, cases[i].detail) != 0)) {
            fprintf(stderr, "cmp_cmn_w case %zu: %d findings, detail "
                    "\"%s\"\n", i, got, detail);
            assert(0);
        }
    }
}

// The expectations of the known-value checks' word tables: nothing, a
// branch never or always taken, a fold, an operation that changes
// nothing, a mask that clears nothing.
enum { NONE, NEVER, ALWAYS, FOLD, SAME, NOOP };

// check_branch_decided over instruction words with the buffer set, for
// both of its finding names: never taken, always taken, or neither.

// check_csel_decided over instruction words with the buffer set.
static void test_csel_decided(void)
{
    const char *name = "conditional select decided by known flags";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    static const struct {
        uint32_t words[6];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // LLVM's shape: cmp x0, #7 ; b.ne 1f ; cmp x0, #7 ; cset w1, eq ;
        // 1: ret -- the repeated compare's flags were never branched
        // on, and the first branch's fall-through settles them.
        { { 0xF1001C1Fu, 0x54000061u, 0xF1001C1Fu, 0x1A9F17E1u,
            0xD65F03C0u }, 5, 1,
          "-> mov w1, #1; ne never holds: x0 is 0x7 (known 0x8 bytes back)" },
        // mov x0, #7 ; cmp x0, #7 ; csel x1, x2, x3, eq ; ret
        { { 0xD28000E0u, 0xF1001C1Fu, 0x9A830041u, 0xD65F03C0u }, 4, 1,
          "-> mov x1, x2; eq always holds: x0 is 0x7 (known 0x8 bytes back)" },
        // tst w0, #1 ; csel w1, w2, w3, hi ; ret -- TST never sets C.
        { { 0x7200001Fu, 0x1A838041u, 0xD65F03C0u }, 3, 1,
          "-> mov w1, w3; hi never holds: tst cannot set flags that pass hi "
          "(known 0x4 bytes back)" },
        // The else operations: mov x0, #7 ; cmp x0, #8 ; then csinc x1,
        // x2, x3, eq / csinv x4, x5, x6, eq / csneg x7, x8, x9, eq /
        // cset w12, eq (CSINC W12, WZR, WZR, NE: NE always holds).
        { { 0xD28000E0u, 0xF100201Fu, 0x9A830441u, 0xD65F03C0u }, 4, 1,
          "-> add x1, x3, #1; eq never holds: x0 is 0x7 (known 0x8 bytes back)" },
        { { 0xD28000E0u, 0xF100201Fu, 0xDA8600A4u, 0xD65F03C0u }, 4, 1,
          "-> mvn x4, x6; eq never holds: x0 is 0x7 (known 0x8 bytes back)" },
        { { 0xD28000E0u, 0xF100201Fu, 0xDA890507u, 0xD65F03C0u }, 4, 1,
          "-> neg x7, x9; eq never holds: x0 is 0x7 (known 0x8 bytes back)" },
        { { 0xD28000E0u, 0xF100201Fu, 0x1A9F17ECu, 0xD65F03C0u }, 4, 1,
          "-> mov w12, #0; ne always holds: x0 is 0x7 (known 0x8 bytes back)" },
        // A select of its own register: deleted at X width ...
        // tst w0, #1 ; csel x1, x2, x1, hi ; ret
        { { 0x7200001Fu, 0x9A818041u, 0xD65F03C0u }, 3, 1,
          "-> delete; x1 selects itself; hi never holds: tst cannot set "
          "flags that pass hi (known 0x4 bytes back)" },
        // ... but at W width it still zero-extends: left alone unless
        // the top half is known zero (tools/rwfuzz found the deletion
        // without that proof) -- tst w0, #1 ; csel w1, w2, w1, hi ; ret,
        // then with mov w1, w5 in front.
        { { 0x7200001Fu, 0x1A818041u, 0xD65F03C0u }, 3, 0, NULL },
        { { 0x2A0503E1u, 0x7200001Fu, 0x1A818041u, 0xD65F03C0u }, 4, 1,
          "-> delete; w1 selects itself; hi never holds: tst cannot set "
          "flags that pass hi (known 0x4 bytes back)" },
        // Negatives: open flags; the Spectre shape (a branch tested
        // these flags); check_csel_self's identity; Rd = ZR; a side
        // entry onto the select.
        { { 0xEB01001Fu, 0x9A840062u, 0xD65F03C0u }, 3, 0, NULL },
        { { 0xEB01001Fu, 0x54000041u, 0x9A9F0062u, 0xD65F03C0u }, 4, 0, NULL },
        { { 0xD28000E0u, 0xF1001C1Fu, 0x9A820041u, 0xD65F03C0u }, 4, 0, NULL },
        { { 0xD28000E0u, 0xF1001C1Fu, 0x9A83005Fu, 0xD65F03C0u }, 4, 0, NULL },
        { { 0xD28000E0u, 0xF1001C1Fu, 0x9A830041u, 0xB4FFFFE5u,
            0xD65F03C0u }, 5, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        detail[0] = '\0';
        int got = run_lvn_words(cases[i].words, cases[i].n, name, detail,
                                sizeof(detail));
        if (got != cases[i].expect
                || (cases[i].detail != NULL
                    && strcmp(detail, cases[i].detail) != 0)) {
            fprintf(stderr, "csel_decided case %zu: %d findings, detail "
                    "\"%s\"\n", i, got, detail);
            assert(0);
        }
    }
}

static void test_branch_decided(void)
{
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    static const struct {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov w8, #1 ; cbz x8, 1f ; ret ; 1: ret
        { { 0x52800028u, 0xB4000048u, 0xD65F03C0u, 0xD65F03C0u }, 4, NEVER,
          "-> delete; never taken: x8 is 0x1 (known 0x4 bytes back)" },
        // A minimal MOVZ/MOVK chain is known: movz x9, #0x100, lsl #16 ;
        // movk x9, #4, lsl #32 ; cmp x9, #0 ; b.eq 1f ; ret ; 1: ret
        { { 0xD2A02009u, 0xF2C00089u, 0xF100013Fu, 0x54000040u, 0xD65F03C0u,
            0xD65F03C0u }, 6, NEVER,
          "-> delete; never taken: x9 is 0x401000000 (known 0x8 bytes back)" },
        // A chain longer than its value needs is a JIT placeholder:
        // movz x16, #0 ; movk x16, #0, lsl #16 ; cbz x16, 1f ; ret ; 1: ret
        { { 0xD2800010u, 0xF2A00010u, 0xB4000050u, 0xD65F03C0u, 0xD65F03C0u },
          5, NONE, NULL },
        // ldr w8, [sp, #8] ; tbnz w8, #0, 1f ; str w8, [x19] ; tbz w8, #0, 1f ; ret ; 1: ret
        { { 0xB9400BE8u, 0x37000088u, 0xB9000268u, 0x36000048u, 0xD65F03C0u,
            0xD65F03C0u }, 6, ALWAYS,
          "-> b 0x14; always taken: bit 0 of w8 is 0 (known 0x8 bytes back)" },
        // cmp x1, #6 ; b.hs 1f ; cmp x1, #4 ; b.le 1f ; cmp x1, #5 ; b.eq 1f ; ret ; 1: ret
        { { 0xF100183Fu, 0x540000C2u, 0xF100103Fu, 0x5400008Du, 0xF100143Fu,
            0x54000040u, 0xD65F03C0u, 0xD65F03C0u }, 8, ALWAYS,
          "-> b 0x1c; always taken: x1 is 0x5 (known 0x8 bytes back)" },
        // cmp x0, #5 ; b.eq 1f ; add x2, x2, #1 ; cmp x0, #5 ; b.eq 1f ; ret ; 1: ret
        { { 0xF100141Fu, 0x540000A0u, 0x91000442u, 0xF100141Fu, 0x54000040u,
            0xD65F03C0u, 0xD65F03C0u }, 7, NEVER,
          "-> delete; never taken: the flags here cannot pass eq "
          "(known 0xc bytes back)" },
        // cbz x23, 1f ; ldrb w8, [x23, #8] ; cbz x23, 1f ; ret ; 1: ret
        { { 0xB4000097u, 0x394022E8u, 0xB4000057u, 0xD65F03C0u, 0xD65F03C0u }, 5, NEVER,
          "-> delete; never taken: x23 is nonzero (known 0x8 bytes back)" },
        // cbnz x0, 1f ; cbz x0, 1f ; ret ; 1: ret
        { { 0xB5000060u, 0xB4000040u, 0xD65F03C0u, 0xD65F03C0u }, 4, ALWAYS,
          "-> b 0xc; always taken: x0 is 0x0 (known 0x4 bytes back)" },
        // cbz w0, 1f ; cbz x0, 1f ; ret ; 1: ret
        { { 0x34000060u, 0xB4000040u, 0xD65F03C0u, 0xD65F03C0u }, 4, NEVER,
          "-> delete; never taken: x0 is nonzero (known 0x4 bytes back)" },
        // cbz x0, 1f ; cbz w0, 1f ; ret ; 1: ret
        { { 0xB4000060u, 0x34000040u, 0xD65F03C0u, 0xD65F03C0u }, 4, NONE, NULL },
        // tst x0, #4 ; b.ne 1f ; tbnz w0, #2, 1f ; ret ; 1: ret
        { { 0xF27E001Fu, 0x54000061u, 0x37100040u, 0xD65F03C0u, 0xD65F03C0u }, 5, NEVER,
          "-> delete; never taken: bit 2 of w0 is 0 (known 0x4 bytes back)" },
        // tst w0, #1 ; b.hs 1f ; ret ; 1: ret
        { { 0x7200001Fu, 0x54000042u, 0xD65F03C0u, 0xD65F03C0u }, 4, NEVER,
          "-> delete; never taken: tst cannot set flags that pass hs "
          "(known 0x4 bytes back)" },
        // cmp x0, #0 ; b.lo 1f ; ret ; 1: ret
        { { 0xF100001Fu, 0x54000043u, 0xD65F03C0u, 0xD65F03C0u }, 4, NEVER,
          "-> delete; never taken: no value of x0 passes lo against 0x0 "
          "(known 0x4 bytes back)" },
        // ldrb w5, [x1] ; tbnz w5, #31, 1f ; ret ; 1: ret
        { { 0x39400025u, 0x37F80045u, 0xD65F03C0u, 0xD65F03C0u }, 4, NEVER,
          "-> delete; never taken: bit 31 of w5 is 0 (known 0x4 bytes back)" },
        // ldrb w3, [x0] ; cmp x3, #0xff ; b.hi 1f ; ret ; 1: ret
        { { 0x39400003u, 0xF103FC7Fu, 0x54000048u, 0xD65F03C0u, 0xD65F03C0u }, 5, NEVER,
          "-> delete; never taken: x3 is in [0x0, 0xff] (known 0x8 bytes back)" },
        // cmp w0, #10 ; b.ge 1f ; cmp w0, #20 ; b.lt 1f ; ret ; 1: ret
        { { 0x7100281Fu, 0x5400008Au, 0x7100501Fu, 0x5400004Bu, 0xD65F03C0u,
            0xD65F03C0u }, 6, ALWAYS,
          "-> b 0x14; always taken: w0 is in [-0x80000000, 0x9] (known "
          "0x8 bytes back)" },
        // mov x9, #3 ; mov x10, x9 ; cmp x10, #3 ; b.ne 1f ; ret ; 1: ret
        { { 0xD2800069u, 0xAA0903EAu, 0xF1000D5Fu, 0x54000041u, 0xD65F03C0u,
            0xD65F03C0u }, 6, NEVER,
          "-> delete; never taken: x10 is 0x3 (known 0x8 bytes back)" },
        // mov w8, #0 ; add w9, w8, #2 ; cbz w9, 1f ; ret ; 1: ret
        { { 0x52800008u, 0x11000909u, 0x34000049u, 0xD65F03C0u, 0xD65F03C0u }, 5, NEVER,
          "-> delete; never taken: w9 is 0x2 (known 0x4 bytes back)" },
        // cbz wzr, 1f ; ret ; 1: ret
        { { 0x3400005Fu, 0xD65F03C0u, 0xD65F03C0u }, 3, ALWAYS,
          "-> b 0x8; always taken: wzr is 0x0" },
        // fcmp d0, d1 ; b.vs 1f ; b.vs 1f ; ret ; 1: ret
        { { 0x1E612000u, 0x54000066u, 0x54000046u, 0xD65F03C0u, 0xD65F03C0u }, 5, NEVER,
          "-> delete; never taken: the flags here cannot pass vs "
          "(known 0x4 bytes back)" },
        // FJCVTZS leaves Z alone (exact) or all four flags clear, so
        // N is never set, and a second B.NE reads what the first decided.
        // fjcvtzs w0, d0 ; b.mi 1f ; ret ; 1: ret
        { { 0x1E7E0000u, 0x54000044u, 0xD65F03C0u, 0xD65F03C0u }, 4, NEVER,
          "-> delete; never taken: fjcvtzs cannot set flags that pass mi "
          "(known 0x4 bytes back)" },
        // fjcvtzs w0, d0 ; b.ne 1f ; b.ne 1f ; ret ; 1: ret
        { { 0x1E7E0000u, 0x54000061u, 0x54000041u, 0xD65F03C0u, 0xD65F03C0u }, 5, NEVER,
          "-> delete; never taken: the flags here cannot pass ne "
          "(known 0x4 bytes back)" },
        // mov w9, #0x7fff ; cmp w27, w9 ; b.hs 1f ; cmp w27, #8, lsl #12 ; b.hs 1f ; ret ; 1: ret
        { { 0x528FFFE9u, 0x6B09037Fu, 0x54000082u, 0x7140237Fu, 0x54000042u,
            0xD65F03C0u, 0xD65F03C0u }, 7, NEVER,
          "-> delete; never taken: w27 is in [0x0, 0x7ffe] (known 0x8 "
          "bytes back)" },
        // cmp x0, #5 ; b.eq 1f ; bc.eq 1f ; ret ; 1: ret
        { { 0xF100141Fu, 0x54000060u, 0x54000050u, 0xD65F03C0u, 0xD65F03C0u }, 5, NEVER,
          "-> delete; never taken: the flags here cannot pass eq "
          "(known 0x4 bytes back)" },
        // cbz x0, 1f ; 2: cbz x0, 1f ; ret ; b 2b ; 1: ret
        { { 0xB4000080u, 0xB4000060u, 0xD65F03C0u, 0x17FFFFFEu, 0xD65F03C0u }, 5, NONE, NULL },
        // tst w0, #1 ; b.lt 1f ; ret ; 1: ret
        { { 0x7200001Fu, 0x5400004Bu, 0xD65F03C0u, 0xD65F03C0u }, 4, NEVER,
          "-> delete; never taken: w0 & 0x1 is not negative (known 0x4 "
          "bytes back)" },
        // mov w8, wzr ; and x9, x10, #0xff ; cbz x8, 1f ; ret ; 1: ret
        { { 0x2A1F03E8u, 0x92401D49u, 0xB4000048u, 0xD65F03C0u, 0xD65F03C0u }, 5, ALWAYS,
          "-> b 0x10; always taken: x8 is 0x0 (known 0x8 bytes back)" },
        // ART's Baker read barrier pair with both ADRs naming the end,
        // so nothing re-enters between the checks -- the control for
        // the ADR side-entry negative at the end of the table:
        // adr x30, 3f ; cbnz x20, 1f ; ldr w1, [x22] ; adr x30, 3f ;
        // cbnz x20, 1f ; ldr w24, [x1, #0x1c] ; 3: ret ; 1: ret
        { { 0x100000DEu, 0xB50000D4u, 0xB94002C1u, 0x1000007Eu, 0xB5000074u,
            0xB9401C38u, 0xD65F03C0u, 0xD65F03C0u }, 8, NEVER,
          "-> delete; never taken: x20 is 0x0 (known 0xc bytes back)" },
        // Negatives: a write between (a MOV, a post-index base, an LSE
        // atomic's destination), a call, a MOVK sequence (a JIT patch
        // site), a branch to the next instruction (check_branch_to_next's),
        // another compare, a load, a W zero test before an X one, SP,
        // an ADRP, UDF and MSR ending the region, a rewrite of the
        // compared register between two compares, an ADR target between
        // two tests.
        // cbz x0, 1f ; mov x0, x1 ; cbz x0, 1f ; ret ; 1: ret
        { { 0xB4000080u, 0xAA0103E0u, 0xB4000040u, 0xD65F03C0u, 0xD65F03C0u }, 5, NONE, NULL },
        // cbz x0, 1f ; bl 1f ; cbz x0, 1f ; ret ; 1: ret
        { { 0xB4000080u, 0x94000003u, 0xB4000040u, 0xD65F03C0u, 0xD65F03C0u }, 5, NONE, NULL },
        // mov x2, #5 ; movk x2, #0xfffe, lsl #48 ; cbz w2, 1f ; ret ; 1: ret
        // (SpiderMonkey's boxed constant: a minimal chain, so known)
        { { 0xD28000A2u, 0xF2FFFFC2u, 0x34000042u, 0xD65F03C0u, 0xD65F03C0u }, 5, NEVER,
          "-> delete; never taken: w2 is 0x5 (known 0x4 bytes back)" },
        // mov w8, #1 ; cbz x8, 1f ; 1: ret
        { { 0x52800028u, 0xB4000028u, 0xD65F03C0u }, 3, NONE, NULL },
        // cmp x0, #5 ; b.eq 1f ; cmp x1, #5 ; b.eq 1f ; ret ; 1: ret
        { { 0xF100141Fu, 0x54000080u, 0xF100143Fu, 0x54000040u, 0xD65F03C0u,
            0xD65F03C0u }, 6, NONE, NULL },
        // V8's Float64ToInt32 deoptimization test: the FJCVTZS between
        // the two B.NEs rewrites the flags the first one decided.
        // cmp w1, #3 ; b.ne 1f ; fjcvtzs w0, d0 ; b.ne 1f ; ret ; 1: ret
        { { 0x71000C3Fu, 0x54000081u, 0x1E7E0000u, 0x54000041u, 0xD65F03C0u,
            0xD65F03C0u }, 6, NONE, NULL },
        // cmp w1, #3 ; b.ne 1f ; subps x1, x2, x3 ; b.ne 1f ; ret ; 1: ret
        { { 0x71000C3Fu, 0x54000081u, 0xBAC30041u, 0x54000041u, 0xD65F03C0u,
            0xD65F03C0u }, 6, NONE, NULL },
        // cmp w1, #3 ; b.ne 1f ; whilelo p1.s, w2, w3 ; b.ne 1f ; ret ; 1: ret
        { { 0x71000C3Fu, 0x54000081u, 0x25A30C41u, 0x54000041u, 0xD65F03C0u,
            0xD65F03C0u }, 6, NONE, NULL },
        // A MOPS stage advances its source pointer, LD64B fills eight
        // registers; Capstone 5 lists neither write.
        // mov x4, #1 ; cpyfp [x1]!, [x4]!, x2! ; cbz x4, 1f ; ret ; 1: ret
        { { 0xD2800024u, 0x19040441u, 0xB4000044u, 0xD65F03C0u, 0xD65F03C0u }, 5, NONE, NULL },
        // mov x8, #1 ; ld64b x6, [x2] ; cbz x8, 1f ; ret ; 1: ret
        { { 0xD2800028u, 0xF83FD046u, 0xB4000048u, 0xD65F03C0u, 0xD65F03C0u }, 5, NONE, NULL },
        // ldr x0, [x1] ; cbz x0, 1f ; ret ; 1: ret
        { { 0xF9400020u, 0xB4000040u, 0xD65F03C0u, 0xD65F03C0u }, 4, NONE, NULL },
        // cbnz w0, 1f ; cbz x0, 1f ; ret ; 1: ret
        { { 0x35000060u, 0xB4000040u, 0xD65F03C0u, 0xD65F03C0u }, 4, NONE, NULL },
        // cmp sp, #16 ; b.eq 1f ; cmp sp, #16 ; b.eq 1f ; ret ; 1: ret
        { { 0xF10043FFu, 0x54000080u, 0xF10043FFu, 0x54000040u, 0xD65F03C0u,
            0xD65F03C0u }, 6, NONE, NULL },
        // adrp x8, 1f ; cbz x8, 1f ; ret ; 1: ret
        { { 0x90000008u, 0xB4000048u, 0xD65F03C0u, 0xD65F03C0u }, 4, NONE, NULL },
        // mov w8, #1 ; udf #0 ; cbz x8, 1f ; ret ; 1: ret
        { { 0x52800028u, 0x00000000u, 0xB4000048u, 0xD65F03C0u, 0xD65F03C0u }, 5, NONE, NULL },
        // mov w8, #1 ; msr nzcv, x0 ; cbz x8, 1f ; ret ; 1: ret
        { { 0x52800028u, 0xD51B4200u, 0xB4000048u, 0xD65F03C0u, 0xD65F03C0u }, 5, NONE, NULL },
        // cmp x0, #5 ; b.eq 1f ; adds x0, x0, #0 ; cmp x0, #5 ; b.eq 1f ; ret ; 1: ret
        { { 0xF100141Fu, 0x540000A0u, 0xB1000000u, 0xF100141Fu, 0x54000040u,
            0xD65F03C0u, 0xD65F03C0u }, 7, NONE, NULL },
        // cbz x0, 1f ; ldr x0, [x1], #8 ; cbz x0, 1f ; ret ; 1: ret
        { { 0xB4000080u, 0xF8408420u, 0xB4000040u, 0xD65F03C0u, 0xD65F03C0u }, 5, NONE, NULL },
        // cbz x0, 1f ; ldadd x1, x0, [x2] ; cbz x0, 1f ; ret ; 1: ret
        { { 0xB4000080u, 0xF8210040u, 0xB4000040u, 0xD65F03C0u, 0xD65F03C0u }, 5, NONE, NULL },
        // An ADR target is an entry point: the Baker read barrier sets
        // x30 to 2: and the marking thunk returns there with x20 != 0,
        // so the first CBNZ's fall-through fact must not reach the
        // second one.
        // adr x30, 2f ; cbnz x20, 1f ; ldr w1, [x22] ; 2: adr x30, 3f ;
        // cbnz x20, 1f ; ldr w24, [x1, #0x1c] ; 3: ret ; 1: ret
        { { 0x1000007Eu, 0xB50000D4u, 0xB94002C1u, 0x1000007Eu, 0xB5000074u,
            0xB9401C38u, 0xD65F03C0u, 0xD65F03C0u }, 8, NONE, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char other[ARMLINT_FINDING_DETAIL_LEN];
        detail[0] = '\0';
        int never = run_lvn_words(cases[i].words, cases[i].n,
                                  "conditional branch that is never taken",
                                  cases[i].expect == NEVER ? detail : other,
                                  sizeof(detail));
        int always = run_lvn_words(cases[i].words, cases[i].n,
                                   "conditional branch that is always taken",
                                   cases[i].expect == ALWAYS ? detail : other,
                                   sizeof(detail));
        if (never != (cases[i].expect == NEVER ? 1 : 0)
                || always != (cases[i].expect == ALWAYS ? 1 : 0)
                || (cases[i].detail != NULL
                    && strcmp(detail, cases[i].detail) != 0)) {
            fprintf(stderr, "branch_decided case %zu: %d never, %d always, "
                    "detail \"%s\"\n", i, never, always, detail);
            assert(0);
        }
    }
}

// check_const_fold over instruction words with the buffer set, for both
// of its finding names.
static void test_const_fold(void)
{
    const char *fold = "operation on known values foldable to MOV #imm";
    const char *same = "operation on known values leaves its register "
                       "unchanged";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    static const struct {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov w8, #0 ; and w0, w8, #1 ; ret
        { { 0x52800008u, 0x12000100u, 0xD65F03C0u }, 3, FOLD,
          "-> mov w0, #0x0 (w8 is 0x0)" },
        // mov w1, #0 ; lsl w4, w1, #3 ; ret
        { { 0x52800001u, 0x531D7024u, 0xD65F03C0u }, 3, FOLD,
          "-> mov w4, #0x0 (w1 is 0x0)" },
        // mov x9, #3 ; mov x8, #5 ; add x10, x9, x8 ; ret
        { { 0xD2800069u, 0xD28000A8u, 0x8B08012Au, 0xD65F03C0u }, 4, FOLD,
          "-> mov x10, #0x8 (x9 is 0x3, x8 is 0x5)" },
        // mov w8, #5 ; neg w9, w8 ; ret
        { { 0x528000A8u, 0x4B0803E9u, 0xD65F03C0u }, 3, FOLD,
          "-> mov w9, #0xfffffffb (w8 is 0x5)" },
        // mov x8, #0x10 ; lsr x9, x8, #4 ; ret
        { { 0xD2800208u, 0xD344FD09u, 0xD65F03C0u }, 3, FOLD,
          "-> mov x9, #0x1 (x8 is 0x10)" },
        // mov x9, #0 ; mov x20, #0 ; sub x9, x9, x20 ; ret
        { { 0xD2800009u, 0xD2800014u, 0xCB140129u, 0xD65F03C0u }, 4, SAME,
          "-> delete; x9 already holds 0x0 (x9 is 0x0, x20 is 0x0)" },
        // cbnz x0, 1f ; add x1, x0, #5 ; 1: ret
        { { 0xB5000040u, 0x91001401u, 0xD65F03C0u }, 3, FOLD,
          "-> mov x1, #0x5 (x0 is 0x0)" },
        // cmp x0, #7 ; b.ne 1f ; add x1, x0, #1 ; 1: ret
        { { 0xF1001C1Fu, 0x54000041u, 0x91000401u, 0xD65F03C0u }, 4, FOLD,
          "-> mov x1, #0x8 (x0 is 0x7)" },
        // mov w8, #0xff ; ubfx w9, w8, #4, #4 ; ret
        { { 0x52801FE8u, 0x53041D09u, 0xD65F03C0u }, 3, FOLD,
          "-> mov w9, #0xf (w8 is 0xff)" },
        // mov x1, #3 ; mov x2, #4 ; mul x3, x1, x2 ; ret
        { { 0xD2800061u, 0xD2800082u, 0x9B027C23u, 0xD65F03C0u }, 4, FOLD,
          "-> mov x3, #0xc (x1 is 0x3, x2 is 0x4)" },
        // Negatives: a result no one instruction materializes, an
        // unknown input, a MOVK-built one (a patch site), a recompute
        // (the second ADD is check_value_recompute's), Rs, Rs, Rm = ZR,
        // a copy, ADD #0, a flag setter, an in-place zero-extension, SP,
        // a write between, ZR alone, and a side entry.
        // mov x9, #0x1234 ; lsl x10, x9, #20 ; ret
        { { 0xD2824689u, 0xD36CAD2Au, 0xD65F03C0u }, 3, NONE, NULL },
        // add x10, x9, #1 ; ret
        { { 0x9100052Au, 0xD65F03C0u }, 2, NONE, NULL },
        // mov x9, #1 ; movk x9, #1, lsl #16 ; add x10, x9, #1 ; ret
        { { 0xD2800029u, 0xF2A00029u, 0x9100052Au, 0xD65F03C0u }, 4, NONE, NULL },
        // mov x9, #5 ; add x10, x9, #1 ; add x10, x9, #1 ; ret
        { { 0xD28000A9u, 0x9100052Au, 0x9100052Au, 0xD65F03C0u }, 4, FOLD,
          "-> mov x10, #0x6 (x9 is 0x5)" },
        // mov x9, #5 ; eor x10, x9, x9 ; ret
        { { 0xD28000A9u, 0xCA09012Au, 0xD65F03C0u }, 3, NONE, NULL },
        // mov x9, #5 ; orr x10, x9, xzr ; ret
        { { 0xD28000A9u, 0xAA1F012Au, 0xD65F03C0u }, 3, NONE, NULL },
        // mov x9, #5 ; mov x10, x9 ; ret
        { { 0xD28000A9u, 0xAA0903EAu, 0xD65F03C0u }, 3, NONE, NULL },
        // mov x9, #5 ; add x10, x9, #0 ; ret
        { { 0xD28000A9u, 0x9100012Au, 0xD65F03C0u }, 3, NONE, NULL },
        // mov x9, #5 ; adds x10, x9, #1 ; ret
        { { 0xD28000A9u, 0xB100052Au, 0xD65F03C0u }, 3, NONE, NULL },
        // mov w9, #5 ; and w9, w9, #0xff ; ret
        { { 0x528000A9u, 0x12001D29u, 0xD65F03C0u }, 3, NONE, NULL },
        // add x10, sp, #16 ; ret
        { { 0x910043EAu, 0xD65F03C0u }, 2, NONE, NULL },
        // mov x9, #5 ; ldr x9, [x1] ; add x10, x9, #1 ; ret
        { { 0xD28000A9u, 0xF9400029u, 0x9100052Au, 0xD65F03C0u }, 4, NONE, NULL },
        // sxtw x8, wzr ; ret
        { { 0x93407FE8u, 0xD65F03C0u }, 2, NONE, NULL },
        // mov x9, #5 ; 2: add x10, x9, #1 ; cbz x0, 2b ; ret
        { { 0xD28000A9u, 0x9100052Au, 0xB4FFFFE0u, 0xD65F03C0u }, 4, NONE, NULL },
        // Results the known bits fix although no input is exact.
        // lsr w4, w5, #4 ; and w4, w4, #0xf ; lsr w9, w4, #24 ; ret
        { { 0x53047CA4u, 0x12000C84u, 0x53187C89u, 0xD65F03C0u }, 4, FOLD,
          "-> mov w9, #0x0 (w4 has no bits outside 0xf)" },
        // tbz w8, #3, 1f ; and w0, w8, #8 ; 1: ret
        { { 0x36180048u, 0x121D0100u, 0xD65F03C0u }, 3, FOLD,
          "-> mov w0, #0x8 (w8 has bits 0x8 set)" },
        // mov x0, #0 ; and x3, x2, x0 ; ret -- zero under AND
        { { 0xD2800000u, 0x8A000043u, 0xD65F03C0u }, 3, FOLD,
          "-> mov x3, #0x0 (x2 is anything, x0 is 0x0)" },
        // and w8, w8, #0xf0 ; add x1, x2, x3 ; lsr w0, w8, #4 ; ret --
        // bits 3:0 of the result are w8's bits 7:4, unknown.
        { { 0x121C0D08u, 0x8B030041u, 0x53047D00u, 0xD65F03C0u }, 4, NONE, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char other[ARMLINT_FINDING_DETAIL_LEN];
        detail[0] = '\0';
        int folds = run_lvn_words(cases[i].words, cases[i].n, fold,
                                  cases[i].expect == FOLD ? detail : other,
                                  sizeof(detail));
        int sames = run_lvn_words(cases[i].words, cases[i].n, same,
                                  cases[i].expect == SAME ? detail : other,
                                  sizeof(detail));
        if (folds != (cases[i].expect == FOLD ? 1 : 0)
                || sames != (cases[i].expect == SAME ? 1 : 0)
                || (cases[i].detail != NULL
                    && strcmp(detail, cases[i].detail) != 0)) {
            fprintf(stderr, "const_fold case %zu: %d folds, %d unchanged, "
                    "detail \"%s\"\n", i, folds, sames, detail);
            assert(0);
        }
    }
}

// check_and_known_noop over instruction words with the buffer set.
// The known bits of a sum or a difference whose operands are not
// exact, seen through the checks that read them.
static void test_known_bits_add(void)
{
    static const char *const N = "AND/UBFX that known bits make a no-op";
    static const char *const C =
        "operation on known values foldable to MOV #imm";
    static const char *const B = "conditional branch that is never taken";
    static const char *const A = "conditional branch that is always taken";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    static const struct {
        const char *name;
        uint32_t words[6];
        unsigned n;
        int expect;
    } cases[] = {
        // and x9, x9, #~7 ; add x9, x9, #16 ; and x9, x9, #~7 ; ret:
        // adding 16 leaves the low three bits zero
        { N, { 0x927DF129u, 0x91004129u, 0x927DF129u, 0xD65F03C0u }, 4, 1 },
        // and x9, x9, #~7 ; adds x9, x9, #16 ; and x9, x9, #~7 ; ret
        { N, { 0x927DF129u, 0xB1004129u, 0x927DF129u, 0xD65F03C0u }, 4, 1 },
        // and x9, x9, #~7 ; sub x9, x9, #8 ; and x9, x9, #~7 ; ret
        { N, { 0x927DF129u, 0xD1002129u, 0x927DF129u, 0xD65F03C0u }, 4, 1 },
        // and x9, x9, #~0xfff ; add x9, x9, #1, lsl #12 ; and x9, x9,
        // #~0xfff ; ret: the shifted immediate
        { N, { 0x9274CD29u, 0x91400529u, 0x9274CD29u, 0xD65F03C0u }, 4, 1 },
        // lsl x8, x1, #4 ; lsl x9, x2, #3 ; add x10, x8, x9 ; and x11,
        // x10, #~7 ; ret: two registers
        { N, { 0xD37CEC28u, 0xD37DF049u, 0x8B09010Au, 0x927DF14Bu,
               0xD65F03C0u }, 5, 1 },
        // and x9, x9, #~7 ; add x9, x9, x1, lsl #3 ; and x9, x9, #~7 ;
        // ret: the shift empties x1's low bits
        { N, { 0x927DF129u, 0x8B010D29u, 0x927DF129u, 0xD65F03C0u }, 4, 1 },
        // ldrb w9, [x0] ; add w9, w9, #1 ; and w10, w9, #0x1ff ; ret: a
        // byte plus 1 is at most 0x100
        { N, { 0x39400009u, 0x11000529u, 0x1200212Au, 0xD65F03C0u }, 4, 1 },
        // ldrb w9, [x0] ; lsl w9, w9, #2 ; sub w9, w9, #4 ; and w10,
        // w9, #0xfffffffc ; ret
        { N, { 0x39400009u, 0x531E7529u, 0x51001129u, 0x121E752Au,
               0xD65F03C0u }, 5, 1 },
        // and x9, x9, #0xf8 ; add x9, x9, #7 ; tbz x9, #1, 1f ; nop ;
        // 1: ret: bit 1 of the sum is set
        { B, { 0x927D1129u, 0x91001D29u, 0x36080049u, 0xD503201Fu,
               0xD65F03C0u }, 5, 1 },
        // and x9, x9, #~7 ; lsl x8, x1, #3 ; sub x9, x9, x8 ; and x9,
        // x9, #~7 ; ret: a register subtracted
        { N, { 0x927DF129u, 0xD37DF028u, 0xCB080129u, 0x927DF129u,
               0xD65F03C0u }, 5, 1 },
        // ldrb w9, [x0] ; ldrb w8, [x1] ; add w9, w9, w8 ; and w10, w9,
        // #0x1ff ; ret: two bytes sum to less than 0x200
        { N, { 0x39400009u, 0x39400028u, 0x0B080129u, 0x1200212Au,
               0xD65F03C0u }, 5, 1 },
        // ... and w10, w9, #0xff ; ret: and to more than 0xff
        { N, { 0x39400009u, 0x39400028u, 0x0B080129u, 0x12001D2Au,
               0xD65F03C0u }, 5, 0 },
        // orr x9, x9, #7 ; sub x9, x9, #3 ; tbz x9, #2, 1f ; nop ; 1:
        // ret: 7 - 3 has bit 2 set, where 7 + 3 has it clear
        { B, { 0xB2400929u, 0xD1000D29u, 0x36100049u, 0xD503201Fu,
               0xD65F03C0u }, 5, 1 },
        // and x9, x9, #3 ; add x9, x9, #1 ; tbz x9, #1, 1f ; nop ; 1:
        // ret: 1 to 4, whose bit 1 is unknown though the least and the
        // greatest, 001 and 100, agree on it
        { A, { 0x92400529u, 0x91000529u, 0x36080049u, 0xD503201Fu,
               0xD65F03C0u }, 5, 0 },
        { B, { 0x92400529u, 0x91000529u, 0x36080049u, 0xD503201Fu,
               0xD65F03C0u }, 5, 0 },
        // mov x9, #1 ; and x8, x1, #3 ; add x9, x9, x8 ; tbz x9, #1,
        // 1f ; nop ; 1: ret: the same with the second operand's bits
        // the unknown ones
        { A, { 0xD2800029u, 0x92400428u, 0x8B080129u, 0x36080049u, 0xD503201Fu, 0xD65F03C0u }, 6, 0 },
        // ldrb w9, [x0] ; add w9, w9, #1 ; and w10, w9, #0xff ; ret:
        // the carry reaches bit 8
        { N, { 0x39400009u, 0x11000529u, 0x12001D2Au, 0xD65F03C0u }, 4, 0 },
        // ldrb w9, [x0] ; ldrb w8, [x1] ; sub w9, w9, w8 ; and w10, w9,
        // #0x1ff ; ret: a borrow reaches every bit above
        { N, { 0x39400009u, 0x39400028u, 0x4B080129u, 0x1200212Au,
               0xD65F03C0u }, 5, 0 },
        // and x9, x9, #~7 ; add x9, x9, #1 ; and x9, x9, #~7 ; ret: bit
        // 0 is set now
        { N, { 0x927DF129u, 0x91000529u, 0x927DF129u, 0xD65F03C0u }, 4, 0 },
        // and x9, x9, #~7 ; add x9, x9, x1 ; and x9, x9, #~7 ; ret:
        // nothing known of x1
        { N, { 0x927DF129u, 0x8B010129u, 0x927DF129u, 0xD65F03C0u }, 4, 0 },
        // and x9, x9, #~7 ; add x9, x9, w1, uxtw #3 ; and x9, x9, #~7 ;
        // ret: the extended form is not decoded
        { N, { 0x927DF129u, 0x8B214D29u, 0x927DF129u, 0xD65F03C0u }, 4, 0 },
        // add x9, sp, #16 ; add x1, x1, #1 ; and x10, x9, #~15 ; ret:
        // SP is not zero
        { N, { 0x910043E9u, 0x91000421u, 0x927CED2Au, 0xD65F03C0u }, 4, 0 },
        { C, { 0x910043E9u, 0x91000421u, 0x927CED2Au, 0xD65F03C0u }, 4, 0 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        detail[0] = '\0';
        int got = run_lvn_words(cases[i].words, cases[i].n, cases[i].name,
                                detail, sizeof(detail));
        if (got != cases[i].expect) {
            fprintf(stderr, "known_bits_add case %zu: %d findings, detail "
                    "\"%s\"\n", i, got, detail);
            assert(0);
        }
    }
}

static void test_and_known_noop(void)
{
    const char *name = "AND/UBFX that known bits make a no-op";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    static const struct {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // tst x9, #3 ; b.ne 1f ; and x9, x9, #0xfffffffffffffffc ; 1: ret
        { { 0xF240053Fu, 0x54000041u, 0x927EF529u, 0xD65F03C0u }, 4, NOOP,
          "-> delete; x9 has no bits outside 0xfffffffffffffffc (known "
          "0x4 bytes back)" },
        // and w7, w7, #4 ; adds w6, w6, #1 ; b.vs 1f ; and w7, w7, #4 ; 1: ret
        { { 0x121E00E7u, 0x310004C6u, 0x54000046u, 0x121E00E7u, 0xD65F03C0u }, 5, NOOP,
          "-> delete; w7 has no bits outside 0x4 (known 0xc bytes back)" },
        // ldrb w9, [x0] ; add x1, x1, #1 ; and w10, w9, #0x1ff ; ret
        { { 0x39400009u, 0x91000421u, 0x1200212Au, 0xD65F03C0u }, 4, NOOP,
          "-> mov w10, w9; w9 has no bits outside 0x1ff (known 0x8 "
          "bytes back)" },
        // ldrh w9, [x0] ; add x1, x1, #1 ; ubfx x10, x9, #0, #20 ; ret
        { { 0x79400009u, 0x91000421u, 0xD3404D2Au, 0xD65F03C0u }, 4, NOOP,
          "-> mov x10, x9; x9 has no bits outside 0xfffff (known 0x8 "
          "bytes back)" },
        // cmp x0, #100 ; b.hs 1f ; and x1, x0, #0x7f ; 1: ret
        { { 0xF101901Fu, 0x54000042u, 0x92401801u, 0xD65F03C0u }, 4, NOOP,
          "-> mov x1, x0; x0 has no bits outside 0x7f (known 0x4 bytes back)" },
        // tbnz x0, #3, 1f ; and x0, x0, #0xfffffffffffffff7 ; 1: ret
        { { 0x37180040u, 0x927CF800u, 0xD65F03C0u }, 3, NOOP,
          "-> delete; x0 has no bits outside 0xfffffffffffffff7 (known "
          "0x4 bytes back)" },
        // ldr w9, [x0] ; tbnz w9, #31, 1f ; and w9, w9, #0x7fffffff ; 1: ret
        { { 0xB9400009u, 0x37F80049u, 0x12007929u, 0xD65F03C0u }, 4, NOOP,
          "-> delete; w9 has no bits outside 0x7fffffff (known 0x4 "
          "bytes back)" },
        // cmp x0, #100 ; b.hs 1f ; and w0, w0, #0x7f ; 1: ret
        { { 0xF101901Fu, 0x54000042u, 0x12001800u, 0xD65F03C0u }, 4, NOOP,
          "-> delete; w0 has no bits outside 0x7f (known 0x4 bytes back)" },
        // Negatives: unknown bits, a known value (check_const_fold's), a
        // mask right after its producer (the pair folds'), a W form in
        // place over an unknown top half, the zero-extension
        // check_redundant_zext reports, a write between, a side entry,
        // an SP destination.
        // and x1, x0, #0x7f ; ret
        { { 0x92401801u, 0xD65F03C0u }, 2, NONE, NULL },
        // mov x0, #5 ; and x1, x0, #0x7f ; ret
        { { 0xD28000A0u, 0x92401801u, 0xD65F03C0u }, 3, NONE, NULL },
        // and w8, w9, #0x3f ; and w10, w8, #0xff ; ret
        { { 0x12001528u, 0x12001D0Au, 0xD65F03C0u }, 3, NONE, NULL },
        // tst w0, #0x80 ; b.ne 1f ; and w0, w0, #0xffffff7f ; 1: ret
        { { 0x7219001Fu, 0x54000041u, 0x12187800u, 0xD65F03C0u }, 4, NONE, NULL },
        // ldrb w9, [x0] ; add x1, x1, #1 ; and w9, w9, #0xff ; ret
        { { 0x39400009u, 0x91000421u, 0x12001D29u, 0xD65F03C0u }, 4, NONE, NULL },
        // tst x9, #3 ; b.ne 1f ; mov x9, x1 ; and x9, x9, #0xfffffffffffffffc
        // ; 1: ret
        { { 0xF240053Fu, 0x54000061u, 0xAA0103E9u, 0x927EF529u, 0xD65F03C0u }, 5, NONE, NULL },
        // tst x9, #3 ; b.ne 1f ; 2: and x9, x9, #0xfffffffffffffffc ; cbz x0,
        // 2b ; 1: ret
        { { 0xF240053Fu, 0x54000061u, 0x927EF529u, 0xB4FFFFE0u, 0xD65F03C0u }, 5, NONE, NULL },
        // tst x9, #15 ; b.ne 1f ; and sp, x9, #0xfffffffffffffff0 ; 1: ret
        { { 0xF2400D3Fu, 0x54000041u, 0x927CED3Fu, 0xD65F03C0u }, 4, NONE, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        detail[0] = '\0';
        int got = run_lvn_words(cases[i].words, cases[i].n, name, detail,
                                sizeof(detail));
        if (got != (cases[i].expect == NOOP ? 1 : 0)
                || (cases[i].detail != NULL
                    && strcmp(detail, cases[i].detail) != 0)) {
            fprintf(stderr, "and_known_noop case %zu: %d findings, detail "
                    "\"%s\"\n", i, got, detail);
            assert(0);
        }
    }
}

// check_and_mov_cmp_ubfx over instruction words with the buffer set.
// Each positive ends with the three proofs: the masked register and
// NZCV overwritten (an ADDS), the constant register overwritten.
static void test_and_mov_cmp_ubfx(void)
{
    const char *name =
        "AND + MOV + CMP of a masked field foldable to UBFX + CMP #imm";
    // Each branch lands on a block killing the field register, the
    // constant and the flags: the rewrite changes all three, so they
    // must be dead where it goes as well as on the fall-through.
    static const struct {
        uint32_t words[12];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // and w9, w22, #0xfc00 ; mov w11, #0xd800 ; cmp w9, w11 ; b.eq L ;
        // mov w9, #0 ; mov w11, #0 ; adds w3, w4, w5 ; ret ; L: mov w9,
        // #1 ; mov w11, #1 ; adds w3, w4, w5 ; ret
        { { 0x121616C9u, 0x529B000Bu, 0x6B0B013Fu, 0x540000A0u, 0x52800009u,
            0x5280000Bu, 0x2B050083u, 0xD65F03C0u, 0x52800029u, 0x5280002Bu,
            0x2B050083u, 0xD65F03C0u }, 12, 1,
          "-> ubfx w9, w22, #10, #6 ; cmp w9, #0x36" },
        // ... and where it goes reads the field: add w3, w9, w4.
        { { 0x121616C9u, 0x529B000Bu, 0x6B0B013Fu, 0x540000A0u, 0x52800009u,
            0x5280000Bu, 0x2B050083u, 0xD65F03C0u, 0x0B040123u, 0x5280002Bu,
            0x2B050083u, 0xD65F03C0u }, 12, 0, NULL },
        // The constant first, the CMP operands swapped, an instruction
        // between, b.ne, and the RET proving NZCV dead last.
        { { 0x529B0008u, 0x12161409u, 0x91000421u, 0x6B09011Fu, 0x54000081u,
            0x52800008u, 0x52800009u, 0xD65F03C0u, 0x52800028u, 0x52800029u,
            0x2B050083u, 0xD65F03C0u }, 12, 1,
          "-> ubfx w9, w0, #10, #6 ; cmp w9, #0x36" },
        // X form, a two-link chain: and x8, x0, #0xfffffffff000000 ;
        // movz x9, #0x100, lsl #16 ; movk x9, #0x4, lsl #32 ; cmp ; b.eq
        { { 0x92688C08u, 0xD2A02009u, 0xF2C00089u, 0xEB09011Fu, 0x54000080u,
            0xAB020028u, 0xD2800009u, 0xD65F03C0u, 0xAB020028u, 0xD2800009u,
            0xD65F03C0u }, 11, 1,
          "-> ubfx x8, x0, #24, #36 ; cmp x8, #0x401" },
        // A mask reaching the sign bit with an unsigned condition (b.lo),
        // the shifted-immediate form.
        { { 0x12124408u, 0x52B00009u, 0x6B09011Fu, 0x54000083u, 0x2B020028u,
            0x52800009u, 0xD65F03C0u, 0x2B020028u, 0x52800009u,
            0xD65F03C0u }, 10, 1,
          "-> ubfx w8, w0, #14, #18 ; cmp w8, #0x20, lsl #12" },
        // A CSEL consumer (the condition is unchanged), a CSET that
        // writes the masked register, a CSINC that writes the constant.
        { { 0x121616C9u, 0x529B000Bu, 0x6B0B013Fu, 0x1A850083u, 0x52800009u,
            0x5280000Bu, 0x2B050083u, 0xD65F03C0u }, 8, 1,
          "-> ubfx w9, w22, #10, #6 ; cmp w9, #0x36" },
        { { 0x121616C9u, 0x529B000Bu, 0x6B0B013Fu, 0x1A9F07E9u, 0x5280000Bu,
            0x2B050083u, 0xD65F03C0u }, 7, 1,
          "-> ubfx w9, w22, #10, #6 ; cmp w9, #0x36" },
        { { 0x121616C9u, 0x529B000Bu, 0x6B0B013Fu, 0x1A85348Bu, 0x52800009u,
            0x2B050083u, 0xD65F03C0u }, 7, 1,
          "-> ubfx w9, w22, #10, #6 ; cmp w9, #0x36" },
        // Negatives: a select reading the masked register; a select on
        // a signed condition over a sign-bit mask; a signed condition
        // over a sign-bit mask; the masked register read between the
        // AND and the CMP; the constant fits the compare already; the
        // masked register read after the branch; a mask of two runs;
        // the chain feeds the AND; the constant has bits outside the
        // mask.
        { { 0x121616C9u, 0x529B000Bu, 0x6B0B013Fu, 0x1A850123u, 0x52800009u,
            0x5280000Bu, 0x2B050083u, 0xD65F03C0u }, 8, 0, NULL },
        { { 0x12124408u, 0x52B00009u, 0x6B09011Fu, 0x1A85B083u, 0x52800008u,
            0x52800009u, 0x2B050083u, 0xD65F03C0u }, 8, 0, NULL },
        { { 0x12124408u, 0x52B00009u, 0x6B09011Fu, 0x5400006Bu, 0x2B020028u,
            0x52800009u, 0xD65F03C0u }, 7, 0, NULL },
        { { 0x121616C9u, 0xB9000009u, 0x529B000Bu, 0x6B0B013Fu, 0x54000060u,
            0x2B020029u, 0x5280000Bu, 0xD65F03C0u }, 8, 0, NULL },
        { { 0x121C0EC9u, 0x5280060Bu, 0x6B0B013Fu, 0x54000060u, 0x2B020029u,
            0x5280000Bu, 0xD65F03C0u }, 7, 0, NULL },
        { { 0x121616C9u, 0x529B000Bu, 0x6B0B013Fu, 0x54000080u, 0xB9000009u,
            0x2B020029u, 0x5280000Bu, 0xD65F03C0u }, 8, 0, NULL },
        { { 0x12089EC9u, 0x5286800Bu, 0x6B0B013Fu, 0x54000060u, 0x2B020029u,
            0x5280000Bu, 0xD65F03C0u }, 7, 0, NULL },
        { { 0x529B0009u, 0x12161528u, 0x6B09011Fu, 0x54000060u, 0x2B020028u,
            0x52800009u, 0xD65F03C0u }, 7, 0, NULL },
        { { 0x121616C9u, 0x529B002Bu, 0x6B0B013Fu, 0x54000060u, 0x2B020029u,
            0x5280000Bu, 0xD65F03C0u }, 7, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("and_mov_cmp_ubfx", i, name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

// check_mov_reg_offset_split over instruction words with the buffer
// set; the constant register is killed by a MOVZ where the access
// does not write it.
static void test_mov_reg_offset_split(void)
{
    const char *name = "MOV chain + register-offset LDR/STR foldable to "
                       "ADD + immediate offset";
    static const struct {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // movz w9, #0xa3e8 ; movk w9, #7, lsl #16 ; ldr x8, [x8, x9] ;
        // mov x9, #0xd1ed ; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696908u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x8, #0x7a, lsl #12 ; ldr x8, [x9, #0x3e8]" },
        // The load writes the constant register: emitted at once.
        { { 0xD2947D09u, 0xF2A000E9u, 0xF8696909u, 0xD65F03C0u }, 4, 1,
          "-> add x9, x8, #0x7a, lsl #12 ; ldr x9, [x9, #0x3e8]" },
        // A store.
        { { 0x52947D09u, 0x72A000E9u, 0xF8296801u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x7a, lsl #12 ; str x1, [x9, #0x3e8]" },
        // A scaled index: 0x10100 << 3.
        { { 0x52802009u, 0x72A00029u, 0xF8697808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x80, lsl #12 ; ldr x8, [x9, #0x800]" },
        // A low part the access size does not divide: the unscaled form.
        { { 0x52800069u, 0x72A00029u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x10, lsl #12 ; ldur x8, [x9, #0x3]" },
        // An SP base and a byte load.
        { { 0x52947D09u, 0x72A000E9u, 0x38696BE8u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, sp, #0x7a, lsl #12 ; ldrb w8, [x9, #0x3e8]" },
        // Negatives: beyond one shifted ADD; the base is the constant;
        // misaligned and beyond the unscaled range; (a UXTW index of
        // the word the chain wrote is no negative: it splits;) the
        // constant register read afterwards.
        { { 0x52800009u, 0x72A02009u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
        { { 0x52947D09u, 0x72A000E9u, 0xF8696928u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
        { { 0x52810029u, 0x72A00029u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
        { { 0x52947D09u, 0x72A000E9u, 0xF8694808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x7a, lsl #12 ; ldr x8, [x9, #0x3e8]" },
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF9000009u, 0xD65F03C0u },
          5, 0, NULL },
        // mov w9, #0x8008 is one instruction, past the one immediate's
        // reach: an ADD and the access are two as well.
        { { 0x52900109u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u }, 4, 0,
          NULL },
        // Two accesses share the chain: the second still reads it.
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF869682Au, 0xD29A3DA9u,
            0xD65F03C0u }, 6, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("mov_reg_offset_split", i, name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

// check_mov_reg_offset_split's SUB arm and check_mov_add_pair_split,
// from VIXL's MacroAssembler (runtimes/vixl work item 9): a negative
// offset beyond the immediates, and a pair's offset added to the base
// first. The third table is the two-ADD split that stands aside for
// the pair fold and returns where it is not proven.
static void test_mov_offset_split_sub_pair(void)
{
    static const struct split_case {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } sub_cases[] = {
        // movn x16, #0xefff; movk x16, #0xff00, lsl #16; ldr x0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x929DFFF0u, 0xF2BFE010u, 0xF8706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x1, #0xfff, lsl #12 ; ldr x0, [x16]" },
        // Past the address and back up with a scaled offset.
        // movn x16, #0x7; movk x16, #0xfffe, lsl #16; ldr x0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x928000F0u, 0xF2BFFFD0u, 0xF8706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x1, #0x11, lsl #12 ; ldr x0, [x16, #0xff8]" },
        // A remainder the access size does not divide: short of it, unscaled.
        // movn x16, #0x2; movk x16, #0xfffe, lsl #16; ldr x0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x92800050u, 0xF2BFFFD0u, 0xF8706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x1, #0x10, lsl #12 ; ldur x0, [x16, #-0x3]" },
        // movn x16, #0xf00; movk x16, #0xfffe, lsl #16; ldrb w0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x9281E010u, 0xF2BFFFD0u, 0x38706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x1, #0x11, lsl #12 ; ldrb w0, [x16, #0xff]" },
        // A store through SP; the load writing the constant register.
        // movn x16, #0xf; movk x16, #0xfffd, lsl #16; str x1, [sp, x16]; mov x16, #0xd1ed; ret
        { { 0x928001F0u, 0xF2BFFFB0u, 0xF8306BE1u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, sp, #0x21, lsl #12 ; str x1, [x16, #0xff0]" },
        // movn x16, #0xefff; movk x16, #0xff00, lsl #16; ldr x16, [x1, x16]; ret
        { { 0x929DFFF0u, 0xF2BFE010u, 0xF8706830u, 0xD65F03C0u },
          4, 1, "-> sub x16, x1, #0xfff, lsl #12 ; ldr x16, [x16]" },
        // A scaled index: -0x12001 << 3.
        // movn x16, #0x2000; movk x16, #0xfffe, lsl #16; ldr x0, [x1, x16, lsl #3]; mov x16, #0xd1ed; ret
        { { 0x92840010u, 0xF2BFFFD0u, 0xF8707820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x1, #0x91, lsl #12 ; ldr x0, [x16, #0xff8]" },
        // The largest SUB, reached only from short of the address.
        // movn x16, #0xf004; movk x16, #0xff00, lsl #16; ldr x0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x929E0090u, 0xF2BFE010u, 0xF8706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x1, #0xfff, lsl #12 ; ldur x0, [x16, #-0x5]" },
        // Negatives: no remainder fits either way; beyond one SUB (twice); the constant register read afterwards; a W chain is a large positive index.
        // movn x16, #0x800; movk x16, #0xfffe, lsl #16; ldr x0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x92810010u, 0xF2BFFFD0u, 0xF8706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
        // movn x16, #0xf800; movk x16, #0xff00, lsl #16; ldr x0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x929F0010u, 0xF2BFE010u, 0xF8706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
        // movn x16, #0x7; movk x16, #0xfeff, lsl #16; ldr x0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x928000F0u, 0xF2BFDFF0u, 0xF8706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
        // movn x16, #0xefff; movk x16, #0xff00, lsl #16; ldr x0, [x1, x16]; str x16, [x1]; ret
        { { 0x929DFFF0u, 0xF2BFE010u, 0xF8706820u, 0xF9000030u, 0xD65F03C0u },
          5, 0, NULL },
        // movn w16, #0xefff; movk w16, #0xff00, lsl #16; ldr x0, [x1, x16]; mov x16, #0xd1ed; ret
        { { 0x129DFFF0u, 0x72BFE010u, 0xF8706820u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
    }, pair_cases[] = {
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #0x8]" },
        // One link: three instructions to two.
        // mov x16, #0x8008; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2900110u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, x2, #0x8, lsl #12 ; ldp x0, x1, [x16, #0x8]" },
        // The pair loads the register: emitted at once.
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x16, x17, [x16]; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100050u, 0xA9404610u, 0xD65F03C0u },
          5, 1, "-> add x16, x2, #0x10, lsl #12 ; ldp x16, x17, [x16, #0x8]" },
        // An SP base (the extended form), a store, the pair's own offset.
        // movz x16, #0x10; movk x16, #0x1, lsl #16; add x16, sp, x16; stp x0, x1, [x16, #16]; mov x16, #0xd1ed; ret
        { { 0xD2800210u, 0xF2A00030u, 0x8B3063F0u, 0xA9010600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, sp, #0x10, lsl #12 ; stp x0, x1, [x16, #0x20]" },
        // A negative constant, and a SUB of a positive one.
        // movn x16, #0x7; movk x16, #0xfffe, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0x928000F0u, 0xF2BFFFD0u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> sub x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #-0x8]" },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; sub x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0xCB100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> sub x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #-0x8]" },
        // Rounding up: 0xff00 is 0x100 below 0x10000.
        // mov x16, #0xff00; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD29FE010u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #-0x100]" },
        // The commuted ADD; Q, D, W and LDPSW pairs.
        // movz x16, #0x20; movk x16, #0x1, lsl #16; add x16, x16, x2; ldp q0, q1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800410u, 0xF2A00030u, 0x8B020210u, 0xAD400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x2, #0x10, lsl #12 ; ldp q0, q1, [x16, #0x20]" },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x2, x16; stp d0, d1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100050u, 0x6D000600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x2, #0x10, lsl #12 ; stp d0, d1, [x16, #0x8]" },
        // movz x16, #0x4; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp w0, w1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800090u, 0xF2A00030u, 0x8B100050u, 0x29400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x2, #0x10, lsl #12 ; ldp w0, w1, [x16, #0x4]" },
        // movz x16, #0x4; movk x16, #0x1, lsl #16; add x16, x2, x16; ldpsw x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800090u, 0xF2A00030u, 0x8B100050u, 0x69400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x2, #0x10, lsl #12 ; ldpsw x0, x1, [x16, #0x4]" },
        // Negatives: beyond the pair's reach; misaligned; the address stored; the register read afterwards; writeback; another destination; one ADD immediate.
        // movz x16, #0x400; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2808010u, 0xF2A00030u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x4; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800090u, 0xF2A00030u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x2, x16; stp x0, x16, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100050u, 0xA9004200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]; str x16, [x2]; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100050u, 0xA9400600u, 0xF9000050u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x0, x1, [x16, #16]!; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100050u, 0xA9C10600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x17, x2, x16; ldp x0, x1, [x17]; mov x16, #0xd1ed; ret; 
        { { 0xD2800110u, 0xF2A00030u, 0x8B100051u, 0xA9400620u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // mov x16, #0x10000; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2A00030u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
        // The constant minus the base is no address near it.
        // movz x16, #0x8; movk x16, #0x1, lsl #16; sub x16, x16, x2; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0xCB020210u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // VIXL shifts an offset with low zero bits out of the constant
        // and back in at the ADD.
        // mov x16, #0x2001; add x16, x2, x16, lsl #3; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2840030u, 0x8B100C50u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #0x8]" },
        // movn x16, #0x2000; add x16, x2, x16, lsl #3; stp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0x92840010u, 0x8B100C50u, 0xA9000600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x2, #0x10, lsl #12 ; stp x0, x1, [x16, #-0x8]" },
        // An SP base takes the extended form, UXTX #4.
        // mov x16, #0x1002; add x16, sp, x16, lsl #4; ldp q0, q1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2820050u, 0x8B3073F0u, 0xAD400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, sp, #0x10, lsl #12 ; ldp q0, q1, [x16, #0x20]" },
        // movz x16, #0x2001; movk x16, #0x8, lsl #16; add x16, x2, x16, lsl #3; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2840030u, 0xF2A00110u, 0x8B100C50u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x2, #0x410, lsl #12 ; ldp x0, x1, [x16, #0x8]" },
        // mov x16, #0x2001; sub x16, x2, x16, lsl #3; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2840030u, 0xCB100C50u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x2, #0x10, lsl #12 ; ldp x0, x1, [x16, #-0x8]" },
        // Negative: the base shifted, not the constant; a shift past
        // 16 MB; an arithmetic shift.
        // mov x16, #0x2001; add x16, x16, x2, lsl #3; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2840030u, 0x8B020E10u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
        // mov x16, #0x2001; add x16, x2, x16, lsl #12; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2840030u, 0x8B103050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
        // mov x16, #0x2001; add x16, x2, x16, asr #3; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2840030u, 0x8B900C50u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
        // An offset the pair's size does not divide, just past 4096:
        // the odd part in an unshifted ADD or SUB, and the pair the
        // nearest multiple of its size.
        // mov x16, #0x1001; add x16, x2, x16; ldp w0, w1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2820030u, 0x8B100050u, 0x29400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, x2, #0xffd ; ldp w0, w1, [x16, #0x4]" },
        // movn x16, #0x1008; add x16, x2, x16; ldp w0, w1, [x16]; mov x16, #0xd1ed; ret
        { { 0x92820110u, 0x8B100050u, 0x29400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x2, #0xffd ; ldp w0, w1, [x16, #-0xc]" },
        // mov x16, #0x1007; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD28200F0u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, x2, #0xfff ; ldp x0, x1, [x16, #0x8]" },
        // Negative: 0x11f9 is past 0xfff and the pair's 0x1f8.
        // mov x16, #0x11f9; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2823F30u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 0, NULL },
    }, fb_cases[] = {
        // Proven: the pair fold alone. Unproven, or no pair plan: the two ADDs.
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]; str x16, [x2]; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100050u, 0xA9400600u, 0xF9000050u, 0xD65F03C0u },
          6, 1, "-> add x16, x2, #0x10, lsl #12 ; add x16, x16, #0x8 (a cycle more: x2 passes two dependent adds)" },
        // movz x16, #0x400; movk x16, #0x1, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2808010u, 0xF2A00030u, 0x8B100050u, 0xA9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x2, #0x10, lsl #12 ; add x16, x16, #0x400 (a cycle more: x2 passes two dependent adds)" },
    };
    static const struct {
        const char *name;
        const struct split_case *cases;
        size_t n;
    } tables[] = {
        { "MOV chain + register-offset LDR/STR foldable to SUB + "
          "immediate offset", sub_cases,
          sizeof(sub_cases) / sizeof(sub_cases[0]) },
        { "MOV + ADD + LDP/STP foldable to ADD/SUB + immediate-offset "
          "LDP/STP", pair_cases,
          sizeof(pair_cases) / sizeof(pair_cases[0]) },
        { "MOV + ADD/SUB foldable to two immediate ADD/SUBs", fb_cases,
          sizeof(fb_cases) / sizeof(fb_cases[0]) },
    };
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
        for (size_t i = 0; i < tables[t].n; i++) {
            const struct split_case *c = &tables[t].cases[i];
            detail[0] = '\0';
            int got = run_lvn_words(c->words, c->n, tables[t].name, detail,
                                    sizeof(detail));
            if (got != c->expect
                    || (c->detail != NULL
                        && strcmp(detail, c->detail) != 0)) {
                fprintf(stderr, "offset split table %zu case %zu: %d "
                        "findings, detail \"%s\"\n", t, i, got, detail);
                assert(0);
            }
        }
    }
}

// The register-offset folds of a MOV chain under an FP/SIMD access:
// check_mov_reg_offset_fold's one immediate and check_mov_reg_offset_
// split's ADD and SUB arms.
static void test_mov_reg_offset_fp(void)
{
    static const struct test_mov_reg_offset_fp_case {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } t0_cases[] = {
        // mov x9, #0x100; ldr d0, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0xD2802009u, 0xFC696820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr d0, [x1, #0x100]" },
        // mov x9, #3; str s1, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0xD2800069u, 0xBC296821u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> stur s1, [x1, #0x3]" },
        // mov x9, #0x123; ldr b0, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0xD2802469u, 0x3C696820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr b0, [x1, #0x123]" },
        // mov x9, #3; ldr h0, [sp, x9]; mov x9, #0xd1ed; ret
        { { 0xD2800069u, 0x7C696BE0u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldur h0, [sp, #0x3]" },
        // A 128-bit register scales by 16, and reaches 4095 * 16.
        // mov x9, #0x10; ldr q2, [x1, x9, lsl #4]; mov x9, #0xd1ed; ret
        { { 0xD2800209u, 0x3CE97822u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr q2, [x1, #0x100]" },
        // mov x9, #0xfff0; str q0, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0xD29FFE09u, 0x3CA96820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> str q0, [x1, #0xfff0]" },
        // d9 is not x9: a store of it folds, and a load into it does not
        // end the constant.
        // mov x9, #8; str d9, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0xD2800109u, 0xFC296829u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> str d9, [x1, #0x8]" },
        // mov x9, #8; ldr d9, [x1, x9]; str x9, [x1]; ret
        { { 0xD2800109u, 0xFC696829u, 0xF9000029u, 0xD65F03C0u },
          4, 0, NULL },
        // Negative: beyond a doubleword's scaled reach. A UXTW index
        // of the word the chain wrote folds.
        // mov x9, #0x8008; ldr d0, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0xD2900109u, 0xFC696820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 0, NULL },
        // mov x9, #8; ldr d0, [x1, w9, uxtw]; mov x9, #0xd1ed; ret
        { { 0xD2800109u, 0xFC694820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr d0, [x1, #0x8]" },
    }, t1_cases[] = {
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr d0, [x8, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xFC696900u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x8, #0x7a, lsl #12 ; ldr d0, [x9, #0x3e8]" },
        // movz w9, #0xa3f0; movk w9, #0x7, lsl #16; str q1, [x8, x9]; mov x9, #0xd1ed; ret
        { { 0x52947E09u, 0x72A000E9u, 0x3CA96901u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x8, #0x7a, lsl #12 ; str q1, [x9, #0x3f0]" },
        // movz w9, #0x10; movk w9, #0x1, lsl #16; ldr q0, [x8, x9, lsl #4]; mov x9, #0xd1ed; ret
        { { 0x52800209u, 0x72A00029u, 0x3CE97900u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x8, #0x100, lsl #12 ; ldr q0, [x9, #0x100]" },
        // movz w9, #0x3; movk w9, #0x1, lsl #16; ldr s3, [x8, x9]; mov x9, #0xd1ed; ret
        { { 0x52800069u, 0x72A00029u, 0xBC696903u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x8, #0x10, lsl #12 ; ldur s3, [x9, #0x3]" },
        // Negatives: 16 does not divide the low part; d9 loaded but x9
        // read on.
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr q0, [x8, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0x3CE96900u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr d9, [x8, x9]; str x9, [x8]; ret
        { { 0x52947D09u, 0x72A000E9u, 0xFC696909u, 0xF9000109u, 0xD65F03C0u },
          5, 0, NULL },
    }, t2_cases[] = {
        // movn x9, #0x7; movk x9, #0xfffe, lsl #16; ldr d0, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0x928000E9u, 0xF2BFFFC9u, 0xFC696820u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> sub x9, x1, #0x11, lsl #12 ; ldr d0, [x9, #0xff8]" },
        // movn x9, #0x7; movk x9, #0xfffe, lsl #16; str q0, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0x928000E9u, 0xF2BFFFC9u, 0x3CA96820u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> sub x9, x1, #0x10, lsl #12 ; stur q0, [x9, #-0x8]" },
    };
    static const struct {
        const char *name;
        const struct test_mov_reg_offset_fp_case *cases;
        size_t n;
    } tables[] = {
        { "MOV + register-offset LDR/STR foldable to immediate offset",
          t0_cases, sizeof(t0_cases) / sizeof(t0_cases[0]) },
        { "MOV chain + register-offset LDR/STR foldable to ADD + immediate offset",
          t1_cases, sizeof(t1_cases) / sizeof(t1_cases[0]) },
        { "MOV chain + register-offset LDR/STR foldable to SUB + immediate offset",
          t2_cases, sizeof(t2_cases) / sizeof(t2_cases[0]) },
    };
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
        for (size_t i = 0; i < tables[t].n; i++) {
            const struct test_mov_reg_offset_fp_case *c = &tables[t].cases[i];
            check_word_case("test_mov_reg_offset_fp", i, tables[t].name, c->words, c->n,
                            c->expect, c->detail);
        }
    }
}

// check_mov_add_pair_split's single-access arm: a chain added to a
// base in its own register, then one load or store through the sum.
static void test_mov_add_single_split(void)
{
    static const struct test_mov_add_single_split_case {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } t0_cases[] = {
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100030u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x10, lsl #12 ; ldr x0, [x16, #0x8]" },
        // One link, and the access's own offset.
        // mov x16, #0x8008; add x16, x1, x16; ldr w0, [x16, #4]; mov x16, #0xd1ed; ret
        { { 0xD2900110u, 0x8B100030u, 0xB9400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, x1, #0x8, lsl #12 ; ldr w0, [x16, #0xc]" },
        // The load writes the register: emitted at once.
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x16, [x16]; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100030u, 0xF9400210u, 0xD65F03C0u },
          5, 1, "-> add x16, x1, #0x10, lsl #12 ; ldr x16, [x16, #0x8]" },
        // A remainder the size does not divide; one just below 4096; an
        // unscaled access to begin with.
        // movz x16, #0x3; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800070u, 0xF2A00030u, 0x8B100030u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x10, lsl #12 ; ldur x0, [x16, #0x3]" },
        // movz x16, #0xfffd; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD29FFFB0u, 0xF2A00030u, 0x8B100030u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x20, lsl #12 ; ldur x0, [x16, #-0x3]" },
        // movz x16, #0x10; movk x16, #0x1, lsl #16; add x16, x1, x16; ldur x0, [x16, #-8]; mov x16, #0xd1ed; ret
        { { 0xD2800210u, 0xF2A00030u, 0x8B100030u, 0xF85F8200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x10, lsl #12 ; ldr x0, [x16, #0x8]" },
        // FP/SIMD, byte and sign-extending accesses; a store through SP.
        // movz x16, #0x20; movk x16, #0x1, lsl #16; add x16, x1, x16; str q0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800410u, 0xF2A00030u, 0x8B100030u, 0x3D800200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x10, lsl #12 ; str q0, [x16, #0x20]" },
        // movz x16, #0xfff; movk x16, #0x1, lsl #16; add x16, x1, x16; ldrb w0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD281FFF0u, 0xF2A00030u, 0x8B100030u, 0x39400200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x10, lsl #12 ; ldrb w0, [x16, #0xfff]" },
        // movz x16, #0x4; movk x16, #0x1, lsl #16; add x16, x1, x16; ldrsw x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800090u, 0xF2A00030u, 0x8B100030u, 0xB9800200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x10, lsl #12 ; ldrsw x0, [x16, #0x4]" },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, sp, x16; str x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B3063F0u, 0xF9000200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, sp, #0x10, lsl #12 ; str x0, [x16, #0x8]" },
        // A negative constant.
        // movn x16, #0x7; movk x16, #0xfffe, lsl #16; add x16, x1, x16; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0x928000F0u, 0xF2BFFFD0u, 0x8B100030u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> sub x16, x1, #0x11, lsl #12 ; ldr x0, [x16, #0xff8]" },
        // Negatives: no remainder fits; the address stored; the register
        // read afterwards; a prefetch; writeback.
        // movz x16, #0x801; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2810030u, 0xF2A00030u, 0x8B100030u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x1, x16; str x16, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100030u, 0xF9000210u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16]; str x16, [x1]; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100030u, 0xF9400200u, 0xF9000030u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x1, x16; prfm pldl1keep, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100030u, 0xF9800200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16, #8]!; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100030u, 0xF8408E00u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // The constant shifted at the ADD.
        // mov x16, #0x2001; add x16, x1, x16, lsl #3; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2840030u, 0x8B100C30u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, x1, #0x10, lsl #12 ; ldr x0, [x16, #0x8]" },
        // No multiple of 4096 leaves an offset the load encodes; an
        // unshifted ADD of the odd part does.
        // mov x16, #0x1801; add x16, x1, x16; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2830030u, 0x8B100030u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> add x16, x1, #0xff9 ; ldr x0, [x16, #0x808]" },
    }, t1_cases[] = {
        // Proven: this fold alone. Unproven, or no plan: the two ADDs.
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100030u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 0, NULL },
        // movz x16, #0x8; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16]; str x16, [x1]; ret
        { { 0xD2800110u, 0xF2A00030u, 0x8B100030u, 0xF9400200u, 0xF9000030u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x10, lsl #12 ; add x16, x16, #0x8 (a cycle more: x1 passes two dependent adds)" },
        // movz x16, #0x801; movk x16, #0x1, lsl #16; add x16, x1, x16; ldr x0, [x16]; mov x16, #0xd1ed; ret
        { { 0xD2810030u, 0xF2A00030u, 0x8B100030u, 0xF9400200u, 0xD29A3DB0u, 0xD65F03C0u },
          6, 1, "-> add x16, x1, #0x10, lsl #12 ; add x16, x16, #0x801 (a cycle more: x1 passes two dependent adds)" },
    };
    static const struct {
        const char *name;
        const struct test_mov_add_single_split_case *cases;
        size_t n;
    } tables[] = {
        { "MOV + ADD + LDR/STR foldable to ADD/SUB + immediate-offset LDR/STR",
          t0_cases, sizeof(t0_cases) / sizeof(t0_cases[0]) },
        { "MOV + ADD/SUB foldable to two immediate ADD/SUBs",
          t1_cases, sizeof(t1_cases) / sizeof(t1_cases[0]) },
    };
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
        for (size_t i = 0; i < tables[t].n; i++) {
            const struct test_mov_add_single_split_case *c = &tables[t].cases[i];
            check_word_case("test_mov_add_single_split", i, tables[t].name, c->words, c->n,
                            c->expect, c->detail);
        }
    }
}

// A MOV chain opened by an ORR of a bitmask immediate into the zero
// register (check_movz_movk_bitmask): the chain's consumers read it as
// they do one a MOVZ or MOVN opens.
static void test_mov_chain_orr_start(void)
{
    static const struct {
        const char *name;
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // VIXL's Ldp(w0, w1, MemOperand(x2, -0xfff008)).
        // mov x16, #0xffffffffffe001ff; add x16, x2, x16, lsl #3; ldp w0, w1, [x16]; mov x16, #0xd1ed; ret
        { "MOV + ADD + LDP/STP foldable to ADD/SUB + immediate-offset LDP/STP",
          { 0xB26BCFF0u, 0x8B100C50u, 0x29400600u, 0xD29A3DB0u, 0xD65F03C0u },
          5, 1, "-> sub x16, x2, #0xfff, lsl #12 ; ldp w0, w1, [x16, #-0x8]" },
        // mov x25, #0x7fc000007fc00000; mov x0, x25; mov x25, #0xd1ed; ret
        { "MOV of one-instruction constant foldable to MOV #imm",
          { 0xB20A23F9u, 0xAA1903E0u, 0xD29A3DB9u, 0xD65F03C0u },
          4, 1, "-> mov x0, #0x7fc000007fc00000" },
        // A MOVK extends it, and the net value is judged at the close.
        // orr x0, xzr, #0xff00; movk x0, #0x1, lsl #16; ret
        { "suboptimal MOVZ/MOVK sequence",
          { 0xB2781FE0u, 0xF2A00020u, 0xD65F03C0u },
          3, 1, "x0 = 0x1ff00" },
        // Negative: ORR + MOVK is the shortest form of this value.
        // orr x0, xzr, #0xfff8000000000001; movk x0, #0x8000, lsl #32; ret
        { "suboptimal MOVZ/MOVK sequence",
          { 0xB24D37E0u, 0xF2D00000u, 0xD65F03C0u },
          3, 0, NULL },
        // Negative: Rd = 31 is SP, which the copy of XZR does not read.
        // orr sp, xzr, #0x7fc000007fc00000; mov x0, xzr; ret
        { "MOV of one-instruction constant foldable to MOV #imm",
          { 0xB20A23FFu, 0xAA1F03E0u, 0xD65F03C0u },
          3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_mov_chain_orr_start", i, cases[i].name,
                        cases[i].words, cases[i].n, cases[i].expect,
                        cases[i].detail);
    }
}

// Offsets past 16 MB, which one shifted ADD/SUB immediate does not
// reach (VIXL's MacroAssembler, runtimes/vixl work item 9): a single
// access's scaled offset holds the rest (check_mov_reg_offset_split),
// and a pair takes a second, unshifted ADD/SUB
// (check_mov_add_pair_split).
static void test_offsets_past_16mb(void)
{
    const char *add = "MOV chain + register-offset LDR/STR foldable to "
                      "ADD + immediate offset";
    const char *pair = "MOV + ADD + LDP/STP foldable to ADD/SUB + "
                       "immediate-offset LDP/STP";
    enum { KILL = 0xD29A3DB0u, RET = 0xD65F03C0u };
    const struct {
        const char *name;
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov x16, #0xffe; movk x16, #0x100, lsl #16; ldrh w0, [x2, x16]
        { add, { 0xD281FFD0u, 0xF2A02010u, 0x78706840u, KILL, RET },
          5, 1, "-> add x16, x2, #0xfff, lsl #12 ; ldrh w0, [x16, #0x1ffe]" },
        // The furthest a doubleword and a 128-bit register reach.
        // mov x16, #0x6ff8; movk x16, #0x100, lsl #16; ldr x0, [x2, x16]
        { add, { 0xD28DFF10u, 0xF2A02010u, 0xF8706840u, KILL, RET },
          5, 1, "-> add x16, x2, #0xfff, lsl #12 ; ldr x0, [x16, #0x7ff8]" },
        // mov x16, #0xeff0; movk x16, #0x100, lsl #16; str q0, [sp, x16]
        { add, { 0xD29DFE10u, 0xF2A02010u, 0x3CB06BE0u, KILL, RET },
          5, 1, "-> add x16, sp, #0xfff, lsl #12 ; str q0, [x16, #0xfff0]" },
        // Negative: one doubleword further, and an offset the size
        // does not divide.
        // mov x16, #0x7000; movk x16, #0x100, lsl #16; ldr x0, [x2, x16]
        { add, { 0xD28E0010u, 0xF2A02010u, 0xF8706840u, KILL, RET },
          5, 0, NULL },
        // mov x16, #0x9; movk x16, #0x100, lsl #16; ldr x0, [x2, x16]
        { add, { 0xD2800130u, 0xF2A02010u, 0xF8706840u, KILL, RET },
          5, 0, NULL },
        // A pair: four instructions to three.
        // movn x16, #0xb; movk x16, #0xfeff, lsl #16; add x16, x2, x16; ldp w0, w1, [x16]
        { pair, { 0x92800170u, 0xF2BFDFF0u, 0x8B100050u, 0x29400600u, KILL,
                  RET },
          6, 1, "-> sub x16, x2, #0xfff, lsl #12 ; sub x16, x16, #0xffc ; "
          "ldp w0, w1, [x16, #-0x10] (a cycle more)" },
        // mov x16, #0x8; movk x16, #0x100, lsl #16; add x16, sp, x16; ldp x0, x1, [x16]
        { pair, { 0xD2800110u, 0xF2A02010u, 0x8B3063F0u, 0xA9400600u, KILL,
                  RET },
          6, 1, "-> add x16, sp, #0xfff, lsl #12 ; add x16, x16, #0xff8 ; "
          "ldp x0, x1, [x16, #0x10] (a cycle more)" },
        // Negative: beyond the two immediates and the pair's offset.
        // mov x16, #0x5678; movk x16, #0x1234, lsl #16; add x16, x2, x16; ldp x0, x1, [x16]
        { pair, { 0xD28ACF10u, 0xF2A24690u, 0x8B100050u, 0xA9400600u, KILL,
                  RET },
          6, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_offsets_past_16mb", i, cases[i].name,
                        cases[i].words, cases[i].n, cases[i].expect,
                        cases[i].detail);
    }
}

// check_mov_reg_offset_split's unshifted ADD: an offset the access
// size does not divide and no multiple of 4096 leaves encodable. A
// chain of two links puts it past 0x10000, where only a 128-bit
// register's scaled offset still reaches.
static void test_mov_reg_offset_plain_split(void)
{
    const char *name = "MOV chain + register-offset LDR/STR foldable to "
                       "ADD + immediate offset";
    enum { KILL = 0xD29A3DB0u, RET = 0xD65F03C0u };
    const struct {
        uint32_t words[5];
        int expect;
        const char *detail;
    } cases[] = {
        // mov x16, #0x3f1; movk x16, #0x1, lsl #16; ldr q0, [x2, x16]
        { { 0xD2807E30u, 0xF2A00030u, 0x3CF06840u, KILL, RET },
          1, "-> add x16, x2, #0xff1 ; ldr q0, [x16, #0xf400]" },
        // mov x16, #0x401; movk x16, #0x1, lsl #16; str q0, [sp, x16]
        { { 0xD2808030u, 0xF2A00030u, 0x3CB06BE0u, KILL, RET },
          1, "-> add x16, sp, #0xff1 ; str q0, [x16, #0xf410]" },
        // Negative: 0x11801 is past 0xfff and the 0xfff0 it reaches.
        // mov x16, #0x1801; movk x16, #0x1, lsl #16; ldr q0, [x2, x16]
        { { 0xD2830030u, 0xF2A00030u, 0x3CF06840u, KILL, RET },
          0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_mov_reg_offset_plain_split", i, name,
                        cases[i].words, 5, cases[i].expect,
                        cases[i].detail);
    }
}

// check_mov_reg_offset_shared: a chain kept for several register-
// offset accesses off one base.
static void test_mov_reg_offset_shared(void)
{
    static const struct test_mov_reg_offset_shared_case {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } t0_cases[] = {
        // A far field read, changed and written back.
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; add x8, x8, #1; str x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0x91000508u, 0xF8296808u, 0xD29A3DA9u, 0xD65F03C0u },
          7, 1, "-> add x9, x0, #0x7a, lsl #12 ; 2 accesses through x9" },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; ldr x10, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF869680Au, 0xD29A3DA9u, 0xD65F03C0u },
          6, 1, "-> add x9, x0, #0x7a, lsl #12 ; 2 accesses through x9" },
        // The last load writes the register: emitted at once. One into
        // the base reads it first.
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; ldr x9, [x0, x9]; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF8696809u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x7a, lsl #12 ; 2 accesses through x9" },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; ldr x0, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF8696800u, 0xD29A3DA9u, 0xD65F03C0u },
          6, 1, "-> add x9, x0, #0x7a, lsl #12 ; 2 accesses through x9" },
        // Accesses of other sizes, an FP one, and three of them.
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; ldrb w10, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0x3869680Au, 0xD29A3DA9u, 0xD65F03C0u },
          6, 1, "-> add x9, x0, #0x7a, lsl #12 ; 2 accesses through x9" },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; str d0, [x0, x9]; ldr x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xFC296800u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          6, 1, "-> add x9, x0, #0x7a, lsl #12 ; 2 accesses through x9" },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; ldr x10, [x0, x9]; str x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF869680Au, 0xF8296808u, 0xD29A3DA9u, 0xD65F03C0u },
          7, 1, "-> add x9, x0, #0x7a, lsl #12 ; 3 accesses through x9" },
        // The SUB arm.
        // movn x9, #0x7; movk x9, #0xfffe, lsl #16; ldr x8, [x0, x9]; str x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x928000E9u, 0xF2BFFFC9u, 0xF8696808u, 0xF8296808u, 0xD29A3DA9u, 0xD65F03C0u },
          6, 1, "-> sub x9, x0, #0x11, lsl #12 ; 2 accesses through x9" },
        // Negatives: another base; the base written between, by an
        // instruction and by a load; the register read afterwards, and
        // stored; an offset the second access cannot take; a branch
        // between.
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; ldr x10, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF869682Au, 0xD29A3DA9u, 0xD65F03C0u },
          6, 0, NULL },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; add x0, x0, #8; str x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0x91002000u, 0xF8296808u, 0xD29A3DA9u, 0xD65F03C0u },
          7, 0, NULL },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; ldr x0, [x0, x9]; str x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF8696800u, 0xF8296808u, 0xD29A3DA9u, 0xD65F03C0u },
          7, 0, NULL },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; str x8, [x0, x9]; str x9, [x0]; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF8296808u, 0xF9000009u, 0xD65F03C0u },
          6, 0, NULL },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; str x9, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xF8296809u, 0xD29A3DA9u, 0xD65F03C0u },
          6, 0, NULL },
        // movz w9, #0xa3e9; movk w9, #0x7, lsl #16; ldrb w8, [x0, x9]; ldr x10, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D29u, 0x72A000E9u, 0x38696808u, 0xF869680Au, 0xD29A3DA9u, 0xD65F03C0u },
          6, 0, NULL },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; cbz x8, .+8; str x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xB4000048u, 0xF8296808u, 0xD29A3DA9u, 0xD65F03C0u },
          7, 0, NULL },
    }, t1_cases[] = {
        // One access is the split's own finding, as before.
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
    };
    static const struct {
        const char *name;
        const struct test_mov_reg_offset_shared_case *cases;
        size_t n;
    } tables[] = {
        { "MOV chain + register-offset accesses foldable to one ADD/SUB + immediate offsets",
          t0_cases, sizeof(t0_cases) / sizeof(t0_cases[0]) },
        { "MOV chain + register-offset accesses foldable to one ADD/SUB + immediate offsets",
          t1_cases, sizeof(t1_cases) / sizeof(t1_cases[0]) },
    };
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
        for (size_t i = 0; i < tables[t].n; i++) {
            const struct test_mov_reg_offset_shared_case *c = &tables[t].cases[i];
            check_word_case("test_mov_reg_offset_shared", i, tables[t].name, c->words, c->n,
                            c->expect, c->detail);
        }
    }
}

// check_mov_reg_offset_split's positive arm rounding up: a low part
// the access size does not divide, within 256 below the next multiple
// of 4096.
static void test_mov_reg_offset_split_up(void)
{
    static const struct test_mov_reg_offset_split_up_case {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } t0_cases[] = {
        // movz w9, #0xffd; movk w9, #0x1, lsl #16; ldr x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x5281FFA9u, 0x72A00029u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x11, lsl #12 ; ldur x8, [x9, #-0x3]" },
        // movz w9, #0xaf01; movk w9, #0x7, lsl #16; ldrh w8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x5295E029u, 0x72A000E9u, 0x78696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x7b, lsl #12 ; ldurh w8, [x9, #-0xff]" },
        // movz w9, #0xff8; movk w9, #0x1, lsl #16; str q0, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x5281FF09u, 0x72A00029u, 0x3CA96800u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x11, lsl #12 ; stur q0, [x9, #-0x8]" },
        // Rounding down still comes first.
        // movz w9, #0xff8; movk w9, #0x1, lsl #16; ldr x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x5281FF09u, 0x72A00029u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x10, lsl #12 ; ldr x8, [x9, #0xff8]" },
        // Negatives: 257 below the next multiple; the largest ADD
        // already.
        // movz w9, #0xeff; movk w9, #0x1, lsl #16; ldr x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x5281DFE9u, 0x72A00029u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
        // movz w9, #0xfffd; movk w9, #0xff, lsl #16; ldr x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x529FFFA9u, 0x72A01FE9u, 0xF8696808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
    };
    static const struct {
        const char *name;
        const struct test_mov_reg_offset_split_up_case *cases;
        size_t n;
    } tables[] = {
        { "MOV chain + register-offset LDR/STR foldable to ADD + immediate offset",
          t0_cases, sizeof(t0_cases) / sizeof(t0_cases[0]) },
    };
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
        for (size_t i = 0; i < tables[t].n; i++) {
            const struct test_mov_reg_offset_split_up_case *c = &tables[t].cases[i];
            check_word_case("test_mov_reg_offset_split_up", i, tables[t].name, c->words, c->n,
                            c->expect, c->detail);
        }
    }
}

// The MOV-chain register-offset folds under the extending index
// options: UXTW and SXTW read the constant's low word, SXTX all of it.
static void test_mov_reg_offset_ext(void)
{
    static const struct test_mov_reg_offset_ext_case {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } t0_cases[] = {
        // mov x9, #0x100; ldr x0, [x1, w9, uxtw]; mov x9, #0xd1ed; ret
        { { 0xD2802009u, 0xF8694820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr x0, [x1, #0x100]" },
        // mov w9, #8; ldr x0, [x1, w9, sxtw #3]; mov x9, #0xd1ed; ret
        { { 0x52800109u, 0xF869D820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr x0, [x1, #0x40]" },
        // mov x9, #8; str w0, [x1, x9, sxtx]; mov x9, #0xd1ed; ret
        { { 0xD2800109u, 0xB829E820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> str w0, [x1, #0x8]" },
        // A word of -8: SXTW reads it negative, UXTW as 4 GB less 8.
        // mov w9, #-8; ldr x0, [x1, w9, sxtw]; mov x9, #0xd1ed; ret
        { { 0x128000E9u, 0xF869C820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldur x0, [x1, #-0x8]" },
        // mov w9, #-8; ldr x0, [x1, w9, uxtw]; mov x9, #0xd1ed; ret
        { { 0x128000E9u, 0xF8694820u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 0, NULL },
        // Bits above the word do not count: UXTW of 0x100000010 is 16.
        // movz x9, #0x10; movk x9, #1, lsl #32; ldr x0, [x1, w9, uxtw]; mov x9, #0xd1ed; ret
        { { 0xD2800209u, 0xF2C00029u, 0xF8694820u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> ldr x0, [x1, #0x10]" },
        // movz x9, #0x10; movk x9, #1, lsl #32; ldr x0, [x1, x9]; mov x9, #0xd1ed; ret
        { { 0xD2800209u, 0xF2C00029u, 0xF8696820u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
    }, t1_cases[] = {
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, w9, uxtw]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8694808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x7a, lsl #12 ; ldr x8, [x9, #0x3e8]" },
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr d0, [x0, w9, sxtw]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xFC69C800u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x7a, lsl #12 ; ldr d0, [x9, #0x3e8]" },
        // movz w9, #0x100; movk w9, #0x1, lsl #16; ldr x8, [x0, w9, uxtw #3]; mov x9, #0xd1ed; ret
        { { 0x52802009u, 0x72A00029u, 0xF8695808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> add x9, x0, #0x80, lsl #12 ; ldr x8, [x9, #0x800]" },
    }, t2_cases[] = {
        // A W chain is negative only under SXTW.
        // movn w9, #0x7; movk w9, #0xfffe, lsl #16; ldr x8, [x0, w9, sxtw]; mov x9, #0xd1ed; ret
        { { 0x128000E9u, 0x72BFFFC9u, 0xF869C808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 1, "-> sub x9, x0, #0x11, lsl #12 ; ldr x8, [x9, #0xff8]" },
        // movn w9, #0x7; movk w9, #0xfffe, lsl #16; ldr x8, [x0, w9, uxtw]; mov x9, #0xd1ed; ret
        { { 0x128000E9u, 0x72BFFFC9u, 0xF8694808u, 0xD29A3DA9u, 0xD65F03C0u },
          5, 0, NULL },
    }, t3_cases[] = {
        // movz w9, #0xa3e8; movk w9, #0x7, lsl #16; ldr x8, [x0, w9, uxtw]; str x8, [x0, x9]; mov x9, #0xd1ed; ret
        { { 0x52947D09u, 0x72A000E9u, 0xF8694808u, 0xF8296808u, 0xD29A3DA9u, 0xD65F03C0u },
          6, 1, "-> add x9, x0, #0x7a, lsl #12 ; 2 accesses through x9" },
        // The second access reads the word another way: another address.
        // movn w9, #0x7; movk w9, #0xfffe, lsl #16; ldr x8, [x0, w9, sxtw]; str x8, [x0, w9, uxtw]; mov x9, #0xd1ed; ret
        { { 0x128000E9u, 0x72BFFFC9u, 0xF869C808u, 0xF8294808u, 0xD29A3DA9u, 0xD65F03C0u },
          6, 0, NULL },
    };
    static const struct {
        const char *name;
        const struct test_mov_reg_offset_ext_case *cases;
        size_t n;
    } tables[] = {
        { "MOV + register-offset LDR/STR foldable to immediate offset",
          t0_cases, sizeof(t0_cases) / sizeof(t0_cases[0]) },
        { "MOV chain + register-offset LDR/STR foldable to ADD + immediate offset",
          t1_cases, sizeof(t1_cases) / sizeof(t1_cases[0]) },
        { "MOV chain + register-offset LDR/STR foldable to SUB + immediate offset",
          t2_cases, sizeof(t2_cases) / sizeof(t2_cases[0]) },
        { "MOV chain + register-offset accesses foldable to one ADD/SUB + immediate offsets",
          t3_cases, sizeof(t3_cases) / sizeof(t3_cases[0]) },
    };
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
        for (size_t i = 0; i < tables[t].n; i++) {
            const struct test_mov_reg_offset_ext_case *c = &tables[t].cases[i];
            check_word_case("test_mov_reg_offset_ext", i, tables[t].name, c->words, c->n,
                            c->expect, c->detail);
        }
    }
}

// check_ldr_cvtf_fold beyond the unsigned-offset load: the unscaled
// spelling and the register offsets.
static void test_ldr_cvtf_fold_modes(void)
{
    static const struct test_ldr_cvtf_fold_modes_case {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } t0_cases[] = {
        // The unscaled spelling keeps its mnemonic and offset.
        // ldur w9, [x1, #-4]; scvtf s0, w9; mov x9, #0xd1ed; ret
        { { 0xB85FC029u, 0x1E220120u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldur s0, [x1, #-0x4] ; scvtf s0, s0" },
        // ldur x9, [sp, #3]; ucvtf d1, x9; mov x9, #0xd1ed; ret
        { { 0xF84033E9u, 0x9E630121u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldur d1, [sp, #0x3] ; ucvtf d1, d1" },
        // A register offset, plain, scaled and extended; the load into
        // its own index.
        // ldr x9, [x1, x2]; ucvtf d3, x9; mov x9, #0xd1ed; ret
        { { 0xF8626829u, 0x9E630123u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr d3, [x1, x2] ; ucvtf d3, d3" },
        // ldr w9, [x1, x2, lsl #2]; scvtf s0, w9; mov x9, #0xd1ed; ret
        { { 0xB8627829u, 0x1E220120u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr s0, [x1, x2, lsl #2] ; scvtf s0, s0" },
        // ldr x9, [sp, w2, sxtw #3]; scvtf d0, x9; mov x9, #0xd1ed; ret
        { { 0xF862DBE9u, 0x9E620120u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr d0, [sp, w2, sxtw #3] ; scvtf d0, d0" },
        // ldr x9, [x1, x9]; scvtf d0, x9; mov x9, #0xd1ed; ret
        { { 0xF8696829u, 0x9E620120u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 1, "-> ldr d0, [x1, x9] ; scvtf d0, d0" },
        // Negatives: the widths differ; the register read afterwards; a
        // writeback load; a sign-extending load.
        // ldr w9, [x1, x2]; scvtf d0, w9; mov x9, #0xd1ed; ret
        { { 0xB8626829u, 0x1E620120u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 0, NULL },
        // ldr x9, [x1, x2]; scvtf d0, x9; str x9, [x1]; ret
        { { 0xF8626829u, 0x9E620120u, 0xF9000029u, 0xD65F03C0u },
          4, 0, NULL },
        // ldr x9, [x1, #8]!; scvtf d0, x9; mov x9, #0xd1ed; ret
        { { 0xF8408C29u, 0x9E620120u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 0, NULL },
        // ldrsw x9, [x1, x2]; scvtf d0, x9; mov x9, #0xd1ed; ret
        { { 0xB8A26829u, 0x9E620120u, 0xD29A3DA9u, 0xD65F03C0u },
          4, 0, NULL },
    };
    static const struct {
        const char *name;
        const struct test_ldr_cvtf_fold_modes_case *cases;
        size_t n;
    } tables[] = {
        { "load + SCVTF/UCVTF via GPR foldable to FP load + convert",
          t0_cases, sizeof(t0_cases) / sizeof(t0_cases[0]) },
    };
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
        for (size_t i = 0; i < tables[t].n; i++) {
            const struct test_ldr_cvtf_fold_modes_case *c = &tables[t].cases[i];
            check_word_case("test_ldr_cvtf_fold_modes", i, tables[t].name, c->words, c->n,
                            c->expect, c->detail);
        }
    }
}

// check_ldr_sext_fold beyond the unsigned-offset load: the unscaled
// spelling and the register offsets.
static void test_ldr_sext_fold_modes(void)
{
    static const struct test_ldr_sext_fold_modes_case {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } t0_cases[] = {
        // The unscaled spelling keeps its offset and takes the unscaled
        // mnemonic.
        // ldur w9, [x1, #-4]; sxtw x9, w9; ret
        { { 0xB85FC029u, 0x93407D29u, 0xD65F03C0u },
          3, 1, "-> ldursw x9, [x1, #-0x4]" },
        // ldurh w9, [sp, #3]; sxth w9, w9; ret
        { { 0x784033E9u, 0x13003D29u, 0xD65F03C0u },
          3, 1, "-> ldursh w9, [sp, #0x3]" },
        // ldurb w9, [x1, #-1]; sxtb x9, w9; ret
        { { 0x385FF029u, 0x93401D29u, 0xD65F03C0u },
          3, 1, "-> ldursb x9, [x1, #-0x1]" },
        // A register offset, plain, scaled and extended; the load into
        // its own index.
        // ldr w9, [x1, x2]; sxtw x9, w9; ret
        { { 0xB8626829u, 0x93407D29u, 0xD65F03C0u },
          3, 1, "-> ldrsw x9, [x1, x2]" },
        // ldrh w9, [x1, x2, lsl #1]; sxth x9, w9; ret
        { { 0x78627829u, 0x93403D29u, 0xD65F03C0u },
          3, 1, "-> ldrsh x9, [x1, x2, lsl #1]" },
        // ldrb w9, [sp, w2, sxtw]; sxtb w9, w9; ret
        { { 0x3862CBE9u, 0x13001D29u, 0xD65F03C0u },
          3, 1, "-> ldrsb w9, [sp, w2, sxtw]" },
        // ldr w9, [x1, x9, lsl #2]; sxtw x9, w9; ret
        { { 0xB8697829u, 0x93407D29u, 0xD65F03C0u },
          3, 1, "-> ldrsw x9, [x1, x9, lsl #2]" },
        // A W-form sign-extending load re-extended to X.
        // ldursh w9, [x1, #-2]; sxth x9, w9; ret
        { { 0x78DFE029u, 0x93403D29u, 0xD65F03C0u },
          3, 1, "-> ldursh x9, [x1, #-0x2]" },
        // ldrsb w9, [x1, x2]; sxtw x9, w9; ret
        { { 0x38E26829u, 0x93407D29u, 0xD65F03C0u },
          3, 1, "-> ldrsb x9, [x1, x2]" },
        // Negatives: the extend is narrower than the load; another
        // destination; a writeback load; a doubleword load.
        // ldr w9, [x1, x2]; sxth x9, w9; ret
        { { 0xB8626829u, 0x93403D29u, 0xD65F03C0u },
          3, 0, NULL },
        // ldr w9, [x1, x2]; sxtw x10, w9; ret
        { { 0xB8626829u, 0x93407D2Au, 0xD65F03C0u },
          3, 0, NULL },
        // ldr w9, [x1], #4; sxtw x9, w9; ret
        { { 0xB8404429u, 0x93407D29u, 0xD65F03C0u },
          3, 0, NULL },
        // ldr x9, [x1, x2]; sxtw x9, w9; ret
        { { 0xF8626829u, 0x93407D29u, 0xD65F03C0u },
          3, 0, NULL },
    };
    static const struct {
        const char *name;
        const struct test_ldr_sext_fold_modes_case *cases;
        size_t n;
    } tables[] = {
        { "load + sign-extend foldable to LDRSB/LDRSH/LDRSW",
          t0_cases, sizeof(t0_cases) / sizeof(t0_cases[0]) },
    };
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
        for (size_t i = 0; i < tables[t].n; i++) {
            const struct test_ldr_sext_fold_modes_case *c = &tables[t].cases[i];
            check_word_case("test_ldr_sext_fold_modes", i, tables[t].name, c->words, c->n,
                            c->expect, c->detail);
        }
    }
}

// The dead-MOV deferral across direct branches: the register must be
// dead at the target (reg_dead_at_target) and, for a conditional
// branch, on the fall-through too. The two-ADD fold stands in for
// every fold on the deferral; the last case is the B.VS deferral.
static void test_dead_mov_across_branch(void)
{
    const char *two_add = "MOV + ADD/SUB foldable to two immediate ADD/SUBs";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    static const struct {
        uint32_t words[10];
        unsigned n;
        const char *name;
        int expect;
    } cases[] = {
        // movz w10, #0x88 ; movk w10, #1, lsl #16 ; add x9, x9, x10 ;
        // b 1f ; ret ; 1: mov w10, #5 ; ret
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0x14000002u, 0xD65F03C0u,
            0x528000AAu, 0xD65F03C0u }, 7, NULL, 1 },
        // cbz x0, 1f with kills on both edges.
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0xB4000060u, 0x5280002Au,
            0xD65F03C0u, 0x5280004Au, 0xD65F03C0u }, 8, NULL, 1 },
        // cmp ; b.eq 1f with kills on both edges.
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0xF1000C1Fu, 0x54000060u,
            0x5280002Au, 0xD65F03C0u, 0x5280004Au, 0xD65F03C0u }, 9, NULL, 1 },
        // A chain of two B's to the kill.
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0x14000002u, 0xD65F03C0u,
            0x14000002u, 0xD65F03C0u, 0x528000AAu, 0xD65F03C0u }, 9, NULL, 1 },
        // Negatives: the target reads it; a CBZ of the register itself;
        // the fall-through reads it; the target returns (no PCS
        // assumption); a call.
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0x14000002u, 0xD65F03C0u,
            0x8B0A0021u, 0xD65F03C0u }, 7, NULL, 0 },
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0xB400006Au, 0x5280002Au,
            0xD65F03C0u, 0x5280004Au, 0xD65F03C0u }, 8, NULL, 0 },
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0xB4000060u, 0x8B0A0021u,
            0xD65F03C0u, 0x5280004Au, 0xD65F03C0u }, 8, NULL, 0 },
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0x14000002u, 0x5280002Au,
            0xD65F03C0u }, 6, NULL, 0 },
        { { 0x5280110Au, 0x72A0002Au, 0x8B0A0129u, 0x94000002u, 0x5280002Au,
            0xD65F03C0u }, 6, NULL, 0 },
        // B.VS: cmp x2, x0 ; b.eq 1f ; b 2f ; 1: adds x0, x1, x2 ; ret ;
        // 2: mov x0, #1 ; adds ; ret -- the B is followed to both
        // proofs, and the B.EQ's target proves them too (a RET there
        // would return the constant the rewrite never makes).
        { { 0xD2F00000u, 0xEB00005Fu, 0x54000040u, 0x14000003u, 0xAB020020u,
            0xD65F03C0u, 0xD2800020u, 0x2B050083u, 0xD65F03C0u }, 9, kBvs,
          1 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        detail[0] = '\0';
        const char *name = cases[i].name != NULL ? cases[i].name : two_add;
        int got = run_lvn_words(cases[i].words, cases[i].n, name, detail,
                                sizeof(detail));
        if (got != cases[i].expect) {
            fprintf(stderr, "dead_mov_across_branch case %zu: %d findings, "
                    "detail \"%s\"\n", i, got, detail);
            assert(0);
        }
    }
}

// check_mov_logic_known_bits over instruction words with the buffer
// set: the constant register is killed by a MOVZ where the operation
// does not overwrite it.
static void test_mov_logic_known_bits(void)
{
    const char *name =
        "MOV + AND/TST that known bits make a bitmask immediate";
    static const struct {
        uint32_t words[8];
        unsigned n;
        int expect;
        const char *detail;
    } cases[] = {
        // and w8, w8, #7 ; mov w9, #5 ; and w9, w8, w9 ; ret
        { { 0x12000908u, 0x528000A9u, 0x0A090109u, 0xD65F03C0u }, 4, 1,
          "-> and w9, w8, #0xfffffffd; w8 has no bits outside 0x7 (known "
          "0x8 bytes back)" },
        // The commuted operands, out of place: and w10, w9, w8, then
        // mov w9, #0xd1ed kills the constant.
        { { 0x12000908u, 0x528000A9u, 0x0A08012Au, 0x529A3DA9u,
            0xD65F03C0u }, 5, 1,
          "-> and w10, w8, #0xfffffffd; w8 has no bits outside 0x7 (known "
          "0x8 bytes back)" },
        // tst w8, w9 ; cset w9, ne (the constant register dies) ; ret
        { { 0x12000908u, 0x528000A9u, 0x6A09011Fu, 0x1A9F07E9u,
            0xD65F03C0u }, 5, 1,
          "-> tst w8, #0xfffffffd; w8 has no bits outside 0x7 (known 0x8 "
          "bytes back)" },
        // X form: and x8, x8, #0x3f ; mov x9, #0x23 ; and x9, x8, x9
        { { 0x92401508u, 0xD2800469u, 0x8A090109u, 0xD65F03C0u }, 4, 1,
          "-> and x9, x8, #0xffffffffffffffe3; x8 has no bits outside "
          "0x3f (known 0x8 bytes back)" },
        // BIC: ~5 = 0xfffffffa is not a bitmask, but on three bits only
        // bit 1 survives, and the nearest immediate is #0x2.
        { { 0x12000908u, 0x528000A9u, 0x0A290109u, 0xD65F03C0u }, 4, 1,
          "-> and w9, w8, #0x2; w8 has no bits outside 0x7 (known 0x8 "
          "bytes back)" },
        // The bound from a compare's fall-through: cmp w8, #8 ; b.hs
        { { 0x7100211Fu, 0x54000062u, 0x528000A9u, 0x0A090109u,
            0xD65F03C0u }, 5, 1,
          "-> and w9, w8, #0xfffffffd; w8 has no bits outside 0x7 (known "
          "0x8 bytes back)" },
        // A chain: mov x9, #0x23 ; movk x9, #1, lsl #32 on a 6-bit x8:
        // the top half is free, so #0xffffffffffffffe3 again.
        { { 0x92401508u, 0xD2800469u, 0xF2C00029u, 0x8A090109u,
            0xD65F03C0u }, 5, 1,
          "-> and x9, x8, #0xffffffffffffffe3; x8 has no bits outside "
          "0x3f (known 0xc bytes back)" },
        // Negatives: a byte leaves two gaps (bits 1 and 3..7), so no
        // run matches; nothing known; ORR has no free bits; a bitmask
        // constant is check_mov_logic_imm_fold's; a known value is
        // check_const_fold's; a side entry onto the operation.
        { { 0x39400008u, 0x528000A9u, 0x0A090109u, 0xD65F03C0u }, 4, 0,
          NULL },
        { { 0x528000A9u, 0x0A090109u, 0xD65F03C0u }, 3, 0, NULL },
        { { 0x12000908u, 0x528000A9u, 0x2A090109u, 0xD65F03C0u }, 4, 0,
          NULL },
        { { 0x12000908u, 0x528000E9u, 0x0A090109u, 0xD65F03C0u }, 4, 0,
          NULL },
        { { 0x52800028u, 0x528000A9u, 0x0A090109u, 0xD65F03C0u }, 4, 0,
          NULL },
        // and w8, w8, #7 ; mov w9, #5 ; 1: and w9, w8, w9 ; cbz x0, 1b
        { { 0x12000908u, 0x528000A9u, 0x0A090109u, 0xB4FFFFE0u,
            0xD65F03C0u }, 5, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("mov_logic_known_bits", i, name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_mov_logic_imm_fold(void)
{
    uint8_t code[16];

    // Positives use run_x0_dead: the fold deletes the MOV, so emission is
    // deferred until the constant register (x0) is proven dead; the
    // helper appends a movz x0, #1 overwrite. (The TST alias has Rd = 31,
    // so it defers too and likewise needs the overwrite.)

    // AND: movz x0, #0xff ; and x3, x2, x0  -> and x3, x2, #0xff.
    movz_x(&code[0], 0, 0xFF, 0);
    and_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Commutativity (Rn from MOV).
    movz_x(&code[0], 0, 0xFF, 0);
    and_x(&code[4], 3, 0, 2);
    assert(run_x0_dead(code, 8) == 1);

    // W form.
    movz_w(&code[0], 0, 0xFF);
    and_w(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // ORR.
    movz_x(&code[0], 0, 0xFF, 0);
    orr_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // EOR.
    movz_x(&code[0], 0, 0xFF, 0);
    eor_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // ANDS.
    movz_x(&code[0], 0, 0xFF, 0);
    ands_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // TST alias (ANDS with Rd = XZR).
    movz_x(&code[0], 0, 0xFF, 0);
    ands_x(&code[4], 31, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // 16-bit bitmask: movz x0, #0xffff ; and x3, x2, x0.
    movz_x(&code[0], 0, 0xFFFF, 0);
    and_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Two-MOV chain producing 0xffff0000ffff0000 (esize=32 bitmask).
    // 0xFFFF0000 in 64-bit also has a bitmask encoding (rotated run).
    // First check via a single MOVZ at shift 16 giving 0xFFFF0000.
    movz_x(&code[0], 0, 0xFFFF, 1);
    and_x(&code[4], 3, 2, 0);
    // This is a single MOVZ + AND -- 1 finding from our check;
    // check_movz_movk_bitmask requires chain >= 2 so it doesn't fire.
    assert(run_x0_dead(code, 8) == 1);

    // Negative: C = 5 (binary 101) is not a bitmask immediate
    // (non-contiguous bits, no replicated-run encoding).
    movz_x(&code[0], 0, 5, 0);
    and_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // C = 0 is not a bitmask immediate so check_mov_logic_imm_fold
    // skips, but check_mov_zero_to_xzr fires on it (suggesting "use
    // XZR for the second AND operand"), so the overall count is 1 --
    // once X0 is dead after the consumer. (The known-bits fold also
    // sees that AND with zero is zero; not counted here.)
    movz_x(&code[0], 0, 0, 0);
    and_x(&code[4], 3, 2, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_x0_dead(code, 8) == 1););

    // BIC (N = 1) folds via the complemented immediate:
    // movz x0, #0xff ; bic x3, x2, x0 -> and x3, x2, #0xffffffffffffff00.
    movz_x(&code[0], 0, 0xFF, 0);
    bic_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // ORN -> ORR #~C.
    movz_x(&code[0], 0, 0xFF, 0);
    orn_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // EON (W form) -> EOR #~C (= #0xfffffffe).
    movz_w(&code[0], 0, 1);
    eon_w(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // EON (X form).
    movz_x(&code[0], 0, 1, 0);
    eon_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // BICS -> ANDS #~C. NZCV is identical: A64 logical S-ops set N/Z
    // from the result and C = V = 0, in both register and immediate
    // forms.
    movz_w(&code[0], 0, 1);
    bics_w(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // BICS with Rd = ZR: the TST-of-complement alias.
    movz_x(&code[0], 0, 1, 0);
    bics_x(&code[4], 31, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Negative: ~C is not a bitmask immediate. C = 0xfffffffa (via
    // MOVN #5) complements to 5 = 0b101, non-contiguous.
    movn_w(&code[0], 0, 5);
    bic_w(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: the constant must be the inverted operand (Rm).
    // BIC x3, x0, x2 computes C & ~x2, which has no immediate form.
    movz_x(&code[0], 0, 0xFF, 0);
    bic_x(&code[4], 3, 0, 2);
    assert(run_helper_check(code, 8) == 0);

    // Negative: non-BICS write to ZR is dead code.
    movz_x(&code[0], 0, 0xFF, 0);
    bic_x(&code[4], 31, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Surviving operand == MOV destination (AND x3, x0, x0): the
    // immediate rewrite would still read the constant register, so
    // the chain could never be deleted -- the fold stays silent for
    // both families. The self-op identity check still flags the
    // consumer on its own, hence 1 finding rather than 2.
    movz_x(&code[0], 0, 0xFF, 0);
    and_x(&code[4], 3, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    movz_x(&code[0], 0, 0xFF, 0);
    bic_x(&code[4], 3, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // Negative: width mismatch.
    movz_w(&code[0], 0, 0xFF);
    and_x(&code[4], 3, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: MOV does not feed the AND.
    movz_x(&code[0], 0, 0xFF, 0);
    and_x(&code[4], 3, 2, 1);
    assert(run_helper_check(code, 8) == 0);

    // Negative: intervening instruction closes the chain.
    movz_x(&code[0], 0, 0xFF, 0);
    add_x(&code[4], 5, 5, 6);
    and_x(&code[8], 3, 2, 0);
    assert(run_helper_check(code, 12) == 0);

    // Negative: non-ANDS write to ZR (dead code).
    movz_x(&code[0], 0, 0xFF, 0);
    and_x(&code[4], 31, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Negative: shifted AND (imm6 != 0).
    movz_x(&code[0], 0, 0xFF, 0);
    uint32_t op_and_lsl2 = 0x8A000000u
        | (0u << 16) | (2u << 10) | (2u << 5) | 3u;
    code[4] = op_and_lsl2 & 0xff;
    code[5] = (op_and_lsl2 >> 8) & 0xff;
    code[6] = (op_and_lsl2 >> 16) & 0xff;
    code[7] = (op_and_lsl2 >> 24) & 0xff;
    assert(run_helper_check(code, 8) == 0);
}

// A logical shifted-register op (LSL #0): sf | opc | 01010 | 00 | N | Rm
// | 000000 | Rn | Rd.
static void logic_reg(uint8_t out[4], unsigned sf, unsigned opc, unsigned n,
                      unsigned rd, unsigned rn, unsigned rm)
{
    write_le32(out, (sf << 31) | (opc << 29) | 0x0A000000u | (n << 21)
               | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// Run a check_mov_logic_imm_fold split fragment of `len` bytes, with x0
// overwritten after it when `kill` (the fold deletes the chain, so it
// waits for that proof), then a RET; the count and first detail of
// findings named `name`.
static int run_logic_split(uint8_t *code, size_t len, bool kill,
                           const char *name, char *detail)
{
    if (kill) {
        movz_x(&code[len], 0, KILL_IMM, 0);
        len += 4;
    }
    write_le32(&code[len], 0xD65F03C0u);
    detail[0] = '\0';
    return run_named_buffer_check(code, len + 4, name, detail,
                                  ARMLINT_FINDING_DETAIL_LEN);
}

// The constant no one immediate encodes, split as LLVM's
// AArch64MIPeepholeOpt splits it: an AND/ANDS/TST's into two masks
// whose intersection it is, an ORR's or EOR's into two disjoint runs.
static void test_mov_logic_imm_split(void)
{
    static const char *const k_direct =
        "MOV + AND/ORR/EOR foldable to two logical immediates";
    static const char *const k_inverted =
        "MOV + BIC/ORN/EON foldable to two logical immediates";
    uint8_t code[32];
    char d[ARMLINT_FINDING_DETAIL_LEN];

    // JavaScriptCore's TST of 0x40010, which writes no register: the
    // first mask goes to the constant's own register.
    movz_w(&code[0], 0, 0x10);
    movk_w(&code[4], 0, 0x4, 1);
    logic_reg(&code[8], 0, 3, 0, 31, 2, 0);             // tst w2, w0
    assert(run_logic_split(code, 12, true, k_direct, d) == 1);
    assert(strcmp(d, "-> and w0, w2, #0x7fff0 ; tst w0, #0xfffc001f") == 0);

    // AND and ANDS of 0x0000010000000001: the run from bit 0 to bit 40,
    // and the constant with every bit outside it set.
    movz_x(&code[0], 0, 0x1, 0);
    movk_x(&code[4], 0, 0x100, 2);
    logic_reg(&code[8], 1, 0, 0, 3, 2, 0);              // and x3, x2, x0
    assert(run_logic_split(code, 12, true, k_direct, d) == 1);
    assert(strcmp(d, "-> and x3, x2, #0x1ffffffffff ; "
                     "and x3, x3, #0xffffff0000000001") == 0);
    logic_reg(&code[8], 1, 3, 0, 3, 2, 0);              // ands x3, x2, x0
    assert(run_logic_split(code, 12, true, k_direct, d) == 1);
    assert(strcmp(d, "-> and x3, x2, #0x1ffffffffff ; "
                     "ands x3, x3, #0xffffff0000000001") == 0);

    // ORR and EOR of 0xfffe800000000000, Firefox's: the lowest run, and
    // the rest.
    movz_x(&code[0], 0, 0x8000, 2);
    movk_x(&code[4], 0, 0xfffe, 3);
    logic_reg(&code[8], 1, 1, 0, 3, 2, 0);              // orr x3, x2, x0
    assert(run_logic_split(code, 12, true, k_direct, d) == 1);
    assert(strcmp(d, "-> orr x3, x2, #0x800000000000 ; "
                     "orr x3, x3, #0xfffe000000000000") == 0);
    logic_reg(&code[8], 1, 2, 0, 3, 2, 0);              // eor x3, x2, x0
    assert(run_logic_split(code, 12, true, k_direct, d) == 1);
    assert(strcmp(d, "-> eor x3, x2, #0x800000000000 ; "
                     "eor x3, x3, #0xfffe000000000000") == 0);

    // BIC of 0xfffffefffffffffe is an AND of its complement, split the
    // same way.
    movn_x(&code[0], 0, 0x1, 0);
    movk_x(&code[4], 0, 0xfeff, 2);
    logic_reg(&code[8], 1, 0, 1, 3, 2, 0);              // bic x3, x2, x0
    assert(run_logic_split(code, 12, true, k_inverted, d) == 1);
    assert(strcmp(d, "-> and x3, x2, #0x1ffffffffff ; "
                     "and x3, x3, #0xffffff0000000001") == 0);

    // Not reported: the constant read again; a constant one instruction
    // builds, padded to two; one that does not split
    // (0x12345678); and one known bits make a single mask of, which is
    // check_mov_logic_known_bits' one-instruction rewrite.
    movz_x(&code[0], 0, 0x1, 0);
    movk_x(&code[4], 0, 0x100, 2);
    logic_reg(&code[8], 1, 0, 0, 3, 2, 0);              // and x3, x2, x0
    write_le32(&code[12], 0x8B0000C5u);                 // add x5, x6, x0
    assert(run_logic_split(code, 16, false, k_direct, d) == 0);
    movz_w(&code[0], 0, 0x5);
    movk_w(&code[4], 0, 0x0, 1);
    logic_reg(&code[8], 0, 0, 0, 3, 2, 0);              // and w3, w2, w0
    assert(run_logic_split(code, 12, true, k_direct, d) == 0);
    movz_w(&code[0], 0, 0x5678);
    movk_w(&code[4], 0, 0x1234, 1);
    assert(run_logic_split(code, 12, true, k_direct, d) == 0);
    and_w_ff(&code[0], 2, 2);                           // and w2, w2, #0xff
    movz_w(&code[4], 0, 0x10);
    movk_w(&code[8], 0, 0x4, 1);
    logic_reg(&code[12], 0, 3, 0, 31, 2, 0);            // tst w2, w0
    assert(run_logic_split(code, 16, true, k_direct, d) == 0);
    assert(run_logic_split(code, 16, true,
        "MOV + AND/TST that known bits make a bitmask immediate", d) == 1);
}

// Encode STR Xt, [Xn, #imm] (X-form, unsigned offset, imm in 8-byte
// units). Base 0xF9000000.
static void str_x_uimm(uint8_t out[4], unsigned rt, unsigned rn, unsigned imm)
{
    uint32_t op = 0xF9000000u
        | ((imm & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode STRB Wt, [Xn, #imm] (byte store). Base 0x39000000.
static void strb_w_uimm(uint8_t out[4], unsigned rt, unsigned rn,
                        unsigned imm)
{
    uint32_t op = 0x39000000u
        | ((imm & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode STRH Wt, [Xn, #imm] (halfword store). Base 0x79000000.
static void strh_w_uimm(uint8_t out[4], unsigned rt, unsigned rn,
                        unsigned imm)
{
    uint32_t op = 0x79000000u
        | ((imm & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode LDR Xt, [Xn, #imm] (X-form load, unsigned offset). For
// negative-test: LDR should NOT fire because the consumer family is
// loads, not stores. Base 0xF9400000.
static void ldr_x_uimm_for_test(uint8_t out[4], unsigned rt, unsigned rn,
                                unsigned imm)
{
    uint32_t op = 0xF9400000u
        | ((imm & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Pointer authentication, data-processing (1 source):
// 1 1 0 11010110 00001 opcode Rn Rd. opcode picks the key and the
// operation -- 0x00 PACIA .. 0x07 AUTDB, 0x08..0x0F their Z variants
// (Rn = 31), 0x10 XPACI, 0x11 XPACD. All of them transform Rd in
// place.
static void pac_dp1(uint8_t out[4], unsigned opcode, unsigned rn,
                    unsigned rd)
{
    uint32_t op = 0xDAC10000u
        | ((opcode & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// PACGA Xd, Xn, Xm -- the odd one out: it lives in the 2-source group
// and computes a fresh MAC into Rd from Rn and Rm, so Rd really is
// overwritten. Base 0x9AC03000.
static void pacga(uint8_t out[4], unsigned rd, unsigned rn, unsigned rm)
{
    uint32_t op = 0x9AC03000u
        | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_mov_zero_to_xzr(void)
{
    uint8_t code[16];

    // (a) STR family:  Each positive appends an X0 overwrite via
    // run_mov_zero_dead so the materialized zero is dead after the consumer;
    // without that the forward register-liveness scan cannot prove the MOV
    // droppable and (soundly) emits nothing.
    // STR X form.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    assert(run_x0_dead(code, 8) == 1);

    // STR W form.
    movz_w(&code[0], 0, 0);
    str_w(&code[4], 0, 1, 0);
    assert(run_x0_dead(code, 8) == 1);

    // STRB.
    movz_w(&code[0], 0, 0);
    strb_w_uimm(&code[4], 0, 1, 0);
    assert(run_x0_dead(code, 8) == 1);

    // STRH.
    movz_w(&code[0], 0, 0);
    strh_w_uimm(&code[4], 0, 1, 0);
    assert(run_x0_dead(code, 8) == 1);

    // STR with non-zero offset.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 16);  // offset = 16*8 = 128 bytes
    assert(run_x0_dead(code, 8) == 1);

    // STR with SP as base.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 31, 0);  // [sp]
    assert(run_x0_dead(code, 8) == 1);

    // Width skew: X-form MOV, STR W (low bits of 0 are 0).
    movz_x(&code[0], 0, 0, 0);
    str_w(&code[4], 0, 1, 0);
    assert(run_x0_dead(code, 8) == 1);

    // The unscaled spelling of the same store. Only the data register
    // changes here -- the address is copied through untouched -- so
    // which spelling the assembler picked has nothing to do with the
    // rewrite, and a negative offset is exactly where it had no
    // choice.
    movz_x(&code[0], 0, 0, 0);
    stur_x(&code[4], 0, 1, -8);     // -> stur xzr, [x1, #-0x8]
    assert(run_x0_dead(code, 8) == 1);

    // STURB at an offset off the transfer-size grid -- the other
    // reason the unsigned-offset form cannot express an address.
    movz_w(&code[0], 0, 0);
    stur_int(&code[4], 0, 0, 1, -3);    // -> sturb wzr, [x1, #-0x3]
    assert(run_x0_dead(code, 8) == 1);

    // STURH, and STUR W: every size in the family folds, since the
    // size field only picks how much of the zero is written.
    movz_w(&code[0], 0, 0);
    stur_int(&code[4], 1, 0, 1, 5);     // -> sturh wzr, [x1, #0x5]
    assert(run_x0_dead(code, 8) == 1);
    movz_w(&code[0], 0, 0);
    stur_int(&code[4], 2, 0, 1, -4);    // -> stur wzr, [x1, #-0x4]
    assert(run_x0_dead(code, 8) == 1);

    // A zero-offset STUR is legal to encode and renders without a
    // displacement, the same as its scaled twin. No assembler spells
    // it this way -- it uses STR -- but the decoder does not get to
    // assume that.
    movz_x(&code[0], 0, 0, 0);
    stur_x(&code[4], 0, 1, 0);      // -> stur xzr, [x1]
    assert(run_x0_dead(code, 8) == 1);

    // (b) ADD/SUB shifted-LSL0:
    // ADD with Rm = mov_rd -> use XZR.
    movz_x(&code[0], 0, 0, 0);
    add_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // ADD with Rn = mov_rd (commutativity).
    movz_x(&code[0], 0, 0, 0);
    add_x(&code[4], 3, 0, 2);
    assert(run_x0_dead(code, 8) == 1);

    // SUB with Rm = mov_rd (-> MOV Rd, Rn).
    movz_x(&code[0], 0, 0, 0);
    sub_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // SUB with Rn = mov_rd (-> NEG Rd, Rm). The "SUB-from-zero" form.
    movz_x(&code[0], 0, 0, 0);
    sub_x(&code[4], 3, 0, 2);
    assert(run_x0_dead(code, 8) == 1);

    // CMP (SUBS XZR, Rn, Rm) with Rm = mov_rd -> "cmp xn, xzr".
    movz_x(&code[0], 0, 0, 0);
    cmp_x_reg_sr(&code[4], 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // CMN (ADDS XZR, Rn, Rm).
    movz_x(&code[0], 0, 0, 0);
    cmn_x_reg_sr(&code[4], 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // (c) AND/ORR/EOR shifted-LSL0:
    // AND with Rm = mov_rd (the known-bits fold's MOV #0 too; not
    // counted here).
    movz_x(&code[0], 0, 0, 0);
    and_x(&code[4], 3, 2, 0);
    CONST_FOLDS_UNCOUNTED(assert(run_x0_dead(code, 8) == 1););

    // ORR with Rm = mov_rd -> MOV Rd, Rn (the canonical MOV
    // register form is ORR Rd, XZR, Rm; this is the mirror).
    movz_x(&code[0], 0, 0, 0);
    orr_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // EOR with Rm = mov_rd -> MOV Rd, Rn (XOR identity).
    movz_x(&code[0], 0, 0, 0);
    eor_x(&code[4], 3, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // TST (ANDS XZR, ...).
    movz_x(&code[0], 0, 0, 0);
    ands_x(&code[4], 31, 2, 0);
    assert(run_x0_dead(code, 8) == 1);

    // -- Neither is a pointer-authentication transform. --
    //
    // PACIA/AUTDB/XPACD and the rest of the data-processing (1 source)
    // PAC group rewrite their destination IN PLACE: they sign it,
    // authenticate it, or strip its PAC. Capstone marks the operand
    // R+W, correctly; what loses the read is insn_reg_access's own
    // discard of read flags on written operands, which only MOVK and
    // BFM used to survive. Deleting a producer ahead of one of these
    // would change the value it signs.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    pac_dp1(&code[8], 0x00, 2, 0);      // pacia x0, x2
    assert(run_x0_dead(code, 12) == 0);

    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    pac_dp1(&code[8], 0x07, 2, 0);      // autdb x0, x2
    assert(run_x0_dead(code, 12) == 0);

    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    pac_dp1(&code[8], 0x11, 31, 0);     // xpacd x0
    assert(run_x0_dead(code, 12) == 0);

    // A PAC of some OTHER register leaves the fold alone.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    pac_dp1(&code[8], 0x00, 2, 3);      // pacia x3, x2
    assert(run_x0_dead(code, 12) == 1);

    // PACGA is the control that keeps the rule scoped to the 1-source
    // group: it computes a fresh MAC into Rd, so it really is a kill.
    // (Capstone claims a read of Rd here too, and this is the one
    // place that claim is wrong -- which is why the encoding, not the
    // operand flag, decides.)
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    pacga(&code[8], 0, 1, 2);           // pacga x0, x1, x2
    assert(run_helper_check(code, 12) == 1);

    // The PACIA1716 family names no operands at all: it transforms x17
    // using x16 as the modifier, and Capstone reports both implicitly.
    // It lists x16 as WRITTEN, which is wrong -- x16 is read-only
    // there -- so without the correction this reads as a kill of x16.
    movz_x(&code[0], 16, 0, 0);
    str_x_uimm(&code[4], 16, 1, 0);
    write_le32(&code[8], 0xD503211Fu);  // pacia1716
    assert(run_reg_dead(code, 12, 16) == 0);

    // -- Neither is a SIMD post-index increment. --
    //
    // In `st1 {v0.b}[0], [x2], x0` the Rm field is the amount the base
    // is advanced by: read, never written. Capstone 5 marks it R+W on
    // the single-structure forms, which turns the increment into a
    // kill. Found by the exhaustive register-liveness sweep, not by
    // reading the code.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    write_le32(&code[8], 0x0D800040u);  // st1 {v0.b}[0], [x2], x0
    assert(run_x0_dead(code, 12) == 0);

    // The immediate-offset spelling of the same store names no Rm and
    // leaves the fold alone.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    write_le32(&code[8], 0x0D9F0040u);  // st1 {v0.b}[0], [x2], #1
    assert(run_x0_dead(code, 12) == 1);

    // -- Nor the value a store-release stores. --
    //
    // Capstone 5 reports the Rt of STLUR/STLURB/STLURH with no access
    // flags at all and omits it from the register lists, so the stored
    // value's read is invisible and the appended kill would prove x0
    // dead across it. insn_reg_access recovers Rt from the encoding.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    write_le32(&code[8], 0xD9008020u);  // stlur x0, [x1, #8]
    assert(run_x0_dead(code, 12) == 0);

    // The LDAPUR load half of the class is deliberately not
    // recovered: its Rt is a pure destination, correctly flagged, and
    // stays a kill.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    write_le32(&code[8], 0xD9408020u);  // ldapur x0, [x1, #8]
    assert(run_x0_dead(code, 12) == 1);

    // -- Nor PACGA's modifier. --
    //
    // PACGA reads Rn and Rm to compute a code into Rd, but Capstone 5
    // reports Rm with no access flags, so the modifier looked
    // untouched. Recovered from the encoding the same way.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    write_le32(&code[8], 0x9AC03041u);  // pacga x1, x2, x0
    assert(run_x0_dead(code, 12) == 0);

    // -- A compare is not a kill. --
    //
    // Capstone drops the XZR destination of CMP/CMN/TST and leaves the
    // first SOURCE operand in slot 0, where it marks it written -- the
    // slot-0 convention. Believing that flag makes the liveness scan
    // read `cmp x0, #1` as an overwrite of x0 and hand back a fold
    // that deletes the zero the compare still reads.
    // insn_writes_no_gpr recognizes the S-variant forms whose Rd is 31
    // and demotes every operand back to a read.
    //
    // Each case appends a REAL kill after the compare (run_x0_dead),
    // so a 0 here is the intervening read refusing, not a missing
    // kill. All four spellings of the shape are covered: the two
    // compares in immediate and register form, and TST in both the
    // shifted-register and logical-immediate classes, which encode the
    // S-variant as opc = 11 rather than as a separate S bit.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    cmp_x_imm(&code[8], 0, 1);          // cmp x0, #1
    assert(run_x0_dead(code, 12) == 0);

    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    cmp_x_reg_sr(&code[8], 0, 2);       // cmp x0, x2
    assert(run_x0_dead(code, 12) == 0);

    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    cmn_x_reg_sr(&code[8], 0, 2);       // cmn x0, x2
    assert(run_x0_dead(code, 12) == 0);

    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    tst_x_reg(&code[8], 0, 2);          // tst x0, x2
    assert(run_x0_dead(code, 12) == 0);

    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    tst_x_bit(&code[8], 0, 3);          // tst x0, #8
    assert(run_x0_dead(code, 12) == 0);

    // The rule is about the compare's OPERANDS, not about compares: one
    // that never names the zero register leaves the fold alone.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    cmp_x_reg_sr(&code[8], 2, 3);       // cmp x2, x3
    assert(run_x0_dead(code, 12) == 1);

    // ... and an S-variant with a REAL destination still kills, which
    // is what keeps the fix from demoting every flag-setting op. No
    // appended kill: this instruction is the kill.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    subs_w_imm(&code[8], 0, 2, 1);      // subs w0, w2, #1 -- writes w0
    assert(run_helper_check(code, 12) == 1);

    // Liveness: a later read of the zero register makes it live, so dropping
    // the MOV would change behavior -- the finding is (soundly) suppressed.
    // This is the loop-induction false positive the scan removes.
    movz_x(&code[0], 0, 0, 0);
    add_x(&code[4], 3, 2, 0);       // consumer reads X0
    str_x_uimm(&code[8], 0, 1, 0);  // STR X0, [X1] -- reads X0 -> live
    assert(run_helper_check(code, 12) == 0);

    // Negatives:
    // Mov value not zero.
    movz_x(&code[0], 0, 1, 0);
    str_x_uimm(&code[4], 0, 1, 0);
    assert(run_helper_check(code, 8) == 0);

    // STR Rt != mov_rd.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 2, 1, 0);  // Rt = X2, not X0
    assert(run_helper_check(code, 8) == 0);

    // STR base = mov_rd (Rn slot): replacing Rn with ZR would mean SP,
    // not XZR -- changes semantics. We don't fold this case.
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 2, 0, 0);  // STR X2, [X0]; Rt=X2, Rn=X0=mov_rd
    assert(run_helper_check(code, 8) == 0);

    // STR with Rt == Rn == mov_rd (str x0, [x0]): the data slot matches,
    // but only Rt is rewritten to ZR -- the base still reads x0. The
    // forward-liveness scan begins after the store and misses that base
    // read, so a trailing overwrite of x0 would let it wrongly prove x0
    // dead and suggest deleting `mov x0, #0`, changing the store address
    // from 0 to garbage. The rn != mov_rd guard must suppress it. (The
    // trailing movz is what would trip the buggy emit; without the guard
    // this returns 1.)
    movz_x(&code[0], 0, 0, 0);
    str_x_uimm(&code[4], 0, 0, 0);  // STR X0, [X0]; Rt=Rn=X0=mov_rd
    movz_x(&code[8], 0, 42, 0);     // overwrite x0 (would trigger the emit)
    assert(run_helper_check(code, 12) == 0);

    // LDR (not a store) -> not a STR fold case. The consumer reads
    // mov_rd via Rn (base), which is SP if 31. Even Rt could match
    // mov_rd here (loading INTO the MOV destination, overwriting it
    // -- a different pattern, the "dead MOV" case).
    movz_x(&code[0], 0, 0, 0);
    ldr_x_uimm_for_test(&code[4], 2, 1, 0);  // LDR X2, [X1] -- no read of X0
    assert(run_helper_check(code, 8) == 0);

    // The unscaled arm needs that rejection explicitly: its decoder
    // covers loads and stores in one call, so only the is_store test
    // keeps an LDUR out. Rt here IS the zeroed register, which is the
    // case a missing test would let through -- and the load
    // overwrites the zero rather than reading it, so there is no ZR
    // to substitute.
    movz_x(&code[0], 0, 0, 0);
    ldur_x(&code[4], 0, 1, -8);     // LDUR X0, [X1, #-8]
    DEAD_WRITES_UNCOUNTED(assert(run_x0_dead(code, 8) == 0););

    // Unscaled store whose base is the zeroed register: the same hole
    // as the scaled case above, and the same guard closes it. Only Rt
    // is rewritten, so the base still reads x0, and the trailing
    // overwrite is what would trip a missing guard into emitting.
    movz_x(&code[0], 0, 0, 0);
    stur_x(&code[4], 0, 0, -8);     // STUR X0, [X0, #-8]
    movz_x(&code[8], 0, 42, 0);
    assert(run_helper_check(code, 12) == 0);

    // Intervening instruction closes the chain.
    movz_x(&code[0], 0, 0, 0);
    add_x(&code[4], 5, 5, 6);
    str_x_uimm(&code[8], 0, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // ALU op where neither operand is mov_rd.
    movz_x(&code[0], 0, 0, 0);
    add_x(&code[4], 3, 1, 2);  // ADD X3, X1, X2 -- no X0
    assert(run_helper_check(code, 8) == 0);

    // -- Conditional selects: ZR is legal in either slot. --

    // mov x8, #0 ; csel x0, x8, x2, ne ; (x8 dies)
    //   -> csel x0, xzr, x2, ne.
    movz_x(&code[0], 8, 0, 0);
    csel_x(&code[4], 0, 8, 2, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Rm slot.
    movz_x(&code[0], 8, 0, 0);
    csel_x(&code[4], 0, 2, 8, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // CSINC (the whole select family folds).
    movz_w(&code[0], 8, 0);
    csinc_w(&code[4], 0, 8, 2, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A zero chain zeroes the full register, so a W consumer of an
    // X-form zero still folds.
    movz_x(&code[0], 8, 0, 0);
    csel_w(&code[4], 0, 8, 2, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Both slots zero: csel_self owns the same-operand identity, so
    // exactly one finding fires for the pair.
    movz_x(&code[0], 8, 0, 0);
    csel_x(&code[4], 0, 8, 8, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // The zero is read again before dying: discarded.
    movz_x(&code[0], 8, 0, 0);
    csel_x(&code[4], 0, 8, 2, 1);
    add_x(&code[8], 5, 8, 6);
    assert(run_reg_dead(code, 12, 8) == 0);

    // -- Register CCMP/CCMN: only the Rn slot substitutes here (an
    //    Rm-slot zero already folds to the immediate form via
    //    check_mov_ccmp_imm_fold). --

    // mov x8, #0 ; ccmp x8, x2, #4, ne -> ccmp xzr, x2, #4, ne.
    movz_x(&code[0], 8, 0, 0);
    ccmp_reg(&code[4], 1, 1, 8, 2, 4, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // CCMN, W form.
    movz_w(&code[0], 8, 0);
    ccmp_reg(&code[4], 0, 0, 8, 2, 4, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Rm slot: the immediate fold reports instead (division of
    // labor), still exactly one finding.
    movz_x(&code[0], 8, 0, 0);
    ccmp_reg(&code[4], 1, 1, 2, 8, 4, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Both slots: the rewrite would still read the register; no
    // finding from either check.
    movz_x(&code[0], 8, 0, 0);
    ccmp_reg(&code[4], 1, 1, 8, 8, 4, 1);
    assert(run_reg_dead(code, 8, 8) == 0);
}

// Conditional compare, register form: CCMN (is_ccmp=0) / CCMP
// (is_ccmp=1): sf op 1 11010010 Rm cond 0 0 Rn 0 nzcv.
static void ccmp_reg(uint8_t out[4], unsigned sf, unsigned is_ccmp,
                     unsigned rn, unsigned rm, unsigned nzcv,
                     unsigned cond)
{
    uint32_t op = 0x3A400000u
        | ((sf & 1u) << 31)
        | ((is_ccmp & 1u) << 30)
        | ((rm & 0x1Fu) << 16)
        | ((cond & 0xFu) << 12)
        | ((rn & 0x1Fu) << 5)
        | (nzcv & 0xFu);
    write_le32(out, op);
}

static void test_mov_ccmp_imm_fold(void)
{
    uint8_t code[16];

    // -- Positive: mov x8, #5 ; ccmp x0, x8, #0, ne ; mov x8, #1 --
    //    the trailing MOV overwrites x8, emitting the deferred
    //    finding (-> ccmp x0, #5, #0, ne).
    movz_x(&code[0], 8, 5, 0);
    ccmp_reg(&code[4], 1, 1, 0, 8, 0, 1);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // W-form: mov w8, #31 ; ccmp w0, w8, #4, eq ; mov w8, #0 --
    //    imm5's top boundary.
    movz_w(&code[0], 8, 31);
    ccmp_reg(&code[4], 0, 1, 0, 8, 4, 0);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // CCMN: mov x8, #12 ; ccmn x2, x8, #8, lt ; mov x8, #0.
    movz_x(&code[0], 8, 12, 0);
    ccmp_reg(&code[4], 1, 0, 2, 8, 8, 11);
    movz_x(&code[8], 8, 0, 0);
    assert(run_helper_check(code, 12) == 1);

    // C == 0: ccmp x0, #0 is the canonical spelling (this consumer is
    // not in the MOV #0 -> ZR check's set, so exactly one finding).
    movz_x(&code[0], 8, 0, 0);
    ccmp_reg(&code[4], 1, 1, 0, 8, 0, 1);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Negative: constant exceeds the unsigned 5-bit immediate. --

    movz_x(&code[0], 8, 32, 0);
    ccmp_reg(&code[4], 1, 1, 0, 8, 0, 1);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: width mismatch (W chain, X compare). --

    movz_w(&code[0], 8, 5);
    ccmp_reg(&code[4], 1, 1, 0, 8, 0, 1);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: the constant is Rn (the compare's left operand);
    //    only Rm has an immediate slot. --

    movz_x(&code[0], 8, 5, 0);
    ccmp_reg(&code[4], 1, 1, 8, 0, 0, 1);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: both operands are the constant register. --

    movz_x(&code[0], 8, 5, 0);
    ccmp_reg(&code[4], 1, 1, 8, 8, 0, 1);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: deferred finding discarded when the constant is
    //    read, or on a control transfer, before dying. --

    movz_x(&code[0], 8, 5, 0);
    ccmp_reg(&code[4], 1, 1, 0, 8, 0, 1);
    add_x(&code[8], 2, 8, 3);      // reads x8
    assert(run_helper_check(code, 12) == 0);

    movz_x(&code[0], 8, 5, 0);
    ccmp_reg(&code[4], 1, 1, 0, 8, 0, 1);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: intervening instruction closes the chain. --

    movz_x(&code[0], 8, 5, 0);
    add_x(&code[4], 2, 1, 3);
    ccmp_reg(&code[8], 1, 1, 0, 8, 0, 1);
    assert(run_helper_check(code, 12) == 0);

    // -- Sign-crossed folds: a negative constant whose magnitude fits
    //    imm5 folds into the opposite compare (ccmp <-> ccmn), whose
    //    NZCV agree exactly. --

    // mov x8, #-7 ; ccmp x0, x8, #4, ne ; (x8 dies)
    //   -> ccmn x0, #7, #4, ne.
    movn_x(&code[0], 8, 6, 0);
    ccmp_reg(&code[4], 1, 1, 0, 8, 4, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // mov x8, #-7 ; ccmn x0, x8, #4, ne -> ccmp x0, #7, #4, ne.
    movn_x(&code[0], 8, 6, 0);
    ccmp_reg(&code[4], 1, 0, 0, 8, 4, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // W-form: mov w8, #-7 ; ccmp w0, w8, #4, ne
    //   -> ccmn w0, #7, #4, ne.
    movn_w(&code[0], 8, 6);
    ccmp_reg(&code[4], 0, 1, 0, 8, 4, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Magnitude 32 does not fit imm5.
    movn_x(&code[0], 8, 31, 0);
    ccmp_reg(&code[4], 1, 1, 0, 8, 4, 1);
    assert(run_reg_dead(code, 8, 8) == 0);
}

static void test_mov_csel_const_pair(void)
{
    uint8_t code[24];
    const char *name =
        "MOV + CSEL of two constants foldable to CSINC/CSINV/CSNEG";

    // mov x16, #5 ; mov x17, #6 ; csel x0, x16, x17, eq ; (x17 dies)
    //   -> csinc x0, x16, x16, eq
    movz_x(&code[0], 16, 5, 0);
    movz_x(&code[4], 17, 6, 0);
    csel_x(&code[8], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 12, 17, name) == 1);

    // The derived constant in the then slot: the condition inverts.
    movz_x(&code[0], 16, 5, 0);
    movz_x(&code[4], 17, 6, 0);
    csel_x(&code[8], 0, 17, 16, 0);
    assert(run_named_reg_dead(code, 12, 17, name) == 1);

    // The complement: csinv.
    movz_x(&code[0], 16, 5, 0);
    movn_x(&code[4], 17, 5, 0);
    csel_x(&code[8], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 12, 17, name) == 1);

    // The negation: csneg.
    movz_x(&code[0], 16, 5, 0);
    movn_x(&code[4], 17, 4, 0);
    csel_x(&code[8], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 12, 17, name) == 1);

    // A two-instruction chain one above the kept constant.
    movz_x(&code[0], 16, 0xFFFF, 0);
    movz_x(&code[4], 17, 0, 0);
    movk_x(&code[8], 17, 1, 1);
    csel_x(&code[12], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 16, 17, name) == 1);

    // W form.
    movz_w(&code[0], 16, 5);
    movz_w(&code[4], 17, 6);
    csel_w(&code[8], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 12, 17, name) == 1);

    // The chain is one below: it stays and the earlier MOV goes, once
    // its register dies.
    movz_x(&code[0], 16, 6, 0);
    movz_x(&code[4], 17, 5, 0);
    csel_x(&code[8], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 12, 16, name) == 1);
    assert(run_named_reg_dead(code, 12, 17, name) == 0);

    // One below, but the earlier MOV is not directly ahead of the chain.
    movz_x(&code[0], 16, 6, 0);
    add_x(&code[4], 5, 16, 6);
    movz_x(&code[8], 17, 5, 0);
    csel_x(&code[12], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 16, 16, name) == 0);

    // Unrelated constants.
    movz_x(&code[0], 16, 5, 0);
    movz_x(&code[4], 17, 10, 0);
    csel_x(&code[8], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 12, 17, name) == 0);

    // The other operand is not a known constant.
    movz_x(&code[0], 17, 6, 0);
    csel_x(&code[4], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 8, 17, name) == 0);

    // The chain's register is read again: nothing.
    movz_x(&code[0], 16, 5, 0);
    movz_x(&code[4], 17, 6, 0);
    csel_x(&code[8], 0, 16, 17, 0);
    add_x(&code[12], 5, 17, 6);
    assert(run_named_reg_dead(code, 16, 17, name) == 0);

    // One and all-ones are the ZR folds' (check_mov_csel_fold).
    movz_x(&code[0], 16, 0, 0);
    movz_x(&code[4], 17, 1, 0);
    csel_x(&code[8], 0, 16, 17, 0);
    assert(run_named_reg_dead(code, 12, 17, name) == 0);

    // AL: the select is unconditional.
    movz_x(&code[0], 16, 5, 0);
    movz_x(&code[4], 17, 6, 0);
    csel_x(&code[8], 0, 16, 17, 14);
    assert(run_named_reg_dead(code, 12, 17, name) == 0);
}

static void test_mov_csel_fold(void)
{
    uint8_t code[16];

    // Then slot: mov x8, #1 ; csel x3, x8, x2, lt ; (x8 dies)
    //   -> csinc x3, x2, xzr, ge (flag; condition inverts -- the 1
    //   moves to CSINC's incrementing else branch).
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 8, 2, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Else slot: mov x8, #1 ; csel x3, x2, x8, lt ; (x8 dies)
    //   -> csinc x3, x2, xzr, lt (flag; condition carries over).
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 2, 8, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // CSET shape: mov x8, #1 ; csel x3, x8, xzr, lt ; (x8 dies)
    //   -> cset x3, lt (flag; ZR surviving operand).
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 8, 31, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // CSET, else slot: csel x3, xzr, x8, lt -> cset x3, ge.
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 31, 8, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // W-form.
    movz_w(&code[0], 8, 1);
    csel_w(&code[4], 3, 8, 2, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Structural kill: the select overwrites the constant register
    // itself, so the finding emits with no appended kill.
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 8, 8, 2, 11);
    assert(run_helper_check(code, 8) == 1);

    // Fresh destination without a kill: nothing is emitted.
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 8, 2, 11);
    assert(run_helper_check(code, 8) == 0);

    // The constant is read again before dying: discarded.
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 8, 2, 11);
    add_x(&code[8], 5, 8, 6);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Constant other than 1 has no CSINC spelling.
    movz_x(&code[0], 8, 2, 0);
    csel_x(&code[4], 3, 8, 2, 11);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Width mismatch (W chain, X select).
    movz_w(&code[0], 8, 1);
    csel_x(&code[4], 3, 8, 2, 11);
    assert(run_reg_dead(code, 8, 8) == 0);

    // AL and NV conditions are excluded.
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 8, 2, 14);
    assert(run_reg_dead(code, 8, 8) == 0);
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 8, 2, 15);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Rd = 31 (select discarded).
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 31, 8, 2, 11);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Both CSEL operands are the constant: check_csel_self's
    // same-operand identity (the 1 finding here is its, not ours).
    movz_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 8, 8, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // CSINC consumer (op2 = 01) is not CSEL.
    movz_x(&code[0], 8, 1, 0);
    write_le32(&code[4], 0x9A800400u | (8u << 16) | (11u << 12)
        | (2u << 5) | 3u);      // csinc x3, x2, x8, lt
    assert(run_reg_dead(code, 8, 8) == 0);

    // -- All-ones constant: CSINV's else-branch is ~ZR. --

    // mov x8, #-1 ; csel x3, x2, x8, lt ; (x8 dies)
    //   -> csinv x3, x2, xzr, lt (else slot: condition carries over).
    movn_x(&code[0], 8, 0, 0);
    csel_x(&code[4], 3, 2, 8, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Then slot inverts: mov x8, #-1 ; csel x3, x8, x2, lt
    //   -> csinv x3, x2, xzr, ge.
    movn_x(&code[0], 8, 0, 0);
    csel_x(&code[4], 3, 8, 2, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // ZR surviving operand: the CSETM materialisation
    //   (-> csetm x3, lt).
    movn_x(&code[0], 8, 0, 0);
    csel_x(&code[4], 3, 31, 8, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // W form: all-ones is width-dependent (0xFFFFFFFF).
    movn_w(&code[0], 8, 0);
    csel_w(&code[4], 3, 2, 8, 11);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A W chain holding 0xFFFFFFFF does not fold into an X select:
    // the X all-ones differs (width gate).
    movn_w(&code[0], 8, 0);
    csel_x(&code[4], 3, 2, 8, 11);
    assert(run_reg_dead(code, 8, 8) == 0);

    // -2 is neither 1 nor all-ones.
    movn_x(&code[0], 8, 1, 0);
    csel_x(&code[4], 3, 2, 8, 11);
    assert(run_reg_dead(code, 8, 8) == 0);
}

// Variable shift LSLV/LSRV/ASRV/RORV: sf 00 11010110 Rm 0010 op2
// Rn Rd. type: 0=lsl 1=lsr 2=asr 3=ror.
static void vshift(uint8_t out[4], unsigned sf, unsigned type,
                   unsigned rd, unsigned rn, unsigned rm)
{
    write_le32(out, 0x1AC02000u | ((sf & 1u) << 31)
        | ((rm & 0x1Fu) << 16) | ((type & 3u) << 10)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_mov_shift_fold(void)
{
    uint8_t code[16];

    // mov x8, #5 ; lsl x0, x1, x8 ; (x8 dies) -> lsl x0, x1, #5.
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 0, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // LSR, ASR and ROR fold the same way.
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 1, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 2, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 3, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // W-form.
    movz_w(&code[0], 8, 5);
    vshift(&code[4], 0, 0, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // The register form shifts modulo the datasize: #67 on a 64-bit
    // shift folds to #3.
    movz_x(&code[0], 8, 67, 0);
    vshift(&code[4], 1, 0, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A MOVK-extended chain folds by its net value (0x10003 mod 64
    // = 3).
    movz_x(&code[0], 8, 3, 0);
    movk_x(&code[4], 8, 1, 1);
    vshift(&code[8], 1, 0, 0, 1, 8);
    assert(run_reg_dead(code, 12, 8) == 1);

    // Structural kill: the shift overwrites the constant register.
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 0, 8, 1, 8);
    assert(run_helper_check(code, 8) == 1);

    // Fresh destination without a kill: nothing is emitted.
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 0, 0, 1, 8);
    assert(run_helper_check(code, 8) == 0);

    // The constant is read again before dying: discarded.
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 0, 0, 1, 8);
    add_x(&code[8], 5, 8, 6);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Residue 0 shifts by nothing (a register copy): #64 mod 64 and
    // #0 are both degenerate.
    movz_x(&code[0], 8, 64, 0);
    vshift(&code[4], 1, 0, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 0);
    movz_x(&code[0], 8, 0, 0);
    vshift(&code[4], 1, 0, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Width mismatch (W chain, X shift).
    movz_w(&code[0], 8, 5);
    vshift(&code[4], 1, 0, 0, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 0);

    // The shifted operand is the constant register: the rewrite
    // would still read it.
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 0, 0, 8, 8);
    CONST_FOLDS_UNCOUNTED(assert(run_reg_dead(code, 8, 8) == 0););

    // ZR shifted operand (a constant) and ZR destination (a dead
    // shift) are degenerate.
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 0, 0, 31, 8);
    CONST_FOLDS_UNCOUNTED(assert(run_reg_dead(code, 8, 8) == 0););
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 0, 31, 1, 8);
    assert(run_reg_dead(code, 8, 8) == 0);

    // The chain must feed the amount (Rm), not the shifted operand.
    movz_x(&code[0], 8, 5, 0);
    vshift(&code[4], 1, 0, 0, 8, 1);
    assert(run_reg_dead(code, 8, 8) == 0);
}

// MADD/MSUB: sf 00 11011 000 Rm o0 Ra Rn Rd; o0 = 0 MADD, 1 MSUB.
static void mac(uint8_t out[4], unsigned sf, unsigned is_msub,
                unsigned rd, unsigned rn, unsigned rm, unsigned ra)
{
    write_le32(out, 0x1B000000u | ((sf & 1u) << 31)
        | ((is_msub & 1u) << 15) | ((rm & 0x1Fu) << 16)
        | ((ra & 0x1Fu) << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_mov_madd_fold(void)
{
    uint8_t code[16];

    // mov x8, #8 ; madd x0, x1, x8, x2 ; (x8 dies)
    //   -> add x0, x2, x1, lsl #3.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 0, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 1);

    // MSUB -> sub x0, x2, x1, lsl #3.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 1, 0, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 1);

    // The multiply commutes: the chain may sit in Rn.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 0, 8, 1, 2);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A multiplier of 1 folds to the plain ADD.
    movz_x(&code[0], 8, 1, 0);
    mac(&code[4], 1, 0, 0, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 1);

    // W-form.
    movz_w(&code[0], 8, 16);
    mac(&code[4], 0, 0, 0, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A MOVK-extended chain (2^16 spelled movz #0 + movk #1 lsl 16
    // would be non-minimal; use movz #1 lsl 16 directly).
    movz_x(&code[0], 8, 1, 1);
    mac(&code[4], 1, 0, 0, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Structural kill: the MAC overwrites the constant register.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 8, 1, 8, 2);
    assert(run_helper_check(code, 8) == 1);

    // Fresh destination without a kill: nothing is emitted.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 0, 1, 8, 2);
    assert(run_helper_check(code, 8) == 0);

    // Non-power-of-two multiplier has no shifted-register form.
    movz_x(&code[0], 8, 6, 0);
    mac(&code[4], 1, 0, 0, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Zero multiplier: the product is 0 and the MAC is a register
    // copy of the accumulator; not this fold.
    movz_x(&code[0], 8, 0, 0);
    mac(&code[4], 1, 0, 0, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Ra = 31 is the MUL alias, owned by the strength-reduction
    // check (whose deferred finding is the 1 here, not ours).
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 0, 1, 8, 31);
    assert(run_reg_dead(code, 8, 8) == 1);

    // The accumulator is the constant register: the rewrite would
    // still read it.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 0, 1, 8, 8);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Both multiply operands are the constant (a constant squared).
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 0, 8, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 0);

    // ZR surviving operand: a zero product.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 0, 31, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Rd = 31 discards the result.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 31, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Width mismatch (W chain, X MAC).
    movz_w(&code[0], 8, 8);
    mac(&code[4], 1, 0, 0, 1, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 0);

    // The constant is read again before dying: discarded.
    movz_x(&code[0], 8, 8, 0);
    mac(&code[4], 1, 0, 0, 1, 8, 2);
    add_x(&code[8], 5, 8, 6);
    assert(run_reg_dead(code, 12, 8) == 0);
}

// UDIV: Data-processing 2-source, opcode 000010.
static void udiv_raw(uint8_t out[4], unsigned sf, unsigned rd,
                     unsigned rn, unsigned rm)
{
    write_le32(out, 0x1AC00800u | ((sf & 1u) << 31)
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_udiv_msub_remainder(void)
{
    uint8_t code[20];

    // Canonical: mov x8, #16 ; udiv x9, x1, x8 ; msub x9, x9, x8, x1
    // ; (x8 dies) -> and x9, x1, #0xf. The MSUB overwrites the
    // quotient, so the deferral gates the constant.
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 9, 9, 8, 1);
    assert(run_reg_dead(code, 12, 8) == 1);

    // The MSUB's multiply commutes: msub x9, x8, x9, x1.
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 9, 8, 9, 1);
    assert(run_reg_dead(code, 12, 8) == 1);

    // The MSUB may overwrite the constant instead; the deferral then
    // gates the quotient.
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 8, 9, 8, 1);
    assert(run_reg_dead(code, 12, 9) == 1);

    // W-form, divisor 2.
    movz_w(&code[0], 8, 2);
    udiv_raw(&code[4], 0, 9, 1, 8);
    mac(&code[8], 0, 1, 9, 9, 8, 1);
    assert(run_reg_dead(code, 12, 8) == 1);

    // A shifted-immediate chain: 2^16 via movz lsl #16.
    movz_x(&code[0], 8, 1, 1);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 9, 9, 8, 1);
    assert(run_reg_dead(code, 12, 8) == 1);

    // Without the kill neither temporary is proven dead: nothing --
    // and the MOV + UDIV -> LSR check stays silent too, its constant
    // re-read by the MSUB.
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 9, 9, 8, 1);
    assert(run_helper_check(code, 12) == 0);

    // The MSUB's accumulator is not the original dividend: not a
    // remainder.
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 9, 9, 8, 2);
    assert(run_reg_dead(code, 12, 8) == 0);

    // A fresh MSUB destination would need both temporaries proven
    // dead at once; conservatively skipped.
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 10, 9, 8, 1);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Non-power-of-two divisor.
    movz_x(&code[0], 8, 6, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 9, 9, 8, 1);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Dividing by 1 (N = 0) is the identity, a different idiom.
    movz_x(&code[0], 8, 1, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 1, 9, 9, 8, 1);
    assert(run_reg_dead(code, 12, 8) == 0);

    // The quotient clobbers the dividend (udiv x1, x1, x8): the MSUB
    // would read the quotient where the dividend is needed.
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 1, 1, 8);
    mac(&code[8], 1, 1, 1, 1, 8, 1);
    assert(run_reg_dead(code, 12, 8) == 0);

    // MADD (o0 = 0) is not the remainder reconstruction.
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    mac(&code[8], 1, 0, 9, 9, 8, 1);
    assert(run_reg_dead(code, 12, 8) == 0);

    // An intervening instruction between the UDIV and the MSUB
    // expires the pending state (and spoils the LSR check's deferral
    // too: the MSUB still reads the constant).
    movz_x(&code[0], 8, 16, 0);
    udiv_raw(&code[4], 1, 9, 1, 8);
    add_x(&code[8], 5, 6, 7);
    mac(&code[12], 1, 1, 9, 9, 8, 1);
    assert(run_reg_dead(code, 16, 8) == 0);
}

// Scalar FMUL: 0001 1110 0 ty 1 Rm 0000 10 Rn Rd (ty: 0=S, 1=D).
static void fmul_scalar(uint8_t out[4], unsigned type, unsigned rd,
                        unsigned rn, unsigned rm)
{
    write_le32(out, 0x1E200800u | ((type & 3u) << 22)
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// Scalar FNEG: 0001 1110 0 ty 1 0000 10 10000 Rn Rd.
static void fneg_scalar(uint8_t out[4], unsigned type, unsigned rd,
                        unsigned rn)
{
    write_le32(out, 0x1E214000u | ((type & 3u) << 22)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_fmul_fneg_fold(void)
{
    uint8_t code[12];

    // fmul d0, d1, d2 ; fneg d0, d0 -> fnmul d0, d1, d2 (flag; the
    // in-place FNEG overwrites the product, and FNMUL's negation
    // applies to the already-rounded product -- bit-exact in every
    // rounding mode).
    fmul_scalar(&code[0], 1, 0, 1, 2);
    fneg_scalar(&code[4], 1, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // Single precision.
    fmul_scalar(&code[0], 0, 0, 1, 2);
    fneg_scalar(&code[4], 0, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // In-place multiply source: fmul d0, d0, d2 ; fneg d0, d0
    //   -> fnmul d0, d0, d2 (reads pre-write in both spellings).
    fmul_scalar(&code[0], 1, 0, 0, 2);
    fneg_scalar(&code[4], 1, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // FNEG into a fresh register defers on the product register; an
    // FP-side overwrite (scalar FP class) commits it.
    {
        uint8_t buf[16];
        fmul_scalar(&buf[0], 1, 0, 1, 2);
        fneg_scalar(&buf[4], 1, 5, 0);
        // fmov d0, d3 fully overwrites v0.
        write_le32(&buf[8], 0x1E604000u | (1u << 22) | (3u << 5) | 0u);
        assert(run_helper_check(buf, 12) == 1);

        // A SIMD&FP load kills through the Q view too.
        fmul_scalar(&buf[0], 1, 0, 1, 2);
        fneg_scalar(&buf[4], 1, 5, 0);
        ldr_q_fp(&buf[8], 0, 1, 0);
        assert(run_helper_check(buf, 12) == 1);

        // A read of the product through ANY view discards: fadd
        // reading d0...
        fmul_scalar(&buf[0], 1, 0, 1, 2);
        fneg_scalar(&buf[4], 1, 5, 0);
        write_le32(&buf[8], 0x1E602800u | (1u << 22) | (1u << 16)
            | (0u << 5) | 6u);
        assert(run_helper_check(buf, 12) == 0);

        // ...or the S view of the same register.
        fmul_scalar(&buf[0], 1, 0, 1, 2);
        fneg_scalar(&buf[4], 1, 5, 0);
        write_le32(&buf[8], 0x1E202800u | (1u << 16) | (0u << 5) | 6u);
        assert(run_helper_check(buf, 12) == 0);

        // A lane insert into the product register is a partial write
        // -- a read-modify-write, never a kill.
        fmul_scalar(&buf[0], 1, 0, 1, 2);
        fneg_scalar(&buf[4], 1, 5, 0);
        write_le32(&buf[8], 0x4E0C1C00u | (1u << 5) | 0u);
        assert(run_helper_check(buf, 12) == 0);

        // ...and a UMOV of a halfword lane reads it, though Capstone 5
        // gives that form no operand access (tools/rwfuzz found the
        // fold past one): umov w5, v0.h[0] ; fmov d0, d3.
        fmul_scalar(&buf[0], 1, 0, 1, 2);
        fneg_scalar(&buf[4], 1, 5, 0);
        write_le32(&buf[8], 0x0E023C05u);
        write_le32(&buf[12], 0x1E604000u | (1u << 22) | (3u << 5) | 0u);
        assert(run_helper_check(buf, 16) == 0);

        // A control transfer stops the scan conservatively.
        fmul_scalar(&buf[0], 1, 0, 1, 2);
        fneg_scalar(&buf[4], 1, 5, 0);
        ret_(&buf[8]);
        assert(run_helper_check(buf, 12) == 0);
    }

    // Without any later kill the fresh-destination product is never
    // proven dead: nothing is emitted.
    fmul_scalar(&code[0], 1, 0, 1, 2);
    fneg_scalar(&code[4], 1, 5, 0);
    assert(run_helper_check(code, 8) == 0);

    // FNEG of a different register is not the product's negation.
    fmul_scalar(&code[0], 1, 0, 1, 2);
    fneg_scalar(&code[4], 1, 0, 5);
    assert(run_helper_check(code, 8) == 0);

    // Precision mismatch (D multiply, S negate).
    fmul_scalar(&code[0], 1, 0, 1, 2);
    fneg_scalar(&code[4], 0, 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // Half precision (FEAT_FP16, type 3) is not matched.
    fmul_scalar(&code[0], 3, 0, 1, 2);
    fneg_scalar(&code[4], 3, 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // FABS (opcode 000001) is not FNEG.
    fmul_scalar(&code[0], 1, 0, 1, 2);
    write_le32(&code[4], 0x1E20C000u | (1u << 22) | (0u << 5) | 0u);
    assert(run_helper_check(code, 8) == 0);

    // The unsound sibling: negating an OPERAND before the multiply
    // computes round(-(a*b)), not FNMUL's -(round(a*b)); no state
    // opens on the FNEG, so nothing matches.
    fneg_scalar(&code[0], 1, 1, 1);
    fmul_scalar(&code[4], 1, 0, 1, 2);
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction breaks adjacency.
    fmul_scalar(&code[0], 1, 0, 1, 2);
    add_x(&code[4], 5, 6, 7);
    fneg_scalar(&code[8], 1, 0, 0);
    assert(run_helper_check(code, 12) == 0);
}

static void test_fsub_fabs_fold(void)
{
    static const char *const F = "FSUB + FABS foldable to FABD";
    const struct {
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // fsub d0, d1, d2 ; fabs d0, d0
        { { 0x1E623820u, 0x1E60C000u }, 2, 1, "-> fabd d0, d1, d2" },
        // fsub s3, s4, s5 ; fabs s3, s3
        { { 0x1E253883u, 0x1E20C063u }, 2, 1, "-> fabd s3, s4, s5" },
        // fsub d0, d0, d2 ; fabs d0, d0: the difference's register is a
        // source, read before it is written either way
        { { 0x1E623800u, 0x1E60C000u }, 2, 1, "-> fabd d0, d0, d2" },
        // fsub d0, d1, d2 ; fabs d5, d0 ; fmov d0, d3: the difference is
        // dead at the FMOV
        { { 0x1E623820u, 0x1E60C005u, 0x1E604060u }, 3, 1,
          "-> fabd d5, d1, d2" },
        // fsub d0, d1, d2 ; fabs d5, d0: nothing proves d0 dead
        { { 0x1E623820u, 0x1E60C005u }, 2, 0, NULL },
        // fsub d0, d1, d2 ; fabs d5, d0 ; fadd d6, d0, d0 ; fmov d0, d3:
        // the difference is read again
        { { 0x1E623820u, 0x1E60C005u, 0x1E602806u, 0x1E604060u }, 4, 0,
          NULL },
        // fsub d0, d1, d2 ; fabs s0, s0: another precision
        { { 0x1E623820u, 0x1E20C000u }, 2, 0, NULL },
        // fsub d0, d1, d2 ; fabs d0, d1: not the difference
        { { 0x1E623820u, 0x1E60C020u }, 2, 0, NULL },
        // fsub d0, d1, d2 ; fneg d0, d0
        { { 0x1E623820u, 0x1E614000u }, 2, 0, NULL },
        // fsub d0, d1, d2 ; add x5, x6, x7 ; fabs d0, d0: not adjacent
        { { 0x1E623820u, 0x8B0700C5u, 0x1E60C000u }, 3, 0, NULL },
        // fsub h0, h1, h2 ; fabs h0, h0: half precision
        { { 0x1EE23820u, 0x1EE0C000u }, 2, 0, NULL },
        // fadd d0, d1, d2 ; fabs d0, d0
        { { 0x1E622820u, 0x1E60C000u }, 2, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("fsub_fabs_fold", i, F, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_ldr_cvtf_fold(void)
{
    uint8_t code[16];

    // ldr w8, [x1] ; scvtf s0, w8 ; (x8 dies)
    //   -> ldr s0, [x1] ; scvtf s0, s0 (flag; same conversion, no
    //   GPR -> FP transfer).
    ldr_w_uimm0(&code[0], 8, 1);
    cvtf_gpr(&code[4], 0, 0, 0, 0, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // UCVTF folds the same way.
    ldr_w_uimm0(&code[0], 8, 1);
    cvtf_gpr(&code[4], 0, 0, 1, 0, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // X/D pair with an offset: ldr x8, [x1, #8] ; scvtf d0, x8.
    ldr_x_uimm_with(&code[0], 8, 1, 1);
    cvtf_gpr(&code[4], 1, 1, 0, 0, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Without the kill the loaded register is never proven dead.
    ldr_w_uimm0(&code[0], 8, 1);
    cvtf_gpr(&code[4], 0, 0, 0, 0, 8);
    assert(run_helper_check(code, 8) == 0);

    // The loaded register is read again before dying: discarded.
    ldr_w_uimm0(&code[0], 8, 1);
    cvtf_gpr(&code[4], 0, 0, 0, 0, 8);
    add_x(&code[8], 5, 8, 6);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Mixed widths have no in-SIMD twin: int32 -> double...
    ldr_w_uimm0(&code[0], 8, 1);
    cvtf_gpr(&code[4], 0, 1, 0, 0, 8);
    assert(run_reg_dead(code, 8, 8) == 0);

    // ...and int64 -> single.
    ldr_x_uimm_with(&code[0], 8, 1, 0);
    cvtf_gpr(&code[4], 1, 0, 0, 0, 8);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Byte and halfword loads have no conversion width.
    ldrb_w_uimm0(&code[0], 8, 1);
    cvtf_gpr(&code[4], 0, 0, 0, 0, 8);
    assert(run_reg_dead(code, 8, 8) == 0);
    ldrh_w_uimm0(&code[0], 8, 1);
    cvtf_gpr(&code[4], 0, 0, 0, 0, 8);
    assert(run_reg_dead(code, 8, 8) == 0);

    // The conversion reads a different register.
    ldr_w_uimm0(&code[0], 8, 1);
    cvtf_gpr(&code[4], 0, 0, 0, 0, 9);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Intervening instruction breaks adjacency.
    ldr_w_uimm0(&code[0], 8, 1);
    movz_x(&code[4], 5, 1, 0);
    cvtf_gpr(&code[8], 0, 0, 0, 0, 8);
    assert(run_reg_dead(code, 12, 8) == 0);
}

// FMOV (general), GPR -> FPR: fmov Sd, Wn / fmov Dd, Xn.
static void fmov_s_from_w(uint8_t out[4], unsigned rd, unsigned rn)
{
    write_le32(out, 0x1E270000u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void fmov_d_from_x(uint8_t out[4], unsigned rd, unsigned rn)
{
    write_le32(out, 0x9E670000u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// SCVTF/UCVTF (scalar, from GPR) from raw fields:
//   sf 0011110 0 type 1 00 01 u 000000 Rn Rd
// sf is the source GPR width, dbl the destination precision.
static void cvtf_gpr(uint8_t out[4], unsigned sf, unsigned dbl,
                     unsigned is_unsigned, unsigned rd, unsigned rn)
{
    uint32_t op = 0x1E220000u
        | ((uint32_t)(sf & 1u) << 31)
        | ((dbl & 1u) << 22)
        | ((is_unsigned & 1u) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// Independent transliteration of the ARM pseudocode VFPExpandImm,
// used to cross-check the linter's reverse predicate over all 256
// imm8 values. imm8 = a:b:cd:efgh.
static uint64_t vfp_expand_imm8(unsigned imm8, bool is_double)
{
    uint64_t a = (imm8 >> 7) & 1u;
    uint64_t b = (imm8 >> 6) & 1u;
    uint64_t cd = (imm8 >> 4) & 3u;
    uint64_t efgh = imm8 & 0xFu;
    if (is_double) {
        uint64_t exp = ((b ^ 1u) << 10) | ((b ? 0xFFu : 0x0u) << 2) | cd;
        return (a << 63) | (exp << 52) | (efgh << 48);
    }
    uint64_t exp = ((b ^ 1u) << 7) | ((b ? 0x1Fu : 0x0u) << 2) | cd;
    return (a << 31) | (exp << 23) | (efgh << 19);
}

static void test_mov_fmov_imm_fold(void)
{
    uint8_t code[16];

    // -- Positive: 1.0f's bit pattern built in a GPR and transferred;
    //    the trailing MOV overwrites w8, emitting the deferred
    //    finding (-> fmov s0, #1.0).
    movz_w_hw(&code[0], 8, 0x3f80, 1);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 1);
    assert(run_helper_check(code, 12) == 1);

    // Double via an X transfer: mov x8, #0x3ff0000000000000 ;
    // fmov d0, x8 -> fmov d0, #1.0.
    movz_x(&code[0], 8, 0x3ff0, 3);
    fmov_d_from_x(&code[4], 0, 8);
    movz_x(&code[8], 8, 0, 0);
    assert(run_helper_check(code, 12) == 1);

    // SCVTF of a small constant: mov w8, #5 ; scvtf d0, w8
    // -> fmov d0, #5.0.
    movz_w(&code[0], 8, 5);
    cvtf_gpr(&code[4], 0, 1, 0, 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // UCVTF: mov w8, #3 ; ucvtf s1, w8 -> fmov s1, #3.0.
    movz_w(&code[0], 8, 3);
    cvtf_gpr(&code[4], 0, 0, 1, 1, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // Negative constant via MOVN: mov w8, #-3 ; scvtf s0, w8
    // -> fmov s0, #-3.0.
    movn_w(&code[0], 8, 2);
    cvtf_gpr(&code[4], 0, 0, 0, 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // W chain feeding a 64-bit source: the W write zeroed X8[63:32],
    // so the X read is the constant. mov w8, #7 ; scvtf d0, x8.
    movz_w(&code[0], 8, 7);
    cvtf_gpr(&code[4], 1, 1, 0, 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // Conversion boundary: 31 is the largest foldable integer...
    movz_w(&code[0], 8, 31);
    cvtf_gpr(&code[4], 0, 1, 0, 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 1);

    // ...and 32 exceeds the immediate's exponent range.
    movz_w(&code[0], 8, 32);
    cvtf_gpr(&code[4], 0, 1, 0, 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: bit patterns FMOV #imm8 cannot express. --

    // 32.0f: exponent out of range.
    movz_w_hw(&code[0], 8, 0x4200, 1);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // +0.0f and -0.0f: FMOV's immediate cannot encode zero. The +0
    // shape is exactly the zeroing idiom, so the one finding here is
    // check_fp_zero_to_movi's (-> movi d0, #0), not this check's.
    movz_w(&code[0], 8, 0);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 1);
    assert(run_helper_check(code, 12) == 1);

    movz_w_hw(&code[0], 8, 0x8000, 1);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // Infinity and a quiet NaN.
    movz_w_hw(&code[0], 8, 0x7f80, 1);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    movz_w_hw(&code[0], 8, 0x7fc0, 1);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // A fifth fraction bit: 1.03125f = 0x3f840000.
    movz_w_hw(&code[0], 8, 0x3f84, 1);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: width rules. --

    // X chain feeding a W-source transfer.
    movz_x(&code[0], 8, 0x3f80, 1);
    fmov_s_from_w(&code[4], 0, 8);
    movz_x(&code[8], 8, 0, 0);
    assert(run_helper_check(code, 12) == 0);

    // X chain feeding a W-source conversion.
    movz_x(&code[0], 8, 5, 0);
    cvtf_gpr(&code[4], 0, 0, 0, 0, 8);
    movz_x(&code[8], 8, 0, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: chain register mismatch. --

    movz_w_hw(&code[0], 9, 0x3f80, 1);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 1);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: deferred finding discarded when the constant is
    //    read, or on a control transfer, before dying. --

    movz_w_hw(&code[0], 8, 0x3f80, 1);
    fmov_s_from_w(&code[4], 0, 8);
    add_w(&code[8], 2, 8, 3);      // reads w8
    assert(run_helper_check(code, 12) == 0);

    movz_w_hw(&code[0], 8, 0x3f80, 1);
    fmov_s_from_w(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: intervening instruction closes the chain. --

    movz_w_hw(&code[0], 8, 0x3f80, 1);
    add_w(&code[4], 2, 1, 3);
    fmov_s_from_w(&code[8], 0, 8);
    assert(run_helper_check(code, 12) == 0);

    // -- Exhaustive: every one of the 256 imm8 values, expanded by an
    //    independent VFPExpandImm transliteration, folds through the
    //    check. All encodable doubles live in the top halfword and
    //    all encodable singles in W's upper halfword, so each is a
    //    single-MOVZ chain. --
    for (unsigned imm8 = 0; imm8 < 256; imm8++) {
        uint64_t dbits = vfp_expand_imm8(imm8, true);
        assert((dbits & 0xFFFFFFFFFFFFull) == 0);
        movz_x(&code[0], 8, (uint16_t)(dbits >> 48), 3);
        fmov_d_from_x(&code[4], 0, 8);
        movz_x(&code[8], 8, 0, 0);
        assert(run_helper_check(code, 12) == 1);

        uint64_t sbits = vfp_expand_imm8(imm8, false);
        assert((sbits & 0xFFFFu) == 0);
        movz_w_hw(&code[0], 8, (uint16_t)(sbits >> 16), 1);
        fmov_s_from_w(&code[4], 0, 8);
        movz_w(&code[8], 8, 0);
        assert(run_helper_check(code, 12) == 1);
    }
}

// DUP (general): 0 Q 0 01110000 imm5 000011 Rn Rd. imm5's lowest set
// bit picks the element size: 1 = B, 2 = H, 4 = S, 8 = D.
static void dup_gpr(uint8_t out[4], unsigned q, unsigned imm5,
                    unsigned rd, unsigned rn)
{
    uint32_t op = 0x0E000C00u
        | ((uint32_t)(q & 1u) << 30)
        | ((imm5 & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_fp_zero_to_movi(void)
{
    uint8_t code[16];

    // -- Positive, ZR source: one-for-one rewrites that emit
    //    immediately. --

    // fmov s0, wzr -> movi d0, #0.
    fmov_s_from_w(&code[0], 0, 31);
    assert(run_helper_check(code, 4) == 1);

    // fmov d1, xzr.
    fmov_d_from_x(&code[0], 1, 31);
    assert(run_helper_check(code, 4) == 1);

    // scvtf d2, wzr (integer zero -> +0.0).
    cvtf_gpr(&code[0], 0, 1, 0, 2, 31);
    assert(run_helper_check(code, 4) == 1);

    // ucvtf s3, xzr.
    cvtf_gpr(&code[0], 1, 0, 1, 3, 31);
    assert(run_helper_check(code, 4) == 1);

    // dup v4.4s, wzr -> movi v4.4s, #0.
    dup_gpr(&code[0], 1, 4, 4, 31);
    assert(run_helper_check(code, 4) == 1);

    // Half-width and byte arrangements: dup v5.2s / v6.8b, wzr.
    dup_gpr(&code[0], 0, 4, 5, 31);
    assert(run_helper_check(code, 4) == 1);
    dup_gpr(&code[0], 0, 1, 6, 31);
    assert(run_helper_check(code, 4) == 1);

    // dup v7.2d, xzr.
    dup_gpr(&code[0], 1, 8, 7, 31);
    assert(run_helper_check(code, 4) == 1);

    // -- Positive, chain source: mov #0 + transfer defers until the
    //    constant register dies. --

    // mov w8, #0 ; fmov s0, w8 ; mov w8, #1.
    movz_w(&code[0], 8, 0);
    fmov_s_from_w(&code[4], 0, 8);
    movz_w(&code[8], 8, 1);
    assert(run_helper_check(code, 12) == 1);

    // X form: mov x8, #0 ; fmov d0, x8 ; mov x8, #1.
    movz_x(&code[0], 8, 0, 0);
    fmov_d_from_x(&code[4], 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // W chain feeding a 64-bit source: mov w8, #0 ; fmov d0, x8.
    movz_w(&code[0], 8, 0);
    fmov_d_from_x(&code[4], 0, 8);
    movz_w(&code[8], 8, 1);
    assert(run_helper_check(code, 12) == 1);

    // Conversion of the pinned zero: mov w8, #0 ; scvtf d0, w8.
    movz_w(&code[0], 8, 0);
    cvtf_gpr(&code[4], 0, 1, 0, 0, 8);
    movz_w(&code[8], 8, 1);
    assert(run_helper_check(code, 12) == 1);

    // Broadcast of the pinned zero: mov w8, #0 ; dup v0.4s, w8.
    movz_w(&code[0], 8, 0);
    dup_gpr(&code[4], 1, 4, 0, 8);
    movz_w(&code[8], 8, 1);
    assert(run_helper_check(code, 12) == 1);

    // -- Negative: a nonzero chain value is not a zeroing. --

    movz_w(&code[0], 8, 5);
    dup_gpr(&code[4], 1, 4, 0, 8);
    movz_w(&code[8], 8, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: the constant register is read again before dying. --

    movz_w(&code[0], 8, 0);
    fmov_s_from_w(&code[4], 0, 8);
    add_w(&code[8], 1, 8, 2);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: a control transfer discards the deferral. --

    movz_w(&code[0], 8, 0);
    fmov_s_from_w(&code[4], 0, 8);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: an X chain cannot feed a W source. --

    movz_x(&code[0], 8, 0, 0);
    fmov_s_from_w(&code[4], 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: a non-ZR, non-chain source register. --

    dup_gpr(&code[0], 1, 4, 0, 5);
    assert(run_helper_check(code, 4) == 0);

    // -- Negative: intervening instruction closes the chain. --

    movz_w(&code[0], 8, 0);
    add_x(&code[4], 1, 2, 3);
    fmov_s_from_w(&code[8], 0, 8);
    movz_w(&code[12], 8, 1);
    assert(run_helper_check(code, 16) == 0);
}

static void test_extend_cvtf_fold(void)
{
    uint8_t code[16];

    // -- Positive: sxtw x8, w0 ; scvtf d0, x8 ; mov x8, #1 -- the
    //    trailing overwrite proves the extended register dead, so
    //    the deferred finding emits (-> scvtf d0, w0).
    sxtw_x(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 1, 0, 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // Single-precision destination.
    sxtw_x(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 0, 0, 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // Zero-extend + unsigned conversion: mov w8, w0 ; ucvtf d0, x8
    // -> ucvtf d0, w0.
    mov_w_reg(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 1, 1, 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // Zero-extend + SIGNED conversion crosses signedness: the
    // zero-extended value is the unsigned 32-bit value, so the
    // rewrite is ucvtf d0, w0.
    mov_w_reg(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 1, 0, 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // In-place zero-extend (mov w0, w0 is the canonical spelling).
    mov_w_reg(&code[0], 0, 0);
    cvtf_gpr(&code[4], 1, 1, 1, 5, 0);
    movz_x(&code[8], 0, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Negative: a sign-extended source cannot feed the unsigned
    //    conversion (sext of a negative reads as a huge value). --

    sxtw_x(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 1, 1, 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: a W-source conversion never matches (nothing to
    //    narrow). --

    sxtw_x(&code[0], 8, 0);
    cvtf_gpr(&code[4], 0, 1, 0, 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: an X-form MOV is a plain copy, not a widening
    //    extend. --

    mov_x_reg(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 1, 1, 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: the conversion reads a different register. --

    sxtw_x(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 1, 0, 0, 9);
    movz_x(&code[8], 8, 1, 0);
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 12) == 0););

    // -- Negative: the extended register is read again before
    //    dying -- the extend must stay. --

    sxtw_x(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 1, 0, 0, 8);
    add_x(&code[8], 1, 8, 2);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: a control transfer discards the deferral. --

    sxtw_x(&code[0], 8, 0);
    cvtf_gpr(&code[4], 1, 1, 0, 0, 8);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: intervening instruction breaks adjacency. --

    sxtw_x(&code[0], 8, 0);
    add_x(&code[4], 1, 2, 3);
    cvtf_gpr(&code[8], 1, 1, 0, 0, 8);
    movz_x(&code[12], 8, 1, 0);
    assert(run_helper_check(code, 16) == 0);

    // -- Negative: ZR-source extends are degenerate constants. --

    sxtw_x(&code[0], 8, 31);
    cvtf_gpr(&code[4], 1, 1, 0, 0, 8);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);
}

// Integer register-offset load/store from raw fields:
//   size 111000 opc 1 Rm option S 10 Rn Rt
// option 3 is LSL/UXTX (the plain [Rn, Rm{, lsl #s}] form); s=1 sets
// the scale bit (shift by log2 of the access size).
static void ldst_regoff(uint8_t out[4], unsigned size, unsigned opc,
                        unsigned rt, unsigned rn, unsigned rm,
                        unsigned option, unsigned s)
{
    uint32_t op = 0x38200800u
        | ((size & 0x3u) << 30)
        | ((opc & 0x3u) << 22)
        | ((rm & 0x1Fu) << 16)
        | ((option & 0x7u) << 13)
        | ((s & 0x1u) << 12)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static void test_mov_reg_offset_fold(void)
{
    uint8_t code[16];

    // -- Positive, immediate emission: the load's Rt IS the constant
    //    register, so the consumer itself kills the constant. --

    // mov x8, #256 ; ldr x8, [x1, x8] -> ldr x8, [x1, #0x100].
    movz_x(&code[0], 8, 256, 0);
    ldst_regoff(&code[4], 3, 1, 8, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // mov x8, #4 ; ldr x8, [x1, x8, lsl #3] -- scaled index, byte
    // offset 32 -> ldr x8, [x1, #0x20].
    movz_x(&code[0], 8, 4, 0);
    ldst_regoff(&code[4], 3, 1, 8, 1, 8, 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // W-form chain: mov w8, #256 ; ldr w8, [x1, x8] -- the W write
    // zeroed X8[63:32], so the 64-bit index equals the constant.
    movz_w(&code[0], 8, 256);
    ldst_regoff(&code[4], 2, 1, 8, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // Misaligned byte offset -> the unscaled form. mov x8, #3 ;
    // ldr x8, [x1, x8] -> ldur x8, [x1, #3].
    movz_x(&code[0], 8, 3, 0);
    ldst_regoff(&code[4], 3, 1, 8, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // Negative constant (MOVN chain) -> LDUR with a negative offset.
    // mov x8, #-8 ; ldr x8, [x1, x8] -> ldur x8, [x1, #-8].
    movn_x(&code[0], 8, 7, 0);
    ldst_regoff(&code[4], 3, 1, 8, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // Sign-extending load: mov x8, #2 ; ldrsh x8, [x1, x8]
    // -> ldrsh x8, [x1, #2].
    movz_x(&code[0], 8, 2, 0);
    ldst_regoff(&code[4], 1, 2, 8, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // Zero constant folds to the plain [base] form: mov x8, #0 ;
    // ldr x8, [x1, x8] -> ldr x8, [x1]. (Not a consumer of the
    // MOV #0 -> ZR check, whose STR family is unsigned-offset only.)
    movz_x(&code[0], 8, 0, 0);
    ldst_regoff(&code[4], 3, 1, 8, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Positive, deferred: the constant register dies at a later
    //    overwrite before any read. --

    // mov x8, #16 ; ldr x0, [x1, x8] ; mov x8, #1.
    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 1, 0, 1, 8, 3, 0);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // Store consumer: mov x8, #16 ; str x0, [x1, x8] ; mov x8, #1.
    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 0, 0, 1, 8, 3, 0);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // Zero store: mov x8, #16 ; str wzr, [x1, x8] ; mov x8, #1 --
    // Rt = 31 is WZR here (rendered as wzr, not w31), and a store
    // never kills the constant, so it defers like any other.
    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 2, 0, 31, 1, 8, 3, 0);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 1);

    // -- Negative: deferred finding discarded when the constant is
    //    read, or on a control transfer, before dying. --

    // mov x8, #16 ; ldr x0, [x1, x8] ; add x2, x8, x3 -- x8 is read.
    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 1, 0, 1, 8, 3, 0);
    add_x(&code[8], 2, 8, 3);
    assert(run_helper_check(code, 12) == 0);

    // mov x8, #16 ; ldr x0, [x1, x8] ; ret.
    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 1, 0, 1, 8, 3, 0);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);

    // -- Negative: base is the constant register (the rewrite would
    //    still read it). --

    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 1, 0, 8, 8, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: store data is the constant register. --

    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 0, 8, 1, 8, 3, 0);
    movz_x(&code[8], 8, 1, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Positive: the extend options read the constant's low word,
    //    which the chain pins as well (test_mov_reg_offset_ext has
    //    the values). --

    // UXTW option (010).
    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 1, 8, 1, 8, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // SXTW option (110).
    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 1, 8, 1, 8, 6, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negative: offset out of range for every encoding. --

    // mov x8, #0x9000 ; ldr x8, [x1, x8] -- 36864 > 32760.
    movz_x(&code[0], 8, 0x9000, 0);
    ldst_regoff(&code[4], 3, 1, 8, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // mov x8, #0x1001 ; ldrb w8, [x1, x8] -- 4097 exceeds LDRB's
    // scaled imm12 (access size 1) and the unscaled range.
    movz_x(&code[0], 8, 0x1001, 0);
    ldst_regoff(&code[4], 0, 1, 8, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: PRFM (size=11, opc=10) -- Rt is a prefetch
    //    operation, not a destination. --

    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 2, 0, 1, 8, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Negative: index register is not the constant. --

    movz_x(&code[0], 8, 16, 0);
    ldst_regoff(&code[4], 3, 1, 0, 1, 9, 3, 0);
    assert(run_helper_check(code, 8) == 0);
}

// check_ext_mul_widening: a 64-bit multiply of 32-bit extended values,
// one extension deletable, folds to the widening form.
static void sxtw_raw(uint8_t out[4], unsigned rd, unsigned rn)
{
    write_le32(out, 0x93407C00u | (rn << 5) | rd);
}

static void ldrsw_raw(uint8_t out[4], unsigned rt, unsigned rn)
{
    write_le32(out, 0xB9800000u | (rn << 5) | rt);
}

static void test_ext_mul_widening(void)
{
    const char *name = "SXTW/UXTW + MUL foldable to SMULL/UMULL";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    uint8_t code[24];

    // -- Positives. --

    // ART's (long) a * (long) b: sxtw x0, w1 ; sxtw x1, w2 ;
    // mul x0, x0, x1 -> smull x0, w0, w2. The engine knows x0 is
    // sign-extended; the second SXTW goes, its result overwritten next.
    sxtw_raw(&code[0], 0, 1);
    sxtw_raw(&code[4], 1, 2);
    mul_x(&code[8], 0, 0, 1);
    movz_w(&code[12], 1, 0);
    assert(run_named_buffer_check(code, 16, name, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> smull x0, w0, w2") == 0);

    // A constant that fits in 32 bits, the SXTW in place, MUL
    // overwriting it: mov x0, #12 ; sxtw x2, w2 ; mul x2, x2, x0 ->
    // smull x2, w2, w0 (no deferral needed).
    movz_x(&code[0], 0, 12, 0);
    sxtw_raw(&code[4], 2, 2);
    mul_x(&code[8], 2, 2, 0);
    assert(run_named_check(code, 12, name) == 1);

    // MADD with an accumulator, the other operand from LDRSW:
    // ldrsw x3, [x4] ; sxtw x1, w2 ; madd x0, x3, x1, x5 ->
    // smaddl x0, w3, w2, x5.
    ldrsw_raw(&code[0], 3, 4);
    sxtw_raw(&code[4], 1, 2);
    madd_x(&code[8], 0, 3, 1, 5);
    movz_w(&code[12], 1, 0);
    assert(run_named_buffer_check(code, 16, name, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> smaddl x0, w3, w2, x5") == 0);

    // Unsigned: ldr w3, [x4] (zero-extends) ; uxtw x1, w2 ;
    // mul x0, x3, x1 -> umull x0, w3, w2.
    ldr_w_uimm0(&code[0], 3, 4);
    uxtw(&code[4], 1, 2);
    mul_x(&code[8], 0, 3, 1);
    movz_w(&code[12], 1, 0);
    assert(run_named_buffer_check(code, 16, name, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> umull x0, w3, w2") == 0);

    // A gap that leaves x1 and w2 alone.
    sxtw_raw(&code[0], 0, 1);
    sxtw_raw(&code[4], 1, 2);
    movz_w(&code[8], 7, 1);
    mul_x(&code[12], 0, 0, 1);
    movz_w(&code[16], 1, 0);
    assert(run_named_check(code, 20, name) == 1);

    // -- Negatives. --

    // The other operand is an arbitrary 64-bit value.
    sxtw_raw(&code[0], 1, 2);
    mul_x(&code[4], 0, 3, 1);
    movz_w(&code[8], 1, 0);
    assert(run_named_check(code, 12, name) == 0);

    // Mixed kinds: a zero-extended other operand under SXTW.
    ldr_w_uimm0(&code[0], 3, 4);
    sxtw_raw(&code[4], 1, 2);
    mul_x(&code[8], 0, 3, 1);
    movz_w(&code[12], 1, 0);
    assert(run_named_check(code, 16, name) == 0);

    // The extension's result is read again after the multiply.
    sxtw_raw(&code[0], 0, 1);
    sxtw_raw(&code[4], 1, 2);
    mul_x(&code[8], 0, 0, 1);
    mov_x(&code[12], 5, 1);
    assert(run_named_check(code, 16, name) == 0);

    // The extension is the accumulator.
    sxtw_raw(&code[0], 0, 1);
    sxtw_raw(&code[4], 1, 2);
    madd_x(&code[8], 0, 0, 1, 1);
    movz_w(&code[12], 1, 0);
    assert(run_named_check(code, 16, name) == 0);

    // A gap that writes the extension's source: movz w2, #1.
    sxtw_raw(&code[0], 0, 1);
    sxtw_raw(&code[4], 1, 2);
    movz_w(&code[8], 2, 1);
    mul_x(&code[12], 0, 0, 1);
    movz_w(&code[16], 1, 0);
    assert(run_named_check(code, 20, name) == 0);
}

// Encode a logical shifted-register op: base selects the op and width
// (0xAA000000 ORR X, 0xCA000000 EOR X, 0x0A000000 AND W, 0xAA400000
// ORR X with LSR); shift is the imm6 amount.
static void logic_shifted(uint8_t out[4], uint32_t base, unsigned rd,
                          unsigned rn, unsigned rm, unsigned shift)
{
    write_le32(out, base | ((rm & 0x1Fu) << 16) | ((shift & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_ext_shift_discard(void)
{
    const char *name = "extension discarded by logical-op shift is redundant";
    char detail[ARMLINT_FINDING_DETAIL_LEN];
    uint8_t code[24];

    // -- Positives. --

    // Kotlin's packInts: sxtw x0, w0 ; sxtw x1, w2 ;
    // and x1, x1, #0xffffffff ; orr x0, x1, x0, lsl #32. The second
    // extension sits in the gap without evicting the first.
    sxtw_x(&code[0], 0, 0);
    sxtw_x(&code[4], 1, 2);
    write_le32(&code[8], 0x92407C21u);          // and x1, x1, #0xffffffff
    logic_shifted(&code[12], 0xAA000000u, 0, 1, 0, 32);
    assert(run_named_buffer_check(code, 16, name, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> orr x0, x1, x0, lsl #32") == 0);

    // Adjacent EOR from a fresh source: sxtw x3, w4 ;
    // eor x3, x5, x3, lsl #40 -> eor x3, x5, x4, lsl #40.
    sxtw_x(&code[0], 3, 4);
    logic_shifted(&code[4], 0xCA000000u, 3, 5, 3, 40);
    assert(run_named_buffer_check(code, 8, name, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> eor x3, x5, x4, lsl #40") == 0);

    // W-form SXTB, W consumer: lsl #24 leaves only the low byte.
    sxtb_w(&code[0], 6, 7);
    logic_shifted(&code[4], 0x0A000000u, 6, 8, 6, 24);
    assert(run_named_buffer_check(code, 8, name, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> and w6, w8, w7, lsl #24") == 0);

    // Fresh destination, the extension dead after: deferred, then
    // reported with the deletion.
    uxth_w(&code[0], 0, 10);
    logic_shifted(&code[4], 0xAA000000u, 11, 12, 0, 48);
    assert(run_x0_dead(code, 8) == 1);

    // Fresh destination, the extension read again: the consumer-only
    // rewrite, the extension stays.
    sxtw_x(&code[0], 0, 7);
    logic_shifted(&code[4], 0xAA000000u, 8, 9, 0, 32);
    add_x(&code[8], 10, 0, 5);
    movz_x(&code[12], 0, 7, 0);
    assert(run_named_buffer_check(code, 16, name, detail,
                                  sizeof(detail)) == 1);
    assert(strcmp(detail, "-> orr x8, x9, x7, lsl #32 (extend stays)") == 0);

    // -- Negatives. --

    // LSL #31 keeps bit 32 of a SXTW result, a copy of the sign.
    sxtw_x(&code[0], 0, 1);
    logic_shifted(&code[4], 0xAA000000u, 0, 2, 0, 31);
    assert(run_named_check(code, 8, name) == 0);

    // LSR keeps the high bits.
    sxtw_x(&code[0], 0, 1);
    logic_shifted(&code[4], 0xAA400000u, 0, 2, 0, 32);
    assert(run_named_check(code, 8, name) == 0);

    // The extension is also the unshifted operand.
    sxtw_x(&code[0], 0, 1);
    logic_shifted(&code[4], 0xAA000000u, 0, 0, 0, 32);
    assert(run_named_check(code, 8, name) == 0);

    // The source is overwritten in the gap.
    sxtw_x(&code[0], 0, 1);
    movz_w(&code[4], 1, 3);
    logic_shifted(&code[8], 0xAA000000u, 0, 2, 0, 32);
    assert(run_named_check(code, 12, name) == 0);

    // The extension is read in the gap.
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 3, 0, 4);
    logic_shifted(&code[8], 0xAA000000u, 0, 2, 0, 32);
    assert(run_named_check(code, 12, name) == 0);
}

static void test_mul_add_sub_fold(void)
{
    uint8_t code[16];

    // mul x3, x1, x2 ; add x3, x3, x4  -> madd x3, x1, x2, x4.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 3, 3, 4);
    assert(run_helper_check(code, 8) == 1);

    // Commutativity: mul x3, x1, x2 ; add x3, x4, x3.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 3, 4, 3);
    assert(run_helper_check(code, 8) == 1);

    // W form.
    mul_w(&code[0], 3, 1, 2);
    add_w(&code[4], 3, 3, 4);
    assert(run_helper_check(code, 8) == 1);

    // SUB with Rm = mul_rd (xd = xc - xt) -> MSUB.
    mul_x(&code[0], 3, 1, 2);
    sub_x(&code[4], 3, 4, 3);
    assert(run_helper_check(code, 8) == 1);

    // Negative: SUB with Rn = mul_rd (xd = xt - xc) -- NOT foldable
    // because MSUB computes Ra - Rn*Rm, not Rn*Rm - Ra.
    mul_x(&code[0], 3, 1, 2);
    sub_x(&code[4], 3, 3, 4);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADDS (S-variant) -- no flag-setting MADD.
    mul_x(&code[0], 3, 1, 2);
    encode_sr(&code[4], 0xAB000000u, 3, 3, 4);  // ADDS X3, X3, X4
    assert(run_helper_check(code, 8) == 0);

    // Negative: SUBS (S-variant).
    mul_x(&code[0], 3, 1, 2);
    subs_x(&code[4], 3, 4, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: fresh destination with no later kill -- the deferred
    // finding's liveness scan never proves the product dead.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 5, 3, 4);  // writes X5, not X3
    assert(run_helper_check(code, 8) == 0);

    // The same pair with a trailing kill emits the deferred finding:
    // -> madd x5, x1, x2, x4.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 5, 3, 4);
    assert(run_reg_dead(code, 8, 3) == 1);

    // Fresh destination, but the product is read again before dying:
    // discarded.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 5, 3, 4);
    add_x(&code[8], 6, 3, 7);
    assert(run_reg_dead(code, 12, 3) == 0);

    // A factor may be ZR, which the rewrite spells xzr: GNU as refuses
    // x31, which clang takes, and tools/rwfuzz's Linux run found the
    // fold printing it. mul x3, x5, xzr ; add x3, x3, x7 -> madd x3, x5,
    // xzr, x7, and mul x3, x4, xzr ; neg x3, x3 -> mneg x3, x4, xzr.
    {
        char detail[ARMLINT_FINDING_DETAIL_LEN];
        mul_x(&code[0], 3, 5, 31);
        add_x(&code[4], 3, 3, 7);
        detail[0] = '\0';
        assert(run_named_buffer_check(code, 8,
            "MUL + ADD/SUB foldable to MADD/MSUB", detail,
            sizeof(detail)) == 1);
        assert(strcmp(detail, "-> madd x3, x5, xzr, x7") == 0);
        mul_x(&code[0], 3, 4, 31);
        sub_x(&code[4], 3, 31, 3);
        detail[0] = '\0';
        assert(run_named_buffer_check(code, 8, "MUL + NEG foldable to MNEG",
            detail, sizeof(detail)) == 1);
        assert(strcmp(detail, "-> mneg x3, x4, xzr") == 0);
    }

    // ADD whose other operand is XZR is MUL + register copy, not an
    // accumulate; a ZR-accumulator MADD would just respell the MUL.
    // Named, because that ADD is itself a ZR-operand spelling and
    // check_zr_operand_alu reports it -- correctly, and on the very
    // shape this case is built from.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 5, 3, 31);
    assert(run_named_reg_dead(code, 8, 3,
        "MUL + ADD/SUB foldable to MADD/MSUB") == 0);

    // Rd = 31 consumer (dead write) is excluded even with a kill.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 31, 3, 4);
    assert(run_reg_dead(code, 8, 3) == 0);

    // Negative: accumulator == mul_rd (xc == xt aliasing).
    // mul x3, x1, x2 ; add x3, x3, x3.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 3, 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: width mismatch (MUL W, ADD X).
    mul_w(&code[0], 3, 1, 2);
    add_x(&code[4], 3, 3, 4);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADD does not consume mul_rd.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 6, 4, 5);  // X6 = X4 + X5; no read of X3
    assert(run_helper_check(code, 8) == 0);

    // Negative: shifted ADD (imm6 != 0).
    mul_x(&code[0], 3, 1, 2);
    uint32_t op_lsl1 = 0x8B000000u | (3u << 16) | (1u << 10) | (3u << 5) | 3u;
    code[4] = op_lsl1 & 0xff;
    code[5] = (op_lsl1 >> 8) & 0xff;
    code[6] = (op_lsl1 >> 16) & 0xff;
    code[7] = (op_lsl1 >> 24) & 0xff;
    assert(run_helper_check(code, 8) == 0);

    // Negative: intervening instruction breaks adjacency.
    mul_x(&code[0], 3, 1, 2);
    add_x(&code[4], 5, 5, 6);  // unrelated
    add_x(&code[8], 3, 3, 4);
    assert(run_helper_check(code, 12) == 0);

    // Negative: MUL writing XZR (Rd=31) does not open pending.
    mul_x(&code[0], 31, 1, 2);
    add_x(&code[4], 31, 31, 4);  // arbitrary ADD
    assert(run_helper_check(code, 8) == 0);

    // Aliasing of MUL operands with each other: mul x3, x3, x2 (MUL's
    // Rd == Rn == x3). The MADD rewrite reads x3 (pre-MUL value), so
    // sound provided Rd == Rt and xc != Rt.
    mul_x(&code[0], 3, 3, 2);
    add_x(&code[4], 3, 3, 4);
    assert(run_helper_check(code, 8) == 1);

    // MUL with Rn = Rm (square): mul x3, x1, x1 ; add x3, x3, x4
    //                            -> madd x3, x1, x1, x4.
    mul_x(&code[0], 3, 1, 1);
    add_x(&code[4], 3, 3, 4);
    assert(run_helper_check(code, 8) == 1);

    // NEG consumer (sub xt, xzr, xt): folds to MNEG, not MSUB...xzr.
    // mul x3, x1, x2 ; neg x3, x3 -> mneg x3, x1, x2.
    mul_x(&code[0], 3, 1, 2);
    write_le32(&code[4], 0xCB0003E0u | (3u << 16) | 3u);  // neg x3, x3
    assert(run_helper_check(code, 8) == 1);

    // W-form NEG.
    mul_w(&code[0], 3, 1, 2);
    write_le32(&code[4], 0x4B0003E0u | (3u << 16) | 3u);  // neg w3, w3
    assert(run_helper_check(code, 8) == 1);

    // Negative: NEG into a different register with no later kill --
    // the deferred MNEG finding's scan never proves the product dead.
    mul_x(&code[0], 3, 1, 2);
    write_le32(&code[4], 0xCB0003E0u | (3u << 16) | 5u);  // neg x5, x3
    assert(run_helper_check(code, 8) == 0);

    // The same pair with a trailing kill emits the deferred MNEG
    // finding: -> mneg x5, x1, x2.
    mul_x(&code[0], 3, 1, 2);
    write_le32(&code[4], 0xCB0003E0u | (3u << 16) | 5u);  // neg x5, x3
    assert(run_reg_dead(code, 8, 3) == 1);
}

static void test_widening_mul_add_sub_fold(void)
{
    uint8_t code[16];

    // smull x8, w0, w1 ; add x8, x8, x2  -> smaddl x8, w0, w1, x2.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 8, 8, 2);
    assert(run_helper_check(code, 8) == 1);

    // Commutativity: smull x8, w0, w1 ; add x8, x2, x8.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 8, 2, 8);
    assert(run_helper_check(code, 8) == 1);

    // SUB with Rm = product (xd = xc - xt) -> smsubl x8, w0, w1, x2.
    smull_x(&code[0], 8, 0, 1);
    sub_x(&code[4], 8, 2, 8);
    assert(run_helper_check(code, 8) == 1);

    // UMULL + ADD -> umaddl.
    umull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 8, 8, 2);
    assert(run_helper_check(code, 8) == 1);

    // UMULL + SUB (xd = xc - xt) -> umsubl.
    umull_x(&code[0], 8, 0, 1);
    sub_x(&code[4], 8, 2, 8);
    assert(run_helper_check(code, 8) == 1);

    // Aliasing positive: accumulator shares its number with a multiply
    // operand. smull x8, w0, w1 ; add x8, x8, x0 -> smaddl x8, w0, w1, x0.
    // The accumulator reads the full (unmodified) x0; the multiply reads
    // w0, its low half. Sound because x0 is not written between the two.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 8, 8, 0);
    assert(run_helper_check(code, 8) == 1);

    // Aliasing positive: product register aliases a multiply operand.
    // smull x0, w0, w1 ; add x0, x0, x2 -> smaddl x0, w0, w1, x2. The
    // folded SMADDL reads w0 = pre-SMULL low half of x0 (x0 is not
    // modified before the single folded instruction), matching the
    // original sequence.
    smull_x(&code[0], 0, 0, 1);
    add_x(&code[4], 0, 0, 2);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // W-form consumer: the 64-bit product cannot fold into a 32-bit
    // ADD. smull x8, w0, w1 ; add w8, w8, w2.
    smull_x(&code[0], 8, 0, 1);
    add_w(&code[4], 8, 8, 2);
    assert(run_helper_check(code, 8) == 0);

    // SUB with Rn = product (xd = xt - xc) -- NOT foldable: SMSUBL
    // computes Xa - Wn*Wm, not Wn*Wm - Xa.
    smull_x(&code[0], 8, 0, 1);
    sub_x(&code[4], 8, 8, 2);
    assert(run_helper_check(code, 8) == 0);

    // ADDS (S-variant): the long MAC has no flag-setting form.
    smull_x(&code[0], 8, 0, 1);
    encode_sr(&code[4], 0xAB000000u, 8, 8, 2);  // ADDS X8, X8, X2
    assert(run_helper_check(code, 8) == 0);

    // Fresh destination with no later kill -- the deferred finding's
    // liveness scan never proves the product dead.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 9, 8, 2);   // writes X9, not X8
    assert(run_helper_check(code, 8) == 0);

    // The same pair with a trailing kill emits the deferred finding:
    // -> smaddl x9, w0, w1, x2.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 9, 8, 2);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Fresh destination, but the product is read again before dying:
    // discarded.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 9, 8, 2);
    add_x(&code[8], 10, 8, 3);
    assert(run_reg_dead(code, 12, 8) == 0);

    // ADD whose other operand is XZR is a multiply + register copy,
    // not an accumulate; excluded. Named for the same reason as the
    // MUL case above: that ADD is a ZR-operand spelling in its own
    // right.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 9, 8, 31);
    assert(run_named_reg_dead(code, 8, 8,
        "SMULL/UMULL + ADD/SUB foldable to SMADDL/UMADDL") == 0);

    // accumulator == product (xc == xt aliasing): add x8, x8, x8.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 8, 8, 8);
    assert(run_helper_check(code, 8) == 0);

    // ADD does not consume the product.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 6, 4, 5);   // X6 = X4 + X5; no read of X8
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction breaks adjacency.
    smull_x(&code[0], 8, 0, 1);
    add_x(&code[4], 5, 5, 6);   // unrelated
    add_x(&code[8], 8, 8, 2);
    assert(run_helper_check(code, 12) == 0);

    // SMULL writing XZR (Rd=31) does not open pending.
    smull_x(&code[0], 31, 0, 1);
    add_x(&code[4], 31, 31, 2);
    assert(run_helper_check(code, 8) == 0);

    // A real SMADDL (Ra != XZR) is not the SMULL alias, so it does not
    // open the pending state; a following ADD finds nothing to fold.
    smaddl_x(&code[0], 8, 0, 1, 3);   // smaddl x8, w0, w1, x3
    add_x(&code[4], 8, 8, 2);
    assert(run_helper_check(code, 8) == 0);

    // NEG consumer: smull x8, w0, w1 ; neg x8, x8 -> smnegl x8, w0, w1.
    smull_x(&code[0], 8, 0, 1);
    write_le32(&code[4], 0xCB0003E0u | (8u << 16) | 8u);  // neg x8, x8
    assert(run_helper_check(code, 8) == 1);

    // UMULL + NEG -> umnegl.
    umull_x(&code[0], 8, 0, 1);
    write_le32(&code[4], 0xCB0003E0u | (8u << 16) | 8u);  // neg x8, x8
    assert(run_helper_check(code, 8) == 1);

    // Negative: NEG into a different register (product stays live).
    smull_x(&code[0], 8, 0, 1);
    write_le32(&code[4], 0xCB0003E0u | (8u << 16) | 9u);  // neg x9, x8
    assert(run_helper_check(code, 8) == 0);
}

// Encode X-form ADD (shifted-register, LSL #shift). Base 0x8B000000
// carries sf=1, op=0 (ADD), S=0, shifted-register opcode and shift
// type = LSL.
static void add_x_lsl(uint8_t out[4], unsigned rd, unsigned rn,
                      unsigned rm, unsigned shift)
{
    uint32_t op = 0x8B000000u
        | ((rm & 0x1Fu) << 16)
        | ((shift & 0x3Fu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// Encode LDR Xt, [Xn] (unsigned-offset, imm12=0). Base 0xF9400000.
static void ldr_x_uimm0(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0xF9400000u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode LDR Wt, [Xn] (W-form, unsigned-offset, imm12=0). Base 0xB9400000.
static void ldr_w_uimm0(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0xB9400000u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode LDRB Wt, [Xn] (byte load, unsigned-offset, imm12=0). Base 0x39400000.
static void ldrb_w_uimm0(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0x39400000u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode LDRH Wt, [Xn] (halfword load, unsigned-offset, imm12=0). Base 0x79400000.
static void ldrh_w_uimm0(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0x79400000u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode STLR Wt, [Xn] (store-release, zero offset). Base 0x889FFC00;
// size=11 lifts it to the X form, sizes 00/01 to STLRB/STLRH.
static void stlr_w(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0x889FFC00u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static void stlr_x(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0xC89FFC00u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static void stlrb_w(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0x089FFC00u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static void stlrh_w(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0x489FFC00u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode LDAR Wt, [Xn] (load-acquire, zero offset). Base 0x88DFFC00.
static void ldar_w(uint8_t out[4], unsigned rt, unsigned rn)
{
    uint32_t op = 0x88DFFC00u
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode LDR Xt, [Xn, #imm] (X-form, unsigned-offset, scaled imm). Base 0xF9400000.
static void ldr_x_uimm_with(uint8_t out[4], unsigned rt, unsigned rn,
                            unsigned imm12)
{
    uint32_t op = 0xF9400000u
        | ((imm12 & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// LDR Wt, [Xn, #imm] (W-form, unsigned-offset). Base 0xB9400000.
static void ldr_w_uimm_with(uint8_t out[4], unsigned rt, unsigned rn,
                            unsigned imm12)
{
    uint32_t op = 0xB9400000u
        | ((imm12 & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// LDRH Wt, [Xn, #imm] (halfword load, unsigned-offset). Base 0x79400000.
static void ldrh_w_uimm_with(uint8_t out[4], unsigned rt, unsigned rn,
                             unsigned imm12)
{
    uint32_t op = 0x79400000u
        | ((imm12 & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// LDRB Wt, [Xn, #imm] (byte load, unsigned-offset). Base 0x39400000.
static void ldrb_w_uimm_with(uint8_t out[4], unsigned rt, unsigned rn,
                             unsigned imm12)
{
    uint32_t op = 0x39400000u
        | ((imm12 & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static void test_add_ldr_register_offset(void)
{
    uint8_t code[16];

    // Canonical X-form: add x3, x1, x2 ; ldr x3, [x3]
    //                   -> ldr x3, [x1, x2].
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // X-form with LSL #3 (matches X access scale): add x3, x1, x2, lsl #3
    //                                              ; ldr x3, [x3]
    //                                              -> ldr x3, [x1, x2, lsl #3].
    add_x_lsl(&code[0], 3, 1, 2, 3);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // W-form LDR: add x3, x1, x2 ; ldr w3, [x3] -> ldr w3, [x1, x2].
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldr_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // W-form LDR with LSL #2 (matches W access scale):
    // add x3, x1, x2, lsl #2 ; ldr w3, [x3]
    //                        -> ldr w3, [x1, x2, lsl #2].
    add_x_lsl(&code[0], 3, 1, 2, 2);
    ldr_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // LDRB: shift=0 OK.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldrb_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // LDRH with LSL #1 (matches H access scale).
    add_x_lsl(&code[0], 3, 1, 2, 1);
    ldrh_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // Negative: LSL #2 with X access (scale 3) does NOT match.
    add_x_lsl(&code[0], 3, 1, 2, 2);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: LSL #1 with W access (scale 2) does NOT match.
    add_x_lsl(&code[0], 3, 1, 2, 1);
    ldr_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: LSL #3 with B access (scale 0, only 0 allowed) -- not match.
    add_x_lsl(&code[0], 3, 1, 2, 3);
    ldrb_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: LDR base != ADD's Rd.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldr_x_uimm0(&code[4], 3, 5);  // base x5 != x3
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Negative: LDR's Rt != ADD's Rd (would leave Xt alive).
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldr_x_uimm0(&code[4], 7, 3);  // load into x7, not x3
    assert(run_helper_check(code, 8) == 0);

    // Negative: LDR with non-zero immediate offset.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldr_x_uimm_with(&code[4], 3, 3, 1);
    assert(run_helper_check(code, 8) == 0);

    // Negative: SUB instead of ADD (semantics differ -- not a fold).
    sub_x(&code[0], 3, 1, 2);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADDS (S-variant -- writes flags, not pure ADD).
    encode_sr(&code[0], 0xAB000000u, 3, 1, 2);  // ADDS X3, X1, X2
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: W-form ADD (sf=0) -- base register must be X.
    add_w(&code[0], 3, 1, 2);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADD with Rn = XZR (Rn=31 means XZR in shifted-register
    // ADD; folding would change to SP semantics in the LDR).
    add_x_lsl(&code[0], 3, 31, 2, 0);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADD with Rm = XZR (degenerate; not folded). Named:
    // that ADD is a ZR-operand spelling and check_zr_operand_alu
    // reports it, which is exactly what makes it degenerate.
    add_x_lsl(&code[0], 3, 1, 31, 0);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_named_check(code, 8,
        "ADD + LDR foldable to register-offset LDR") == 0);

    // Negative: ADD writing XZR (Rd=31, dead code).
    add_x_lsl(&code[0], 31, 1, 2, 0);
    ldr_x_uimm0(&code[4], 31, 31);
    assert(run_helper_check(code, 8) == 0);

    // Negative: intervening instruction breaks adjacency.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    add_x(&code[4], 5, 5, 6);  // unrelated
    ldr_x_uimm0(&code[8], 3, 3);
    assert(run_helper_check(code, 12) == 0);

    // Negative: LSL #4 (above max useful scale).
    add_x_lsl(&code[0], 3, 1, 2, 4);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: trailing ADD with no following LDR (strict adjacency,
    // not flagged at flush -- the pending state simply expires).
    add_x_lsl(&code[0], 3, 1, 2, 0);
    assert(run_helper_check(code, 4) == 0);

    // Aliasing positive: add x3, x3, x2 ; ldr x3, [x3]
    //   ADD's Rd == Rn. The fold ldr x3, [x3, x2] reads x3's
    //   pre-ADD value as base, matching the original semantics
    //   (the LDR overwrites x3 immediately).
    add_x_lsl(&code[0], 3, 3, 2, 0);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // Aliasing positive: add x3, x1, x3 (Rd == Rm). Same reasoning.
    add_x_lsl(&code[0], 3, 1, 3, 0);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // -- Sign-extending consumers: LDRS* also overwrites the full X
    //    register named by Rt, so the same fold applies with the
    //    LDRS register-offset forms. --

    // add x3, x1, x2 ; ldrsw x3, [x3] -> ldrsw x3, [x1, x2] (flag).
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldrsw_x(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // add x3, x1, x2, lsl #2 ; ldrsw x3, [x3] -- the shift matches
    // LDRSW's 4-byte access scale (flag).
    add_x_lsl(&code[0], 3, 1, 2, 2);
    ldrsw_x(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // add x3, x1, x2, lsl #3 ; ldrsw x3, [x3] -- shift 3 does not
    // match LDRSW's scale (0 or 2 only); no fold.
    add_x_lsl(&code[0], 3, 1, 2, 3);
    ldrsw_x(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // add x3, x1, x2 ; ldrsb w3, [x3] -- the Wt form still overwrites
    // the full X3 (a W write zeros the upper half); flag.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldrsb_w(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // add x3, x1, x2 ; prfm <op #3>, [x3] -- PRFM shares the encoding
    // family (size=11, opc=10) but its Rt is a prefetch operation,
    // not a destination, so the address register stays live; no fold.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    encode_ldr_imm(&code[4], 0xF9800000u, 3, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Store consumers and fresh-destination loads: no Rt overwrite
    //    proves the address register dead, so emission defers through
    //    the forward register-liveness scan; run_reg_dead appends the
    //    kill that lets the deferred finding emit. --

    // add x3, x1, x2 ; str x0, [x3] ; (x3 dies)
    //   -> str x0, [x1, x2] (flag).
    add_x_lsl(&code[0], 3, 1, 2, 0);
    str_x_uimm(&code[4], 0, 3, 0);
    assert(run_reg_dead(code, 8, 3) == 1);

    // Without the kill the address register is never proven dead;
    // the deferred finding is (correctly) not emitted.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    str_x_uimm(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Scaled store: add x3, x1, x2, lsl #3 ; str x0, [x3] ; (x3 dies)
    //   -> str x0, [x1, x2, lsl #3] (flag).
    add_x_lsl(&code[0], 3, 1, 2, 3);
    str_x_uimm(&code[4], 0, 3, 0);
    assert(run_reg_dead(code, 8, 3) == 1);

    // Shift/scale mismatch stays excluded for stores (LSL #2 with an
    // X-size store needs #0 or #3).
    add_x_lsl(&code[0], 3, 1, 2, 2);
    str_x_uimm(&code[4], 0, 3, 0);
    assert(run_reg_dead(code, 8, 3) == 0);

    // Zero store through the computed address: str xzr, [x3] renders
    // the Rt as xzr and folds the same way.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    str_x_uimm(&code[4], 31, 3, 0);
    assert(run_reg_dead(code, 8, 3) == 1);

    // Store data == the address register (str x3, [x3]): the rewrite
    // would read the deleted sum; never folds, kill or no kill.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    str_x_uimm(&code[4], 3, 3, 0);
    assert(run_reg_dead(code, 8, 3) == 0);

    // Fresh-destination load: add x3, x1, x2 ; ldr x7, [x3] ; (x3
    // dies) -> ldr x7, [x1, x2] (flag). The bare pair without the
    // kill is the "Rt != ADD's Rd" negative above.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    ldr_x_uimm0(&code[4], 7, 3);
    assert(run_reg_dead(code, 8, 3) == 1);

    // A read of the address register before the kill keeps it live;
    // the deferred finding is discarded.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    str_x_uimm(&code[4], 0, 3, 0);
    add_x(&code[8], 5, 3, 6);
    assert(run_reg_dead(code, 12, 3) == 0);

    // A control transfer discards the deferral.
    add_x_lsl(&code[0], 3, 1, 2, 0);
    str_x_uimm(&code[4], 0, 3, 0);
    ret_(&code[8]);
    assert(run_helper_check(code, 12) == 0);
}

// Register-offset LDR/STR: size 111 0 00 opc 1 Rm option S 10 Rn Rt.
// Base 0x38200800; opc selects load(01)/store(00), option the index
// extend (3 = LSL/UXTX, 6 = SXTW), S the scale bit.
static void ldr_ro(uint8_t out[4], unsigned size, unsigned opc,
                   unsigned rm, unsigned option, unsigned s,
                   unsigned rn, unsigned rt)
{
    uint32_t op = 0x38200800u
        | ((size & 0x3u) << 30)
        | ((opc & 0x3u) << 22)
        | ((rm & 0x1Fu) << 16)
        | ((option & 0x7u) << 13)
        | ((s & 0x1u) << 12)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static void test_sxtw_ldr_fold(void)
{
    uint8_t code[16];

    // -- Positives. --

    // sxtw x0, w1 ; ldr x0, [x3, x0] -> ldr x0, [x3, w1, sxtw].
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 1, 0, 3, 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // Scaled: sxtw x0, w1 ; ldr x0, [x3, x0, lsl #3].
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 1, 0, 3, 1, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // W load, scaled: sxtw x0, w1 ; ldr w0, [x3, x0, lsl #2].
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 2, 1, 0, 3, 1, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // LDRB / LDRH.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 0, 1, 0, 3, 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 1, 1, 0, 3, 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // SP base: sxtw x0, w1 ; ldr x0, [sp, x0].
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 1, 0, 3, 0, 31, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // Rt != index with no later kill: the SXTW result is never proven
    // dead, so the deferred finding is (correctly) not emitted.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 1, 0, 3, 0, 3, 2);   // ldr x2, [x3, x0]
    assert(run_helper_check(code, 8) == 0);

    // Base == index (ldr x0, [x0, x0]): folding would read the base's
    // pre-SXTW value.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 1, 0, 3, 0, 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // Index already uses the SXTW option (6), not LSL: nothing to fold.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 1, 0, 6, 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Store whose data register IS the index (str x0, [x3, x0]): the
    // rewrite would read the deleted extend's result; never folds,
    // kill or no kill.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 0, 0, 3, 0, 3, 0);
    assert(run_x0_dead(code, 8) == 0);

    // SXTB producer is not a 32->64 index extend.
    sxtb_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 1, 0, 3, 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // SXTW into ZR (Rd=31) does not open.
    sxtw_x(&code[0], 31, 1);
    ldr_ro(&code[4], 3, 1, 0, 3, 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Unsigned-offset LDR (not the register-offset form) does not match.
    sxtw_x(&code[0], 0, 1);
    ldr_x_uimm0(&code[4], 0, 3);   // ldr x0, [x3]
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Intervening instruction expires the pending SXTW.
    sxtw_x(&code[0], 0, 1);
    movz_x(&code[4], 5, 1, 0);
    ldr_ro(&code[8], 3, 1, 0, 3, 0, 3, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- Sign-extending consumers: the LDRS* register-offset forms
    //    take the same SXTW index option, and the load still
    //    overwrites the index register. --

    // sxtw x0, w1 ; ldrsw x0, [x3, x0, lsl #2]
    //   -> ldrsw x0, [x3, w1, sxtw #2] (flag).
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 2, 2, 0, 3, 1, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxtw x0, w1 ; ldrsb w0, [x3, x0] -- the Wt form zeros the upper
    // half, still overwriting the index; flag.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 0, 3, 0, 3, 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // sxtw x0, w1 ; prfm <op #0>, [x3, x0] -- PRFM's Rt is a prefetch
    // operation, not a destination; the index stays live. No fold.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 2, 0, 3, 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // -- Store consumers and fresh-destination loads: no Rt overwrite
    //    proves the index dead, so emission defers through the forward
    //    register-liveness scan until the appended kill. --

    // sxtw x0, w1 ; str x5, [x3, x0] ; (x0 dies)
    //   -> str x5, [x3, w1, sxtw] (flag).
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 0, 0, 3, 0, 3, 5);
    assert(run_x0_dead(code, 8) == 1);

    // Scaled W store: sxtw x0, w1 ; str w5, [x3, x0, lsl #2] ;
    // (x0 dies) -> str w5, [x3, w1, sxtw #2] (flag).
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 2, 0, 0, 3, 1, 3, 5);
    assert(run_x0_dead(code, 8) == 1);

    // Without the kill the index is never proven dead; no finding.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 0, 0, 3, 0, 3, 5);
    assert(run_helper_check(code, 8) == 0);

    // Fresh-destination load: sxtw x0, w1 ; ldr x2, [x3, x0] ;
    // (x0 dies) -> ldr x2, [x3, w1, sxtw] (flag). The bare pair is
    // the no-kill negative above.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 1, 0, 3, 0, 3, 2);
    assert(run_x0_dead(code, 8) == 1);

    // A read of the index before the kill keeps it live.
    sxtw_x(&code[0], 0, 1);
    ldr_ro(&code[4], 3, 0, 0, 3, 0, 3, 5);
    add_x(&code[8], 6, 0, 7);
    assert(run_x0_dead(code, 12) == 0);
}

static void test_index_ldr_fold_kinds(void)
{
    // The producers beyond SXTW, FP/SIMD accesses, and the
    // extended-register ADD under check_add_ldr_register_offset.
    static const char *const ZL =
        "zero-extend + register-offset LDR foldable into the load";
    static const char *const ZS =
        "zero-extend + register-offset STR foldable into the store";
    static const char *const IL =
        "index shift + register-offset LDR foldable into the load";
    static const char *const IS =
        "index shift + register-offset STR foldable into the store";
    static const char *const SL =
        "SXTW + register-offset LDR foldable into the load";
    static const char *const AL =
        "ADD + LDR foldable to register-offset LDR";
    static const char *const AS =
        "ADD + STR foldable to register-offset STR";
    const struct {
        const char *name;
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov w9, w1 ; ldr x9, [x2, x9]: the load kills the index
        { ZL, { 0x2A0103E9u, 0xF8696849u }, 2, 1,
          "-> ldr x9, [x2, w1, uxtw]" },
        // mov w9, w9 ; ldrb w9, [x8, x9]: V8's in-place form
        { ZL, { 0x2A0903E9u, 0x38696909u }, 2, 1,
          "-> ldrb w9, [x8, w9, uxtw]" },
        // ubfx x9, x1, #0, #32 ; ldr x3, [x21, x9, lsl #3] ; mov x9,
        // #0xd1ed: SpiderMonkey's wasm heap access
        { ZL, { 0xD3407C29u, 0xF8697AA3u, 0xD29A3DA9u }, 3, 1,
          "-> ldr x3, [x21, w1, uxtw #3]" },
        // ubfx x9, x1, #0, #32 ; ldr x3, [x21, x9, lsl #3]: nothing
        // proves x9 dead
        { ZL, { 0xD3407C29u, 0xF8697AA3u }, 2, 0, NULL },
        // mov w9, w1 ; str d0, [sp, x9, lsl #3] ; mov x9, #0xd1ed
        { ZS, { 0x2A0103E9u, 0xFC297BE0u, 0xD29A3DA9u }, 3, 1,
          "-> str d0, [sp, w1, uxtw #3]" },
        // mov w9, w1 ; ldr q0, [x2, x9, lsl #4] ; mov x9, #0xd1ed
        { ZL, { 0x2A0103E9u, 0x3CE97840u, 0xD29A3DA9u }, 3, 1,
          "-> ldr q0, [x2, w1, uxtw #4]" },
        // mov w9, w1 ; ldr x9, [x2, x9, sxtx]: SXTX reads the same 64
        // bits as LSL
        { ZL, { 0x2A0103E9u, 0xF869E849u }, 2, 1,
          "-> ldr x9, [x2, w1, uxtw]" },
        // mov w9, w1 ; str w9, [x2, x9] ; mov x9, #0xd1ed: the store
        // writes the extended value
        { ZS, { 0x2A0103E9u, 0xB8296849u, 0xD29A3DA9u }, 3, 0, NULL },
        // mov w9, w1 ; ldr x9, [x9, x9]: the base is the index register
        { ZL, { 0x2A0103E9u, 0xF8696929u }, 2, 0, NULL },
        // mov x9, x1 ; ldr x9, [x2, x9]: a 64-bit copy extends nothing
        { ZL, { 0xAA0103E9u, 0xF8696849u }, 2, 0, NULL },
        // mov w9, wzr ; ldr x9, [x2, x9]: a zero, not an index
        { ZL, { 0x2A1F03E9u, 0xF8696849u }, 2, 0, NULL },
        // mov w9, w1 ; ldr x9, [x2, w9, uxtw]: the access already
        // extends
        { ZL, { 0x2A0103E9u, 0xF8694849u }, 2, 0, NULL },
        // mov w9, w1 ; prfm pldl1keep, [x2, x9] ; mov x9, #0xd1ed
        { ZL, { 0x2A0103E9u, 0xF8A96840u, 0xD29A3DA9u }, 3, 0, NULL },
        // mov w9, w1 ; ldr x3, [x2, x9] ; add x4, x4, x9 ; mov x9,
        // #0xd1ed: x9 is read afterwards
        { ZL, { 0x2A0103E9u, 0xF8696843u, 0x8B090084u, 0xD29A3DA9u }, 4, 0, NULL },
        // lsl x9, x1, #3 ; ldr x9, [x2, x9]
        { IL, { 0xD37DF029u, 0xF8696849u }, 2, 1,
          "-> ldr x9, [x2, x1, lsl #3]" },
        // lsl x9, x9, #2 ; str w3, [x2, x9] ; mov x9, #0xd1ed: shifted
        // in place
        { IS, { 0xD37EF529u, 0xB8296843u, 0xD29A3DA9u }, 3, 1,
          "-> str w3, [x2, x9, lsl #2]" },
        // ubfiz x9, x1, #1, #32 ; ldrsh x9, [x2, x9]
        { IL, { 0xD37F7C29u, 0x78A96849u }, 2, 1,
          "-> ldrsh x9, [x2, w1, uxtw #1]" },
        // sbfiz x9, x1, #3, #32 ; ldr d1, [x2, x9] ; mov x9, #0xd1ed
        { IL, { 0x937D7C29u, 0xFC696841u, 0xD29A3DA9u }, 3, 1,
          "-> ldr d1, [x2, w1, sxtw #3]" },
        // lsl x9, x1, #4 ; ldr q0, [x2, x9] ; mov x9, #0xd1ed
        { IL, { 0xD37CEC29u, 0x3CE96840u, 0xD29A3DA9u }, 3, 1,
          "-> ldr q0, [x2, x1, lsl #4]" },
        // lsl x9, x1, #2 ; ldr x9, [x2, x9]: a shift of 2 under an
        // 8-byte load
        { IL, { 0xD37EF429u, 0xF8696849u }, 2, 0, NULL },
        // lsl x9, x1, #3 ; ldr x9, [x2, x9, lsl #3]: the access scales
        // the shifted index again
        { IL, { 0xD37DF029u, 0xF8697849u }, 2, 0, NULL },
        // lsl w9, w1, #3 ; ldr x9, [x2, x9]: a 32-bit shift wraps
        { IL, { 0x531D7029u, 0xF8696849u }, 2, 0, NULL },
        // ubfiz x9, x1, #3, #16 ; ldr x9, [x2, x9]: a 16-bit field has
        // no extend
        { IL, { 0xD37D3C29u, 0xF8696849u }, 2, 0, NULL },
        // lsl x9, x1, #3 ; ldrb w9, [x2, x9]: a byte access has no scale
        { IL, { 0xD37DF029u, 0x38696849u }, 2, 0, NULL },
        // lsl x9, x1, #3 ; str x9, [x2, x9] ; mov x9, #0xd1ed: the store
        // writes the shifted value
        { IS, { 0xD37DF029u, 0xF8296849u, 0xD29A3DA9u }, 3, 0, NULL },
        // sxtw x9, w1 ; ldr d0, [x2, x9, lsl #3] ; mov x9, #0xd1ed: an
        // FP load
        { SL, { 0x93407C29u, 0xFC697840u, 0xD29A3DA9u }, 3, 1,
          "-> ldr d0, [x2, w1, sxtw #3]" },
        // add x9, x9, w10, uxtw #3 ; ldr x9, [x9]: LLVM's bitset word
        // load
        { AL, { 0x8B2A4D29u, 0xF9400129u }, 2, 1,
          "-> ldr x9, [x9, w10, uxtw #3]" },
        // add x9, x2, w1, sxtw ; ldr w9, [x9]
        { AL, { 0x8B21C049u, 0xB9400129u }, 2, 1,
          "-> ldr w9, [x2, w1, sxtw]" },
        // add x9, sp, x1, lsl #3 ; ldr x9, [x9]: an SP base: the UXTX
        // spelling
        { AL, { 0x8B216FE9u, 0xF9400129u }, 2, 1,
          "-> ldr x9, [sp, x1, lsl #3]" },
        // add x9, x2, w1, sxtw #2 ; str w3, [x9] ; mov x9, #0xd1ed
        { AS, { 0x8B21C849u, 0xB9000123u, 0xD29A3DA9u }, 3, 1,
          "-> str w3, [x2, w1, sxtw #2]" },
        // add x9, x2, w1, uxtw #2 ; ldr x9, [x9]: a shift of 2 under an
        // 8-byte load
        { AL, { 0x8B214849u, 0xF9400129u }, 2, 0, NULL },
        // add x9, x2, w1, uxtb ; ldr x9, [x9]: no byte extend in an
        // address
        { AL, { 0x8B210049u, 0xF9400129u }, 2, 0, NULL },
        // add x9, x2, w1, sxtw #3 ; ldr x9, [x9, #8]: an offset the
        // register form cannot carry
        { AL, { 0x8B21CC49u, 0xF9400529u }, 2, 0, NULL },
        // adds x9, x2, w1, uxtw ; ldr x9, [x9]: the flags are a second
        // result
        { AL, { 0xAB214049u, 0xF9400129u }, 2, 0, NULL },
        // add w9, w2, w1, uxtw ; ldr x9, [x9]: a 32-bit sum
        { AL, { 0x0B214049u, 0xF9400129u }, 2, 0, NULL },
        // add x9, x2, w1, uxtw ; str x9, [x9] ; mov x9, #0xd1ed: the
        // store writes the sum
        { AS, { 0x8B214049u, 0xF9000129u, 0xD29A3DA9u }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("index_ldr_fold_kinds", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_load_narrow(void)
{
    static const char *const N =
        "load + field extract foldable to narrower load";
    const struct {
        const char *name;
        uint32_t words[3];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // ldr w0, [sp, #136] ; and w0, w0, #0xff: SpiderMonkey's wasm
        // baseline
        { N, { 0xB9408BE0u, 0x12001C00u }, 2, 1,
          "-> ldrb w0, [sp, #136]" },
        // ldr w19, [sp, #24] ; lsr w19, w19, #16: the top half is two
        // bytes in
        { N, { 0xB9401BF3u, 0x53107E73u }, 2, 1,
          "-> ldrh w19, [sp, #26]" },
        // ldr x8, [sp] ; ubfx x3, x8, #32, #16 ; mov x8, #1: x8 dies at
        // the MOV
        { N, { 0xF94003E8u, 0xD360BD03u, 0xD2800028u }, 3, 1,
          "-> ldrh w3, [sp, #4]" },
        // ldr x8, [sp] ; ubfx x3, x8, #32, #16: nothing proves x8 dead
        { N, { 0xF94003E8u, 0xD360BD03u }, 2, 0, NULL },
        // ldr w8, [sp] ; asr w8, w8, #24
        { N, { 0xB94003E8u, 0x13187D08u }, 2, 1,
          "-> ldrsb w8, [sp, #3]" },
        // ldr x8, [sp, #8] ; lsr x8, x8, #32
        { N, { 0xF94007E8u, 0xD360FD08u }, 2, 1,
          "-> ldr w8, [sp, #12]" },
        // ldr x8, [sp, #8] ; asr x8, x8, #32
        { N, { 0xF94007E8u, 0x9360FD08u }, 2, 1,
          "-> ldrsw x8, [sp, #12]" },
        // ldr x8, [sp] ; mov w8, w8
        { N, { 0xF94003E8u, 0x2A0803E8u }, 2, 1,
          "-> ldr w8, [sp]" },
        // ldr w8, [sp, #4] ; ubfx w8, w8, #8, #8
        { N, { 0xB94007E8u, 0x53083D08u }, 2, 1,
          "-> ldrb w8, [sp, #5]" },
        // ldur w8, [sp, #-3] ; uxth w8, w8: an unscaled load stays
        // unscaled
        { N, { 0xB85FD3E8u, 0x53003D08u }, 2, 1,
          "-> ldurh w8, [sp, #-3]" },
        // ldr w8, [sp] ; lsr w8, w8, #8 ; nop: 24 bits is no load's
        // width
        { N, { 0xB94003E8u, 0x53087D08u, 0xD503201Fu }, 3, 0, NULL },
        // ldr w8, [sp, #8] ; ubfx w8, w8, #8, #16: an odd halfword
        // offset needs LDURH
        { N, { 0xB9400BE8u, 0x53085D08u }, 2, 1,
          "-> ldurh w8, [sp, #9]" },
        // ldr w8, [sp] ; sxtb x8, w8
        { N, { 0xB94003E8u, 0x93401D08u }, 2, 1,
          "-> ldrsb x8, [sp]" },
        // ldrh w8, [sp, #2] ; lsr w8, w8, #8: the field ends where the
        // load did
        { N, { 0x794007E8u, 0x53087D08u }, 2, 1,
          "-> ldrb w8, [sp, #3]" },
        // ldr w8, [sp] ; lsr x8, x8, #16: an X extract of a W load reads
        // zeros above it
        { N, { 0xB94003E8u, 0xD350FD08u }, 2, 1,
          "-> ldrh w8, [sp, #2]" },
        // ldr w8, [sp] ; asr x8, x8, #24: the sign copied is a zero the
        // load supplied
        { N, { 0xB94003E8u, 0x9358FD08u }, 2, 0, NULL },
        // ldr w8, [sp] ; ubfx w8, w8, #4, #8: not byte-aligned
        { N, { 0xB94003E8u, 0x53042D08u }, 2, 0, NULL },
        // ldr w8, [sp] ; and w8, w8, #0xfff: 12 bits
        { N, { 0xB94003E8u, 0x12002D08u }, 2, 0, NULL },
        // ldrsw x8, [sp] ; and x8, x8, #0xff: only zero-extending loads
        // open
        { N, { 0xB98003E8u, 0x92401D08u }, 2, 0, NULL },
        // ldr w8, [sp, #16380] ; lsr w8, w8, #24: offset 16383 is past
        // LDRB's reach
        { N, { 0xB97FFFE8u, 0x53187D08u }, 2, 0, NULL },
        // ldr w8, [sp], #4 ; and w8, w8, #0xff: a post-indexed load also
        // moves the base
        { N, { 0xB84047E8u, 0x12001D08u }, 2, 0, NULL },
        // ldr w8, [sp, x1] ; and w8, w8, #0xff: a register offset has no
        // room for the byte offset
        { N, { 0xB8616BE8u, 0x12001D08u }, 2, 0, NULL },
        // ldr w8, [x0] ; and w8, w8, #0xff: not the stack: the wide
        // access may be meant to fault
        { N, { 0xB9400008u, 0x12001D08u }, 2, 0, NULL },
        // ldr w8, [x29, #16] ; lsr w8, w8, #16: x29 is not always a
        // frame pointer
        { N, { 0xB94013A8u, 0x53107D08u }, 2, 0, NULL },
        // ldr w8, [sp] ; and w3, w4, #0xff: the extract reads another
        // register
        { N, { 0xB94003E8u, 0x12001C83u }, 2, 0, NULL },
        // ldr w8, [sp] ; ubfx x8, x8, #0, #32: the whole load
        { N, { 0xB94003E8u, 0xD3407D08u }, 2, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_load_narrow", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_extend_cmp_zext_fold(void)
{
    static const char *const E =
        "extend + ADD/SUB foldable to extended-register form";
    static const char *const LV =
        "ADD/SUB of a live extend foldable to extended-register form";
    const struct {
        const char *name;
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov w11, w11 ; add x12, x8, x11 ; mov x11, #1: V8 extends an
        // index in place
        { E, { 0x2A0B03EBu, 0x8B0B010Cu, 0xD280002Bu }, 3, 1,
          "-> add x12, x8, w11, uxtw" },
        // mov w9, w1 ; add x9, x2, x9: the ADD overwrites the extension
        { E, { 0x2A0103E9u, 0x8B090049u }, 2, 1,
          "-> add x9, x2, w1, uxtw" },
        // ubfx x9, x1, #0, #32 ; sub x9, x2, x9, lsl #2
        { E, { 0xD3407C29u, 0xCB090849u }, 2, 1,
          "-> sub x9, x2, w1, uxtw #2" },
        // mov w9, w1 ; add x9, x9, x2: ADD commutes
        { E, { 0x2A0103E9u, 0x8B020129u }, 2, 1,
          "-> add x9, x2, w1, uxtw" },
        // mov w9, w1 ; cmp x2, x9 ; mov x9, #0xd1ed
        { E, { 0x2A0103E9u, 0xEB09005Fu, 0xD29A3DA9u }, 3, 1,
          "-> cmp x2, w1, uxtw" },
        // sxtw x9, w1 ; cmp x2, x9 ; mov x9, #0xd1ed
        { E, { 0x93407C29u, 0xEB09005Fu, 0xD29A3DA9u }, 3, 1,
          "-> cmp x2, w1, sxtw" },
        // sxtw x9, w1 ; cmn x9, x2 ; mov x9, #0xd1ed: CMN commutes
        { E, { 0x93407C29u, 0xAB02013Fu, 0xD29A3DA9u }, 3, 1,
          "-> cmn x2, w1, sxtw" },
        // uxtb w9, w1 ; cmp w2, w9 ; mov x9, #0xd1ed
        { E, { 0x53001C29u, 0x6B09005Fu, 0xD29A3DA9u }, 3, 1,
          "-> cmp w2, w1, uxtb" },
        // sxth x9, w1 ; cmp x2, x9, lsl #1 ; mov x9, #0xd1ed
        { E, { 0x93403C29u, 0xEB09045Fu, 0xD29A3DA9u }, 3, 1,
          "-> cmp x2, w1, sxth #1" },
        // mov w9, w1 ; cmp x9, x2 ; mov x9, #0xd1ed: CMP does not
        // commute
        { E, { 0x2A0103E9u, 0xEB02013Fu, 0xD29A3DA9u }, 3, 0, NULL },
        // mov w9, w1 ; sub x9, x9, x2: nor does SUB
        { E, { 0x2A0103E9u, 0xCB020129u }, 2, 0, NULL },
        // mov w9, w1 ; add w9, w2, w9: a 32-bit ADD never saw the
        // extension
        { E, { 0x2A0103E9u, 0x0B090049u }, 2, 0, NULL },
        // mov x9, x1 ; add x9, x2, x9: a 64-bit copy extends nothing
        { E, { 0xAA0103E9u, 0x8B090049u }, 2, 0, NULL },
        // mov w9, wzr ; add x9, x2, x9: a zero
        { E, { 0x2A1F03E9u, 0x8B090049u }, 2, 0, NULL },
        // mov w9, w1 ; cmp x2, x9, lsl #5 ; mov x9, #0xd1ed: an extended
        // operand shifts by at most 4
        { E, { 0x2A0103E9u, 0xEB09145Fu, 0xD29A3DA9u }, 3, 0, NULL },
        // mov w9, w1 ; cmp xzr, x9 ; mov x9, #0xd1ed: the first operand
        // would become SP
        { E, { 0x2A0103E9u, 0xEB0903FFu, 0xD29A3DA9u }, 3, 0, NULL },
        // mov w9, w1 ; cmp x2, x9: nothing proves x9 dead
        { E, { 0x2A0103E9u, 0xEB09005Fu }, 2, 0, NULL },
        // mov w9, w1 ; cmp x2, x9 ; ret: and a zero-extend left in place
        // is no finding
        { LV, { 0x2A0103E9u, 0xEB09005Fu, 0xD65F03C0u }, 3, 0, NULL },
        // sxtw x9, w1 ; cmp x2, x9 ; ret: a sign-extend left in place is
        // one
        { LV, { 0x93407C29u, 0xEB09005Fu, 0xD65F03C0u }, 3, 1,
          "-> cmp x2, w1, sxtw (extend stays)" },
        // mov w9, w1 ; add x3, x2, x9 ; add x4, x4, x9 ; mov x9,
        // #0xd1ed: x9 is read again
        { E, { 0x2A0103E9u, 0x8B090043u, 0x8B090084u, 0xD29A3DA9u }, 4, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_extend_cmp_zext_fold", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_lsl_fold_compare(void)
{
    static const char *const S =
        "shift foldable into shifted-register form";
    const struct {
        const char *name;
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // lsl x10, x10, #2 ; tst x15, x10 ; mov x10, #0xd1ed: V8 shifts
        // in place and tests
        { S, { 0xD37EF54Au, 0xEA0A01FFu, 0xD29A3DAAu }, 3, 1,
          "-> tst x15, x10, lsl #2" },
        // lsr x9, x1, #3 ; cmn x9, x2 ; mov x9, #0xd1ed: CMN commutes
        { S, { 0xD343FC29u, 0xAB02013Fu, 0xD29A3DA9u }, 3, 1,
          "-> cmn x2, x1, lsr #3" },
        // asr w9, w1, #5 ; cmp w2, w9 ; mov x9, #0xd1ed
        { S, { 0x13057C29u, 0x6B09005Fu, 0xD29A3DA9u }, 3, 1,
          "-> cmp w2, w1, asr #5" },
        // ror x9, x1, #7 ; tst x2, x9 ; mov x9, #0xd1ed: a rotate rides
        // on a logical consumer
        { S, { 0x93C11C29u, 0xEA09005Fu, 0xD29A3DA9u }, 3, 1,
          "-> tst x2, x1, ror #7" },
        // lsl x9, x1, #3 ; tst x9, x2 ; mov x9, #0xd1ed: TST commutes
        { S, { 0xD37DF029u, 0xEA02013Fu, 0xD29A3DA9u }, 3, 1,
          "-> tst x2, x1, lsl #3" },
        // lsl x9, x1, #3 ; cmp x9, x2 ; mov x9, #0xd1ed: CMP does not
        // commute
        { S, { 0xD37DF029u, 0xEB02013Fu, 0xD29A3DA9u }, 3, 0, NULL },
        // ror x9, x1, #7 ; cmp x2, x9 ; mov x9, #0xd1ed: CMP has no
        // rotate
        { S, { 0x93C11C29u, 0xEB09005Fu, 0xD29A3DA9u }, 3, 0, NULL },
        // lsl x9, x1, #3 ; cmp x2, x9: nothing proves x9 dead
        { S, { 0xD37DF029u, 0xEB09005Fu }, 2, 0, NULL },
        // lsl x9, x1, #3 ; cmp x2, x9 ; add x3, x3, x9 ; mov x9,
        // #0xd1ed: x9 is read again
        { S, { 0xD37DF029u, 0xEB09005Fu, 0x8B090063u, 0xD29A3DA9u }, 4, 0, NULL },
        // lsl w9, w1, #3 ; cmp x2, x9 ; mov x9, #0xd1ed: a 32-bit shift
        // under a 64-bit compare
        { S, { 0x531D7029u, 0xEB09005Fu, 0xD29A3DA9u }, 3, 0, NULL },
        // lsl x9, x1, #3 ; cmp x9, x9 ; mov x9, #0xd1ed: both operands
        // are the shift
        { S, { 0xD37DF029u, 0xEB09013Fu, 0xD29A3DA9u }, 3, 0, NULL },
        // lsl x9, x1, #3 ; cmp xzr, x9 ; mov x9, #0xd1ed: NEGS into ZR,
        // not an operand to shift under
        { S, { 0xD37DF029u, 0xEB0903FFu, 0xD29A3DA9u }, 3, 0, NULL },
        // lsl x9, x1, #3 ; cmp x2, x9, lsl #1 ; mov x9, #0xd1ed: the
        // compare already shifts
        { S, { 0xD37DF029u, 0xEB09045Fu, 0xD29A3DA9u }, 3, 0, NULL },
        // lsl x9, x1, #3 ; bics xzr, x2, x9 ; mov x9, #0xd1ed: BICS into
        // ZR has no alias
        { S, { 0xD37DF029u, 0xEA29005Fu, 0xD29A3DA9u }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_lsl_fold_compare", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_sext_lsl_sbfiz(void)
{
    static const char *const S =
        "sign-extend + LSL foldable into SBFIZ";
    const struct {
        const char *name;
        uint32_t words[3];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // sxtw x0, w0 ; lsl x0, x0, #8: SpiderMonkey's wasm code
        { S, { 0x93407C00u, 0xD378DC00u }, 2, 1,
          "-> sbfiz x0, x0, #8, #32" },
        // sxtb w9, w1 ; lsl w9, w9, #3
        { S, { 0x13001C29u, 0x531D7129u }, 2, 1,
          "-> sbfiz w9, w1, #3, #8" },
        // sxth x9, w1 ; lsl x9, x9, #60: only four bits of the field
        // stay in the register
        { S, { 0x93403C29u, 0xD3440D29u }, 2, 1,
          "-> sbfiz x9, x1, #60, #4" },
        // sxtw x9, w1 ; add x3, x3, #1 ; lsl x9, x9, #2: an unrelated
        // instruction between
        { S, { 0x93407C29u, 0x91000463u, 0xD37EF529u }, 3, 1,
          "-> sbfiz x9, x1, #2, #32" },
        // sxtb w9, w1 ; lsl x9, x9, #3: the W extension cleared the top
        // half the X shift reads
        { S, { 0x13001C29u, 0xD37DF129u }, 2, 0, NULL },
        // sxtw x9, w1 ; lsl x3, x9, #3: the shift is not in place
        { S, { 0x93407C29u, 0xD37DF123u }, 2, 0, NULL },
        // sxtw x9, w1 ; add x3, x3, x9 ; lsl x9, x9, #2: the extension
        // is read first
        { S, { 0x93407C29u, 0x8B090063u, 0xD37EF529u }, 3, 0, NULL },
        // sxtw x9, wzr ; lsl x9, x9, #2: a zero
        { S, { 0x93407FE9u, 0xD37EF529u }, 2, 0, NULL },
        // sxtw x9, w1 ; lsr x9, x9, #2: a right shift
        { S, { 0x93407C29u, 0xD342FD29u }, 2, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_sext_lsl_sbfiz", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_copy_branch_fold(void)
{
    static const char *const C =
        "register copy + CBZ/TBZ foldable to a branch on the source";
    const struct {
        const char *name;
        uint32_t words[6];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov w9, w3 ; cbnz w9, 1f; mov x9, #0xd1ed ; ret ; 1: mov x9,
        // #0xd1ed ; ret: Ion's copy before a test
        { C, { 0x2A0303E9u, 0x35000069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 1,
          "-> cbnz w3, 0x10 (drop mov w9, w3)" },
        // mov x9, x3 ; cbz x9, 1f; mov x9, #0xd1ed ; ret ; 1: mov x9,
        // #0xd1ed ; ret
        { C, { 0xAA0303E9u, 0xB4000069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 1,
          "-> cbz x3, 0x10 (drop mov x9, x3)" },
        // mov w9, w3 ; cbz x9, 1f; mov x9, #0xd1ed ; ret ; 1: mov x9,
        // #0xd1ed ; ret: the W copy cleared the top half
        { C, { 0x2A0303E9u, 0xB4000069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 1,
          "-> cbz w3, 0x10 (drop mov w9, w3)" },
        // mov x9, x3 ; cbz w9, 1f; mov x9, #0xd1ed ; ret ; 1: mov x9,
        // #0xd1ed ; ret
        { C, { 0xAA0303E9u, 0x34000069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 1,
          "-> cbz w3, 0x10 (drop mov x9, x3)" },
        // mov x9, x3 ; tbnz x9, #40, 1f; mov x9, #0xd1ed ; ret ; 1: mov
        // x9, #0xd1ed ; ret
        { C, { 0xAA0303E9u, 0xB7400069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 1,
          "-> tbnz x3, #40, 0x10 (drop mov x9, x3)" },
        // mov w9, w3 ; tbz w9, #5, 1f; mov x9, #0xd1ed ; ret ; 1: mov
        // x9, #0xd1ed ; ret
        { C, { 0x2A0303E9u, 0x36280069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 1,
          "-> tbz w3, #5, 0x10 (drop mov w9, w3)" },
        // mov w9, w3 ; tbz x9, #40, 1f; mov x9, #0xd1ed ; ret ; 1: mov
        // x9, #0xd1ed ; ret: bit 40 of a W copy is a constant
        { C, { 0x2A0303E9u, 0xB6400069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 0, NULL },
        // mov w9, w3 ; cbnz w9, 1f ; mov x9, #0xd1ed ; ret ; 1: add x2,
        // x2, x9 ; ret: the copy is read at the target
        { C, { 0x2A0303E9u, 0x35000069u, 0xD29A3DA9u, 0xD65F03C0u, 0x8B090042u, 0xD65F03C0u }, 6, 0, NULL },
        // mov w9, w3 ; cbnz w9, 1f ; add x2, x2, x9 ; ret ; 1: mov x9,
        // #0xd1ed ; ret: the copy is read on the fall-through
        { C, { 0x2A0303E9u, 0x35000069u, 0x8B090042u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 0, NULL },
        // mov w9, w3 ; cbnz w4, 1f; mov x9, #0xd1ed ; ret ; 1: mov x9,
        // #0xd1ed ; ret: the branch tests another register
        { C, { 0x2A0303E9u, 0x35000064u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 0, NULL },
        // mov w9, wzr ; cbnz w9, 1f; mov x9, #0xd1ed ; ret ; 1: mov x9,
        // #0xd1ed ; ret: a zero, not a copy
        { C, { 0x2A1F03E9u, 0x35000069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 0, NULL },
        // mov w9, w9 ; cbnz w9, 1f; mov x9, #0xd1ed ; ret ; 1: mov x9,
        // #0xd1ed ; ret: a zero-extend in place
        { C, { 0x2A0903E9u, 0x35000069u, 0xD29A3DA9u, 0xD65F03C0u, 0xD29A3DA9u, 0xD65F03C0u }, 6, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_copy_branch_fold", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_copy_store_fold(void)
{
    static const char *const C =
        "register copy + STR foldable to a store of the source";
    const struct {
        const char *name;
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov w9, w0 ; str w9, [sp, #108] ; mov x9, #0xd1ed:
        // SpiderMonkey's wasm baseline
        { C, { 0x2A0003E9u, 0xB9006FE9u, 0xD29A3DA9u }, 3, 1,
          "-> str w0, [sp, #0x6c]" },
        // mov x9, x0 ; strb w9, [x1, x2] ; mov x9, #0xd1ed
        { C, { 0xAA0003E9u, 0x38226829u, 0xD29A3DA9u }, 3, 1,
          "-> strb w0, [x1, x2]" },
        // mov x9, x0 ; stur x9, [x1, #-8] ; mov x9, #0xd1ed
        { C, { 0xAA0003E9u, 0xF81F8029u, 0xD29A3DA9u }, 3, 1,
          "-> stur x0, [x1, #-8]" },
        // mov x9, x0 ; str x9, [x0] ; mov x9, #0xd1ed: the source may be
        // the base
        { C, { 0xAA0003E9u, 0xF9000009u, 0xD29A3DA9u }, 3, 1,
          "-> str x0, [x0]" },
        // mov w9, w0 ; str w9, [sp, #108]: nothing proves x9 dead
        { C, { 0x2A0003E9u, 0xB9006FE9u }, 2, 0, NULL },
        // mov w9, w0 ; str w9, [sp, #108] ; add x2, x2, x9 ; mov x9,
        // #0xd1ed: the copy is read again
        { C, { 0x2A0003E9u, 0xB9006FE9u, 0x8B090042u, 0xD29A3DA9u }, 4, 0, NULL },
        // mov w9, w0 ; str x9, [sp, #104] ; mov x9, #0xd1ed: an X store
        // of a W copy writes the cleared top half
        { C, { 0x2A0003E9u, 0xF90037E9u, 0xD29A3DA9u }, 3, 0, NULL },
        // mov x9, x0 ; str x9, [x9] ; mov x9, #0xd1ed: the copy is the
        // base
        { C, { 0xAA0003E9u, 0xF9000129u, 0xD29A3DA9u }, 3, 0, NULL },
        // mov x9, x0 ; str x1, [x2, x9] ; mov x9, #0xd1ed: the copy is
        // the index, not the data
        { C, { 0xAA0003E9u, 0xF8296841u, 0xD29A3DA9u }, 3, 0, NULL },
        // mov x9, x0 ; str x9, [x1], #8 ; mov x9, #0xd1ed: a writeback
        // store
        { C, { 0xAA0003E9u, 0xF8008429u, 0xD29A3DA9u }, 3, 0, NULL },
        // mov x9, x0 ; stp x9, x2, [x1] ; mov x9, #0xd1ed: a pair
        { C, { 0xAA0003E9u, 0xA9000829u, 0xD29A3DA9u }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_copy_store_fold", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_ldr_fmov_fold(void)
{
    static const char *const L =
        "LDR + FMOV foldable to FP load";
    const struct {
        const char *name;
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // ldr x9, [sp, #80] ; fmov d0, x9 ; mov x9, #0xd1ed:
        // SpiderMonkey's wasm baseline
        { L, { 0xF9402BE9u, 0x9E670120u, 0xD29A3DA9u }, 3, 1,
          "-> ldr d0, [sp, #0x50]" },
        // ldr w9, [x1, x2] ; fmov s1, w9 ; mov x9, #0xd1ed
        { L, { 0xB8626829u, 0x1E270121u, 0xD29A3DA9u }, 3, 1,
          "-> ldr s1, [x1, x2]" },
        // ldur x9, [x1, #-8] ; fmov d3, x9 ; mov x9, #0xd1ed
        { L, { 0xF85F8029u, 0x9E670123u, 0xD29A3DA9u }, 3, 1,
          "-> ldur d3, [x1, #-8]" },
        // ldr x9, [x9, #8] ; fmov d0, x9 ; mov x9, #0xd1ed: the load's
        // own base
        { L, { 0xF9400529u, 0x9E670120u, 0xD29A3DA9u }, 3, 1,
          "-> ldr d0, [x9, #8]" },
        // ldr x9, [x1, x2, lsl #3] ; fmov d0, x9 ; mov x9, #0xd1ed
        { L, { 0xF8627829u, 0x9E670120u, 0xD29A3DA9u }, 3, 1,
          "-> ldr d0, [x1, x2, lsl #3]" },
        // ldr x9, [sp, #80] ; fmov d0, x9: nothing proves x9 dead
        { L, { 0xF9402BE9u, 0x9E670120u }, 2, 0, NULL },
        // ldr x9, [sp, #80] ; fmov d0, x9 ; add x2, x2, x9 ; mov x9,
        // #0xd1ed: x9 is read again
        { L, { 0xF9402BE9u, 0x9E670120u, 0x8B090042u, 0xD29A3DA9u }, 4, 0, NULL },
        // ldr w9, [sp, #80] ; fmov d0, x9 ; mov x9, #0xd1ed: a word load
        // under a doubleword FMOV
        { L, { 0xB94053E9u, 0x9E670120u, 0xD29A3DA9u }, 3, 0, NULL },
        // ldr x9, [sp, #80] ; fmov s0, w9 ; mov x9, #0xd1ed: the FMOV
        // takes half of the load
        { L, { 0xF9402BE9u, 0x1E270120u, 0xD29A3DA9u }, 3, 0, NULL },
        // ldrsw x9, [sp, #80] ; fmov d0, x9 ; mov x9, #0xd1ed: a sign-
        // extending load
        { L, { 0xB98053E9u, 0x9E670120u, 0xD29A3DA9u }, 3, 0, NULL },
        // ldr x9, [x1], #8 ; fmov d0, x9 ; mov x9, #0xd1ed: a writeback
        // load
        { L, { 0xF8408429u, 0x9E670120u, 0xD29A3DA9u }, 3, 0, NULL },
        // ldr x9, [sp, #80] ; fmov d0, x3 ; mov x9, #0xd1ed: the FMOV
        // reads another register
        { L, { 0xF9402BE9u, 0x9E670060u, 0xD29A3DA9u }, 3, 0, NULL },
        // ldr x9, [sp, #80] ; fmov v0.d[1], x9 ; mov x9, #0xd1ed: the
        // high half, not an FP load
        { L, { 0xF9402BE9u, 0x9EAF0120u, 0xD29A3DA9u }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_ldr_fmov_fold", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_fmov_str_fold(void)
{
    static const char *const F =
        "FMOV + STR foldable to FP store";
    const struct {
        const char *name;
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // fmov x9, d0 ; str x9, [sp, #72] ; mov x9, #0xd1ed:
        // SpiderMonkey's wasm baseline
        { F, { 0x9E660009u, 0xF90027E9u, 0xD29A3DA9u }, 3, 1,
          "-> str d0, [sp, #0x48]" },
        // fmov x9, d0 ; str w9, [x1] ; mov x9, #0xd1ed: the low word of
        // the register
        { F, { 0x9E660009u, 0xB9000029u, 0xD29A3DA9u }, 3, 1,
          "-> str s0, [x1]" },
        // fmov w9, s2 ; strh w9, [x1, x2] ; mov x9, #0xd1ed
        { F, { 0x1E260049u, 0x78226829u, 0xD29A3DA9u }, 3, 1,
          "-> str h2, [x1, x2]" },
        // fmov w9, s2 ; sturb w9, [x1, #-1] ; mov x9, #0xd1ed
        { F, { 0x1E260049u, 0x381FF029u, 0xD29A3DA9u }, 3, 1,
          "-> stur b2, [x1, #-1]" },
        // mov w9, v0.s[0] ; str w9, [sp, #108] ; mov x9, #0xd1ed: lane 0
        { F, { 0x0E043C09u, 0xB9006FE9u, 0xD29A3DA9u }, 3, 1,
          "-> str s0, [sp, #0x6c]" },
        // mov x9, v3.d[0] ; str x9, [x1, #8] ; mov x9, #0xd1ed
        { F, { 0x4E083C69u, 0xF9000429u, 0xD29A3DA9u }, 3, 1,
          "-> str d3, [x1, #8]" },
        // umov w9, v0.h[0] ; strh w9, [x1] ; mov x9, #0xd1ed
        { F, { 0x0E023C09u, 0x79000029u, 0xD29A3DA9u }, 3, 1,
          "-> str h0, [x1]" },
        // fmov x9, d0 ; str x9, [sp, #72]: nothing proves x9 dead
        { F, { 0x9E660009u, 0xF90027E9u }, 2, 0, NULL },
        // fmov w9, s0 ; str x9, [sp, #72] ; mov x9, #0xd1ed: the X store
        // writes zeros the FP register does not hold
        { F, { 0x1E260009u, 0xF90027E9u, 0xD29A3DA9u }, 3, 0, NULL },
        // umov w9, v0.h[0] ; str w9, [x1] ; mov x9, #0xd1ed: 32 bits
        // stored of a 16-bit lane
        { F, { 0x0E023C09u, 0xB9000029u, 0xD29A3DA9u }, 3, 0, NULL },
        // mov w9, v0.s[1] ; str w9, [x1] ; mov x9, #0xd1ed: lane 1 is
        // not the register's low word
        { F, { 0x0E0C3C09u, 0xB9000029u, 0xD29A3DA9u }, 3, 0, NULL },
        // fmov x9, d0 ; str x9, [x9] ; mov x9, #0xd1ed: the register is
        // the base
        { F, { 0x9E660009u, 0xF9000129u, 0xD29A3DA9u }, 3, 0, NULL },
        // fmov x9, d0 ; str x9, [x1], #8 ; mov x9, #0xd1ed: a writeback
        // store
        { F, { 0x9E660009u, 0xF8008429u, 0xD29A3DA9u }, 3, 0, NULL },
        // fmov x9, d0 ; str x9, [sp, #72] ; add x2, x2, x9 ; mov x9,
        // #0xd1ed: x9 is read again
        { F, { 0x9E660009u, 0xF90027E9u, 0x8B090042u, 0xD29A3DA9u }, 4, 0, NULL },
        // fmov x9, v0.d[1] ; str x9, [x1] ; mov x9, #0xd1ed: the high
        // half
        { F, { 0x9EAE0009u, 0xF9000029u, 0xD29A3DA9u }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_fmov_str_fold", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_simd_cmp_zero_deferred(void)
{
    static const char *const V =
        "MOVI #0 + vector compare foldable to compare-with-zero";
    const struct {
        const char *name;
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; ldr q0, [x0]
        { V, { 0x6F00E400u, 0x4EA03423u, 0x3DC00000u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v0.4s, v1.4s ; ldr q0, [x0]: zero
        // first: the condition reverses
        { V, { 0x6F00E400u, 0x4EA13403u, 0x3DC00000u }, 3, 1,
          "-> cmlt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmge v3.16b, v0.16b, v1.16b ; ldr q0, [x0]
        { V, { 0x6F00E400u, 0x4E213C03u, 0x3DC00000u }, 3, 1,
          "-> cmle v3.16b, v1.16b, #0" },
        // movi v0.16b, #0 ; cmeq v0.2d, v0.2d, v1.2d: the compare
        // overwrites the zero
        { V, { 0x4F00E400u, 0x6EE18C00u }, 2, 1,
          "-> cmeq v0.2d, v1.2d, #0" },
        // movi v0.2d, #0 ; fcmgt v31.4s, v0.4s, v1.4s ; ldr q0, [x0]:
        // SpiderMonkey's wasm code
        { V, { 0x6F00E400u, 0x6EA1E41Fu, 0x3DC00000u }, 3, 1,
          "-> fcmlt v31.4s, v1.4s, #0.0" },
        // movi d0, #0 ; fcmge v3.2d, v1.2d, v0.2d ; ldr q0, [x0]
        { V, { 0x2F00E400u, 0x6E60E423u, 0x3DC00000u }, 3, 1,
          "-> fcmge v3.2d, v1.2d, #0.0" },
        // movi v0.4s, #0 ; fcmeq v3.2s, v0.2s, v1.2s ; ldr q0, [x0]
        { V, { 0x4F000400u, 0x0E21E403u, 0x3DC00000u }, 3, 1,
          "-> fcmeq v3.2s, v1.2s, #0.0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s: nothing proves v0
        // dead
        { V, { 0x6F00E400u, 0x4EA03423u }, 2, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; add v4.4s, v4.4s,
        // v0.4s ; ldr q0, [x0]: the zero is read again
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4EA08484u, 0x3DC00000u }, 4, 0, NULL },
        // movi v0.2d, #0 ; cmhi v3.4s, v1.4s, v0.4s ; ldr q0, [x0]: no
        // unsigned compare with zero
        { V, { 0x6F00E400u, 0x6EA03423u, 0x3DC00000u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmhs v3.4s, v0.4s, v1.4s ; ldr q0, [x0]
        { V, { 0x6F00E400u, 0x6EA13C03u, 0x3DC00000u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmeq v3.4s, v0.4s, v0.4s ; ldr q0, [x0]: both
        // operands are the zero
        { V, { 0x6F00E400u, 0x6EA08C03u, 0x3DC00000u }, 3, 0, NULL },
        // movi v0.4s, #1 ; cmgt v3.4s, v1.4s, v0.4s ; ldr q0, [x0]: not
        // a zero
        { V, { 0x4F000420u, 0x4EA03423u, 0x3DC00000u }, 3, 0, NULL },
        // mvni v0.4s, #0 ; cmgt v3.4s, v1.4s, v0.4s ; ldr q0, [x0]: all
        // ones
        { V, { 0x6F000400u, 0x4EA03423u, 0x3DC00000u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt d3, d1, d0 ; ldr q0, [x0]: a scalar
        // compare
        { V, { 0x6F00E400u, 0x5EE03423u, 0x3DC00000u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmtst v3.4s, v1.4s, v0.4s ; ldr q0, [x0]: not
        // a compare with a zero form
        { V, { 0x6F00E400u, 0x4EA08C23u, 0x3DC00000u }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_simd_cmp_zero_deferred", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

// Two deferred findings wait at once, each on its own register
// (defer_dead_mov's slots); with one slot the second fold of each
// case ended the first one's proof.
static void test_deferral_slots(void)
{
    static const char *const N =
        "MOV + ADD/SUB foldable to immediate form";
    const struct {
        uint32_t words[9];
        size_t n;
        int expect;
    } cases[] = {
        // mov w8, #5 ; add w0, w1, w8 ; mov w9, #7 ; sub w2, w3, w9 ;
        // mov w8, #1 ; mov w9, #1: both temporaries overwritten
        { { 0x528000A8u, 0x0B080020u, 0x528000E9u, 0x4B090062u,
            0x52800028u, 0x52800029u }, 6, 2 },
        // mov w8, #5 ; add w0, w1, w8 ; mov w9, #7 ; sub w2, w3, w9 ;
        // mov w9, #1 ; mov w8, #1: in the other order
        { { 0x528000A8u, 0x0B080020u, 0x528000E9u, 0x4B090062u,
            0x52800029u, 0x52800028u }, 6, 2 },
        // mov w8, #5 ; add w0, w1, w8 ; mov w9, #7 ; sub w2, w3, w9 ;
        // ldp w8, w9, [sp]: one instruction settles both
        { { 0x528000A8u, 0x0B080020u, 0x528000E9u, 0x4B090062u,
            0x294027E8u }, 5, 2 },
        // mov w8, #5 ; add w0, w1, w8 ; mov w9, #7 ; sub w2, w3, w9 ;
        // eor w4, w4, w8 ; mov w9, #1 ; mov w8, #1: the first temporary
        // is read again
        { { 0x528000A8u, 0x0B080020u, 0x528000E9u, 0x4B090062u,
            0x4A080084u, 0x52800029u, 0x52800028u }, 7, 1 },
        // mov w8, #5 ; add w0, w1, w8 ; mov w9, #7 ; sub w2, w3, w9 ;
        // eor w4, w4, w9 ; mov w8, #1 ; mov w9, #1: the second is read
        // again
        { { 0x528000A8u, 0x0B080020u, 0x528000E9u, 0x4B090062u,
            0x4A090084u, 0x52800028u, 0x52800029u }, 7, 1 },
        // mov w8, #5 ; add w0, w1, w8 ; mov w9, #7 ; sub w2, w3, w9 ;
        // eor w4, w8, w9 ; mov w8, #1 ; mov w9, #1: both are read again
        { { 0x528000A8u, 0x0B080020u, 0x528000E9u, 0x4B090062u,
            0x4A090104u, 0x52800028u, 0x52800029u }, 7, 0 },
        // mov w8, #5 ; add w0, w1, w8 ; mov w9, #7 ; sub w2, w3, w9 ;
        // mov w8, #1: the second is never overwritten
        { { 0x528000A8u, 0x0B080020u, 0x528000E9u, 0x4B090062u,
            0x52800028u }, 5, 1 },
        // mov w8, #5 ; add w0, w1, w8 ; mov w9, #7 ; sub w2, w3, w9 ;
        // mov w10, #9 ; add w4, w5, w10 ; mov w8, #1 ; mov w9, #1 ; mov
        // w10, #1: three at once: the one that has waited longest gives
        // way
        { { 0x528000A8u, 0x0B080020u, 0x528000E9u, 0x4B090062u,
            0x5280012Au, 0x0B0A00A4u, 0x52800028u, 0x52800029u,
            0x5280002Au }, 9, 2 },
        // mov w8, #5 ; add w0, w1, w8 ; mov w8, #7 ; sub w2, w3, w8 ;
        // mov w8, #1: one register twice: the second MOV settles the
        // first fold
        { { 0x528000A8u, 0x0B080020u, 0x528000E8u, 0x4B080062u,
            0x52800028u }, 5, 2 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t code[36];
        for (size_t k = 0; k < cases[i].n; k++) {
            write_le32(&code[4 * k], cases[i].words[k]);
        }
        int got = run_named_buffer_check(code, cases[i].n * 4u, N, NULL, 0);
        if (got != cases[i].expect) {
            fprintf(stderr, "test_deferral_slots case %zu: %d findings\n",
                    i, got);
            assert(0);
        }
    }
}

// The vector twin of test_deferral_slots: two folds whose temporaries
// await their deaths at once, each fsub + fabs into another register.
static void test_fp_deferral_slots(void)
{
    static const char *const F = "FSUB + FABS foldable to FABD";
    const struct {
        uint32_t words[9];
        size_t n;
        int expect;
    } cases[] = {
        // fsub d0, d1, d2 ; fabs d5, d0 ; fsub d3, d1, d2 ; fabs d6, d3 ;
        // fmov d0, d7 ; fmov d3, d7: both temporaries overwritten
        { { 0x1E623820u, 0x1E60C005u, 0x1E623823u, 0x1E60C066u,
            0x1E6040E0u, 0x1E6040E3u }, 6, 2 },
        // ... fmov d3, d7 ; fmov d0, d7: in the other order
        { { 0x1E623820u, 0x1E60C005u, 0x1E623823u, 0x1E60C066u,
            0x1E6040E3u, 0x1E6040E0u }, 6, 2 },
        // ... ldp d0, d3, [x1]: one instruction settles both
        { { 0x1E623820u, 0x1E60C005u, 0x1E623823u, 0x1E60C066u,
            0x6D400C20u }, 5, 2 },
        // ... fadd d16, d0, d0 ; fmov d3, d7 ; fmov d0, d7: the first
        // temporary is read again
        { { 0x1E623820u, 0x1E60C005u, 0x1E623823u, 0x1E60C066u,
            0x1E602810u, 0x1E6040E3u, 0x1E6040E0u }, 7, 1 },
        // ... fadd d16, d3, d3 ; fmov d0, d7 ; fmov d3, d7: the second
        { { 0x1E623820u, 0x1E60C005u, 0x1E623823u, 0x1E60C066u,
            0x1E632870u, 0x1E6040E0u, 0x1E6040E3u }, 7, 1 },
        // ... fadd d16, d0, d3 ; fmov d0, d7 ; fmov d3, d7: both
        { { 0x1E623820u, 0x1E60C005u, 0x1E623823u, 0x1E60C066u,
            0x1E632810u, 0x1E6040E0u, 0x1E6040E3u }, 7, 0 },
        // ... fmov d0, d7: the second is never overwritten
        { { 0x1E623820u, 0x1E60C005u, 0x1E623823u, 0x1E60C066u,
            0x1E6040E0u }, 5, 1 },
        // ... fsub d4, d1, d2 ; fabs d17, d4 ; fmov d0, d7 ; fmov d3,
        // d7 ; fmov d4, d7: three at once: the one that has waited
        // longest gives way
        { { 0x1E623820u, 0x1E60C005u, 0x1E623823u, 0x1E60C066u,
            0x1E623824u, 0x1E60C091u, 0x1E6040E0u, 0x1E6040E3u,
            0x1E6040E4u }, 9, 2 },
        // fsub d0, d1, d2 ; fabs d5, d0 ; fsub d0, d1, d2 ; fabs d6, d0 ;
        // fmov d0, d7: one register twice: the second FSUB settles the
        // first fold
        { { 0x1E623820u, 0x1E60C005u, 0x1E623820u, 0x1E60C006u,
            0x1E6040E0u }, 5, 2 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("fp_deferral_slots", i, F, cases[i].words,
                        cases[i].n, cases[i].expect, NULL);
    }
}

static void test_vreg_overwrite_forms(void)
{
    static const char *const V =
        "MOVI #0 + vector compare foldable to compare-with-zero";
    const struct {
        const char *name;
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; movi v0.4s, #1: a
        // MOVI ends the zero
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4F000420u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; movi v0.2d,
        // #0xff00ff00ff00ff00
        { V, { 0x6F00E400u, 0x4EA03423u, 0x6F05E540u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; movi v0.8b, #7: a
        // 64-bit arrangement clears the top half
        { V, { 0x6F00E400u, 0x4EA03423u, 0x0F00E4E0u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; movi v0.4s, #0x7f,
        // msl #16
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4F03D7E0u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; movi v0.8h, #1,
        // lsl #8: cmode 1010
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4F00A420u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; mvni v0.4s, #1,
        // lsl #8
        { V, { 0x6F00E400u, 0x4EA03423u, 0x6F002420u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; mvni v0.8h, #1
        { V, { 0x6F00E400u, 0x4EA03423u, 0x6F008420u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; fmov v0.4s, #1.0:
        // the vector FMOV immediate
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4F03F600u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; dup v0.4s, w2
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4E040C40u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; dup v0.2d, x2
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4E080C40u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; dup v0.8h, v2.h[3]
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4E0E0440u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; mov v0.16b, v2.16b
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4EA21C40u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; mov v0.8b, v2.8b
        { V, { 0x6F00E400u, 0x4EA03423u, 0x0EA21C40u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; orr v0.16b,
        // v2.16b, v4.16b
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4EA41C40u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; sshll v0.8h,
        // v2.8b, #0
        { V, { 0x6F00E400u, 0x4EA03423u, 0x0F08A440u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; ushll v0.2d,
        // v2.2s, #5
        { V, { 0x6F00E400u, 0x4EA03423u, 0x2F25A440u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; sshll2 v0.4s,
        // v2.8h, #3: the upper-half form still writes all of v0
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4F13A440u }, 3, 1,
          "-> cmgt v3.4s, v1.4s, #0" },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; orr v0.4s, #1: the
        // ORR immediate keeps the other bits
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4F001420u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; orr v0.8h, #1, lsl
        // #8
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4F00B420u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; bic v0.4s, #1
        { V, { 0x6F00E400u, 0x4EA03423u, 0x6F001420u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; bic v0.8h, #1
        { V, { 0x6F00E400u, 0x4EA03423u, 0x6F009420u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; mov v0.s[1], w2: a
        // lane insert
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4E0C1C40u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; mov v0.s[1],
        // v2.s[0]
        { V, { 0x6F00E400u, 0x4EA03423u, 0x6E0C0440u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; mov v0.16b,
        // v0.16b: a copy of itself
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4EA01C00u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; orr v0.16b,
        // v2.16b, v0.16b
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4EA01C40u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; dup v0.4s, v0.s[1]
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4E0C0400u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; sshll v0.8h,
        // v0.8b, #0
        { V, { 0x6F00E400u, 0x4EA03423u, 0x0F08A400u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; xtn2 v0.16b,
        // v2.8h: a narrowing into the top half
        { V, { 0x6F00E400u, 0x4EA03423u, 0x4E212840u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; bsl v0.16b,
        // v2.16b, v4.16b
        { V, { 0x6F00E400u, 0x4EA03423u, 0x6E641C40u }, 3, 0, NULL },
        // movi v0.2d, #0 ; cmgt v3.4s, v1.4s, v0.4s ; sli v0.4s, v2.4s,
        // #3
        { V, { 0x6F00E400u, 0x4EA03423u, 0x6F235440u }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("test_vreg_overwrite_forms", i, cases[i].name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
    // The vector data-processing forms: after movi v0.2d, #0 ; cmgt
    // v3.4s, v1.4s, v0.4s, each of these as the third instruction ends
    // the zero or does not.
    static const struct {
        uint32_t word;
        int expect;
    } third[] = {
        { 0x4E241C40u, 1 },     // and v0.16b, v2.16b, v4.16b
        { 0x4E641C40u, 1 },     // bic v0.16b, v2.16b, v4.16b
        { 0x0EE41C40u, 1 },     // orn v0.8b, v2.8b, v4.8b
        { 0x6E241C40u, 1 },     // eor v0.16b, v2.16b, v4.16b
        { 0x4EA48440u, 1 },     // add v0.4s, v2.4s, v4.4s
        { 0x6EE48440u, 1 },     // sub v0.2d, v2.2d, v4.2d
        { 0x4F235440u, 1 },     // shl v0.4s, v2.4s, #3
        { 0x6F1D0440u, 1 },     // ushr v0.8h, v2.8h, #3
        { 0x4F770440u, 1 },     // sshr v0.2d, v2.2d, #9
        { 0x6E205840u, 1 },     // mvn v0.16b, v2.16b
        { 0x4EA0B840u, 1 },     // abs v0.4s, v2.4s
        { 0x2E20B840u, 1 },     // neg v0.8b, v2.8b
        { 0x4EA0F840u, 1 },     // fabs v0.4s, v2.4s
        { 0x6EE0F840u, 1 },     // fneg v0.2d, v2.2d
        // EOR's class holds the bitwise selects, which keep bits.
        { 0x6EA41C40u, 0 },     // bit v0.16b, v2.16b, v4.16b
        { 0x6EE41C40u, 0 },     // bif v0.16b, v2.16b, v4.16b
        // Accumulators next to ADD and to the shifts.
        { 0x4EA49440u, 0 },     // mla v0.4s, v2.4s, v4.4s
        { 0x6F3D1440u, 0 },     // usra v0.4s, v2.4s, #3
        { 0x4EA03840u, 0 },     // suqadd v0.4s, v2.4s
        { 0x4EA06840u, 0 },     // sadalp v0.2d, v2.4s
        { 0x4E214840u, 0 },     // sqxtn2 v0.16b, v2.8h
        // The register is a source.
        { 0x4EA48400u, 0 },     // add v0.4s, v0.4s, v4.4s
        { 0x6E201C40u, 0 },     // eor v0.16b, v2.16b, v0.16b
        { 0x4EA0F800u, 0 },     // fabs v0.4s, v0.4s
        // Full writes that are not listed.
        { 0x6F3D2440u, 0 },     // urshr v0.4s, v2.4s, #3
        { 0x4EA49C40u, 0 },     // mul v0.4s, v2.4s, v4.4s
        { 0x5EE48440u, 0 },     // add d0, d2, d4
    };
    for (size_t i = 0; i < sizeof(third) / sizeof(third[0]); i++) {
        const uint32_t words[3] = { 0x6F00E400u, 0x4EA03423u, third[i].word };
        check_word_case("test_vreg_overwrite_forms third", i, V, words, 3,
                        third[i].expect, NULL);
    }
}

// The vector liveness scan follows a direct branch: the register must
// be dead at the target, by a walk that reads words alone
// (classify_word_vreg_liveness). Each case is fsub d0, d1, d2 ; fabs
// d5, d0 and what follows; the fold needs v0 dead.
static void test_vreg_liveness_branches(void)
{
    static const char *const F = "FSUB + FABS foldable to FABD";
    const uint32_t S = 0x1E623820u, A = 0x1E60C005u;
    const struct {
        uint32_t words[6];
        size_t n;
        int expect;
    } cases[] = {
        // b 1f ; nop ; 1: fmov d0, d3
        { { S, A, 0x14000002u, 0xD503201Fu, 0x1E604060u }, 5, 1 },
        // cbz x9, 1f ; fmov d0, d3 ; ret ; 1: fmov d0, d4: both edges
        { { S, A, 0xB4000069u, 0x1E604060u, 0xD65F03C0u, 0x1E604080u }, 6,
          1 },
        // tbz x9, #3, 1f ; nop ; 1: fmov d0, d3: the edges meet
        { { S, A, 0x36180049u, 0xD503201Fu, 0x1E604060u }, 5, 1 },
        // b.eq 1f ; ldr d0, [x1] ; 1: ldr d0, [x2]
        { { S, A, 0x54000040u, 0xFD400020u, 0xFD400040u }, 5, 1 },
        // cbz x9, 1f ; fmov d0, d3 ; ret ; 1: fadd d6, d0, d0: read at
        // the target
        { { S, A, 0xB4000069u, 0x1E604060u, 0xD65F03C0u, 0x1E602806u }, 6,
          0 },
        // b 1f ; 1: ldr q0, [x1]
        { { S, A, 0x14000001u, 0x3DC00020u }, 4, 1 },
        // b 1f ; 1: ldp q7, q0, [x1]: a pair's second register
        { { S, A, 0x14000001u, 0xAD400027u }, 4, 1 },
        // b 1f ; 1: add v0.4s, v2.4s, v4.4s
        { { S, A, 0x14000001u, 0x4EA48440u }, 4, 1 },
        // b 1f ; 1: dup v0.4s, w2
        { { S, A, 0x14000001u, 0x4E040C40u }, 4, 1 },
        // b 1f ; 1: add x0, x0, #1 ; ldr x0, [x1] ; movi v0.2d, #0:
        // general register 0 is not v0
        { { S, A, 0x14000001u, 0x91000400u, 0xF9400020u, 0x6F00E400u }, 6,
          1 },
        // b 1f ; 1: str q0, [x1] ; fmov d0, d3: a store reads
        { { S, A, 0x14000001u, 0x3D800020u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: stp q7, q0, [x1] ; fmov d0, d3
        { { S, A, 0x14000001u, 0xAD000027u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: mla v0.4s, v2.4s, v4.4s ; fmov d0, d3: an
        // accumulator
        { { S, A, 0x14000001u, 0x4EA49440u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: tbl v7.16b, { v31.16b, v0.16b }, v6.16b ; fmov d0,
        // d3: the table's second register is named nowhere
        { { S, A, 0x14000001u, 0x4E0623E7u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: fcvtzs w0, d1 ; fadd d6, d0, d0: the conversion
        // writes w0, not v0
        { { S, A, 0x14000001u, 0x1E780020u, 0x1E602806u }, 5, 0 },
        // b 1f ; 1: fmov x0, d1 ; fadd d6, d0, d0
        { { S, A, 0x14000001u, 0x9E660020u, 0x1E602806u }, 5, 0 },
        // b 1f ; 1: fmov d6, d1 ; fmov d0, d3: the FMOV's opcode bits,
        // zero where a second source would be, are not a read of v0
        { { S, A, 0x14000001u, 0x1E604026u, 0x1E604060u }, 5, 1 },
        // b 1f ; 1: bit v0.16b, v2.16b, v4.16b ; fmov d0, d3: a
        // bitwise select in EOR's class
        { { S, A, 0x14000001u, 0x6EA41C40u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: usra v0.4s, v2.4s, #3 ; fmov d0, d3: an
        // accumulator in USHR's
        { { S, A, 0x14000001u, 0x6F3D1440u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: mul v6.4s, v0.4s, v2.4s ; fmov d0, d3: a read by a
        // form not listed
        { { S, A, 0x14000001u, 0x4EA29C06u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: add v6.4s, v2.4s, v0.4s ; fmov d0, d3: a listed
        // form's second source
        { { S, A, 0x14000001u, 0x4EA08446u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: fmadd d6, d1, d2, d0 ; fmov d0, d3: its third
        { { S, A, 0x14000001u, 0x1F420026u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: fabs d6, d0 ; fmov d0, d3: a one-source form's
        { { S, A, 0x14000001u, 0x1E60C006u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: fcsel d6, d1, d0, eq ; fmov d0, d3
        { { S, A, 0x14000001u, 0x1E600C26u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: dup v6.4s, v0.s[1] ; fmov d0, d3
        { { S, A, 0x14000001u, 0x4E0C0406u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: ushll v6.8h, v0.8b, #1 ; fmov d0, d3
        { { S, A, 0x14000001u, 0x2F09A406u, 0x1E604060u }, 5, 0 },
        // cbz x9, 1f ; fadd d6, d0, d0 ; 1: fmov d0, d3: dead at the
        // target, read on the fall-through
        { { S, A, 0xB4000049u, 0x1E602806u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: ld1 { v0.16b }, [x1]: a structure load, unproven
        { { S, A, 0x14000001u, 0x4C407020u }, 4, 0 },
        // b 1f ; 1: bl 2f ; 2: fmov d0, d3: a call
        { { S, A, 0x14000001u, 0x94000002u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: msr fpcr, x0 ; fmov d0, d3: a system instruction
        { { S, A, 0x14000001u, 0xD51B4400u, 0x1E604060u }, 5, 0 },
        // b 1f ; 1: add z0.b, z1.b, z2.b ; fmov d0, d3: SVE
        { { S, A, 0x14000001u, 0x04220020u, 0x1E604060u }, 5, 0 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("vreg_liveness_branches", i, F, cases[i].words,
                        cases[i].n, cases[i].expect, NULL);
    }
    // 1: fmov d0, d3 ; fsub d0, d1, d2 ; fabs d5, d0 ; b 1b: a loop's
    // back edge
    const uint32_t loop[4] = { 0x1E604060u, S, A, 0x17FFFFFDu };
    check_word_case("vreg_liveness_branches loop", 0, F, loop, 4, 1, NULL);
}

// -m aapcs64 (ARMLINT_FEATURE_AAPCS64): the register-liveness proof
// takes a call as the death of x9..x17 and a return as the death of
// x8..x17. Without the bit every case here stays unproven.
static void test_aapcs64_liveness(void)
{
    static const char *const N =
        "MOV + ADD/SUB foldable to immediate form";
    const struct {
        uint32_t words[5];
        size_t n;
        int expect;
    } cases[] = {
        // mov w9, #5 ; add w0, w1, w9 ; bl .+8: a temporary dies at a
        // call
        { { 0x528000A9u, 0x0B090020u, 0x94000002u }, 3, 1 },
        // mov w15, #5 ; add w0, w1, w15 ; bl .+8
        { { 0x528000AFu, 0x0B0F0020u, 0x94000002u }, 3, 1 },
        // mov w16, #5 ; add w0, w1, w16 ; bl .+8: the veneer scratch
        { { 0x528000B0u, 0x0B100020u, 0x94000002u }, 3, 1 },
        // mov w17, #5 ; add w0, w1, w17 ; blr x3
        { { 0x528000B1u, 0x0B110020u, 0xD63F0060u }, 3, 1 },
        // mov w12, #5 ; add w0, w1, w12 ; blraaz x3
        { { 0x528000ACu, 0x0B0C0020u, 0xD63F087Fu }, 3, 1 },
        // mov w12, #5 ; add w0, w1, w12 ; blraa x3, x4
        { { 0x528000ACu, 0x0B0C0020u, 0xD73F0864u }, 3, 1 },
        // mov w9, #5 ; add w0, w1, w9 ; ret: and at a return
        { { 0x528000A9u, 0x0B090020u, 0xD65F03C0u }, 3, 1 },
        // mov w8, #5 ; add w0, w1, w8 ; ret: x8 means nothing to the
        // caller
        { { 0x528000A8u, 0x0B080020u, 0xD65F03C0u }, 3, 1 },
        // mov w17, #5 ; add w0, w1, w17 ; retaa
        { { 0x528000B1u, 0x0B110020u, 0xD65F0BFFu }, 3, 1 },
        // mov w10, #5 ; add w0, w1, w10 ; retab
        { { 0x528000AAu, 0x0B0A0020u, 0xD65F0FFFu }, 3, 1 },
        // mov w11, #5 ; add w0, w1, w11 ; ret x3
        { { 0x528000ABu, 0x0B0B0020u, 0xD65F0060u }, 3, 1 },
        // mov w9, #5 ; add w0, w1, w9 ; cbz w2, .+8 ; mov w9, #1 ; bl
        // .+8: at a branch target that reaches a call
        { { 0x528000A9u, 0x0B090020u, 0x34000042u, 0x52800029u,
            0x94000002u }, 5, 1 },
        // mov w9, #5 ; add w0, w1, w9 ; b .+8 ; nop ; ret: a jump is
        // followed to its return
        { { 0x528000A9u, 0x0B090020u, 0x14000002u, 0xD503201Fu,
            0xD65F03C0u }, 5, 1 },
        // mov w8, #5 ; add w0, w1, w8 ; bl .+8: x8 carries the indirect-
        // result pointer in
        { { 0x528000A8u, 0x0B080020u, 0x94000002u }, 3, 0 },
        // mov w8, #5 ; add w0, w1, w8 ; blr x3
        { { 0x528000A8u, 0x0B080020u, 0xD63F0060u }, 3, 0 },
        // mov w7, #5 ; add w0, w1, w7 ; bl .+8: an argument
        { { 0x528000A7u, 0x0B070020u, 0x94000002u }, 3, 0 },
        // mov w2, #5 ; add w0, w1, w2 ; ret: a result
        { { 0x528000A2u, 0x0B020020u, 0xD65F03C0u }, 3, 0 },
        // mov w18, #5 ; add w0, w1, w18 ; bl .+8: the platform register
        { { 0x528000B2u, 0x0B120020u, 0x94000002u }, 3, 0 },
        // mov w18, #5 ; add w0, w1, w18 ; ret
        { { 0x528000B2u, 0x0B120020u, 0xD65F03C0u }, 3, 0 },
        // mov w19, #5 ; add w0, w1, w19 ; bl .+8: callee-saved
        { { 0x528000B3u, 0x0B130020u, 0x94000002u }, 3, 0 },
        // mov w28, #5 ; add w0, w1, w28 ; ret
        { { 0x528000BCu, 0x0B1C0020u, 0xD65F03C0u }, 3, 0 },
        // mov x12, #5 ; add x0, x1, x12 ; blr x12: the register called
        // through is read
        { { 0xD28000ACu, 0x8B0C0020u, 0xD63F0180u }, 3, 0 },
        // mov x12, #5 ; add x0, x1, x12 ; blraaz x12
        { { 0xD28000ACu, 0x8B0C0020u, 0xD63F099Fu }, 3, 0 },
        // mov x12, #5 ; add x0, x1, x12 ; blraa x12, x4
        { { 0xD28000ACu, 0x8B0C0020u, 0xD73F0984u }, 3, 0 },
        // mov x12, #5 ; add x0, x1, x12 ; blraa x3, x12: the modifier is
        // read
        { { 0xD28000ACu, 0x8B0C0020u, 0xD73F086Cu }, 3, 0 },
        // mov x12, #5 ; add x0, x1, x12 ; ret x12
        { { 0xD28000ACu, 0x8B0C0020u, 0xD65F0180u }, 3, 0 },
        // mov w9, #5 ; add w0, w1, w9 ; br x3: an indirect jump is not a
        // call
        { { 0x528000A9u, 0x0B090020u, 0xD61F0060u }, 3, 0 },
        // mov w9, #5 ; add w0, w1, w9 ; svc #0: nor is a system call
        { { 0x528000A9u, 0x0B090020u, 0xD4000001u }, 3, 0 },
        // mov w9, #5 ; add w0, w1, w9 ; add w2, w2, w9 ; bl .+8: read
        // before the call
        { { 0x528000A9u, 0x0B090020u, 0x0B090042u, 0x94000002u }, 4, 0 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t code[20];
        for (size_t k = 0; k < cases[i].n; k++) {
            write_le32(&code[4 * k], cases[i].words[k]);
        }
        int with = run_named_features_buffer_check(code, cases[i].n * 4u,
                                                   ARMLINT_FEATURE_AAPCS64, N);
        int without = run_named_buffer_check(code, cases[i].n * 4u, N,
                                             NULL, 0);
        if (with != cases[i].expect || without != 0) {
            fprintf(stderr, "test_aapcs64_liveness case %zu: %d with the "
                    "bit, %d without\n", i, with, without);
            assert(0);
        }
    }
}

static void test_lane_sext_fold(void)
{
    static const char *const F =
        "lane move + sign extension foldable to SMOV";
    const struct {
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // umov w9, v0.b[3] ; sxtb w10, w9 ; mov x9, #0xd1ed
        { { 0x0E073C09u, 0x13001D2Au, 0xD29A3DA9u }, 3, 1,
          "-> smov w10, v0.b[3]" },
        // umov w9, v2.h[1] ; sxth x9, w9: in place
        { { 0x0E063C49u, 0x93403D29u }, 2, 1, "-> smov x9, v2.h[1]" },
        // mov w9, v0.s[1] ; sxtw x10, w9 ; mov x9, #0xd1ed
        { { 0x0E0C3C09u, 0x93407D2Au, 0xD29A3DA9u }, 3, 1,
          "-> smov x10, v0.s[1]" },
        // umov w9, v0.b[0] ; sxtb x9, w9
        { { 0x0E013C09u, 0x93401D29u }, 2, 1, "-> smov x9, v0.b[0]" },
        // mov w9, v0.s[0] ; sxtw x9, w9
        { { 0x0E043C09u, 0x93407D29u }, 2, 1, "-> smov x9, v0.s[0]" },
        // mov x9, v0.d[1] ; sxtw x9, w9: the low word of doubleword 1
        // is word 2
        { { 0x4E183C09u, 0x93407D29u }, 2, 1, "-> smov x9, v0.s[2]" },
        // umov w9, v0.h[3] ; sxtb w10, w9 ; mov x9, #0xd1ed: the low
        // byte of halfword 3 is byte 6
        { { 0x0E0E3C09u, 0x13001D2Au, 0xD29A3DA9u }, 3, 1,
          "-> smov w10, v0.b[6]" },
        // fmov w9, s3 ; sxtw x9, w9: V8's and SpiderMonkey's
        { { 0x1E260069u, 0x93407D29u }, 2, 1, "-> smov x9, v3.s[0]" },
        // fmov w9, s3 ; sxtw x10, w9 ; mov x9, #0xd1ed
        { { 0x1E260069u, 0x93407D2Au, 0xD29A3DA9u }, 3, 1,
          "-> smov x10, v3.s[0]" },
        // fmov w9, s3 ; sxth x9, w9: the register's low halfword
        { { 0x1E260069u, 0x93403D29u }, 2, 1, "-> smov x9, v3.h[0]" },
        // fmov x9, d3 ; sxtw x9, w9
        { { 0x9E660069u, 0x93407D29u }, 2, 1, "-> smov x9, v3.s[0]" },
        // fmov w9, s3 ; sxtw x10, w9: nothing proves x9 dead
        { { 0x1E260069u, 0x93407D2Au }, 2, 0, NULL },
        // fmov x9, v3.d[1] ; sxtw x9, w9: FMOV of the top half is not
        // matched
        { { 0x9EAE0069u, 0x93407D29u }, 2, 0, NULL },
        // umov w9, v0.b[3] ; sxtb w10, w9: nothing proves x9 dead
        { { 0x0E073C09u, 0x13001D2Au }, 2, 0, NULL },
        // umov w9, v0.b[3] ; sxth w10, w9 ; mov x9, #0xd1ed: the
        // halfword's sign bit is the zero extension's
        { { 0x0E073C09u, 0x13003D2Au, 0xD29A3DA9u }, 3, 0, NULL },
        // umov w9, v0.b[3] ; sxtb w10, w11 ; mov x9, #0xd1ed: another
        // register extended
        { { 0x0E073C09u, 0x13001D6Au, 0xD29A3DA9u }, 3, 0, NULL },
        // umov w9, v0.b[3] ; sxtb w10, w9 ; add x2, x2, x9 ; mov x9,
        // #0xd1ed: x9 is read again
        { { 0x0E073C09u, 0x13001D2Au, 0x8B090042u, 0xD29A3DA9u }, 4, 0,
          NULL },
        // umov w9, v0.h[3] ; sbfx w9, w9, #0, #15: not an extension of
        // a whole lane
        { { 0x0E0E3C09u, 0x13003929u }, 2, 0, NULL },
        // umov w9, v0.b[3] ; add x5, x6, x7 ; sxtb w9, w9: not adjacent
        { { 0x0E073C09u, 0x8B0700C5u, 0x13001D29u }, 3, 0, NULL },
        // umov w9, v0.b[3] ; sxtb wzr, w9: the extension is discarded
        { { 0x0E073C09u, 0x13001D3Fu }, 2, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("lane_sext_fold", i, F, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_vector_not_fold(void)
{
    static const char *const F = "vector MVN + AND/ORR foldable to BIC/ORN";
    const struct {
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // mvn v1.16b, v2.16b ; and v1.16b, v3.16b, v1.16b
        { { 0x6E205841u, 0x4E211C61u }, 2, 1,
          "-> bic v1.16b, v3.16b, v2.16b" },
        // mvn v1.16b, v2.16b ; orr v0.16b, v1.16b, v3.16b ; movi v1.2d,
        // #0: the complement first, and dead at the MOVI
        { { 0x6E205841u, 0x4EA31C20u, 0x6F00E401u }, 3, 1,
          "-> orn v0.16b, v3.16b, v2.16b" },
        // mvn v1.8b, v2.8b ; and v1.8b, v1.8b, v3.8b
        { { 0x2E205841u, 0x0E231C21u }, 2, 1, "-> bic v1.8b, v3.8b, v2.8b" },
        // mvn v1.16b, v2.16b ; and v1.8b, v3.8b, v1.8b: a narrower
        // consumer
        { { 0x6E205841u, 0x0E211C61u }, 2, 1, "-> bic v1.8b, v3.8b, v2.8b" },
        // mvn v1.16b, v2.16b ; and v2.16b, v2.16b, v1.16b ; movi v1.2d,
        // #0: the consumer writes the NOT's source, which it read first
        { { 0x6E205841u, 0x4E211C42u, 0x6F00E401u }, 3, 1,
          "-> bic v2.16b, v2.16b, v2.16b" },
        // mvn v1.8b, v2.8b ; and v1.16b, v3.16b, v1.16b: the top half
        // of v1 is zero, not a complement
        { { 0x2E205841u, 0x4E211C61u }, 2, 0, NULL },
        // mvn v1.16b, v1.16b ; and v1.16b, v3.16b, v1.16b: a NOT in
        // place, which the rewrite deletes
        { { 0x6E205821u, 0x4E211C61u }, 2, 1,
          "-> bic v1.16b, v3.16b, v1.16b" },
        // mvn v1.16b, v1.16b ; and v0.16b, v3.16b, v1.16b: and then v1
        // would keep its old value, which nothing proves dead
        { { 0x6E205821u, 0x4E211C60u }, 2, 0, NULL },
        // mvn v1.16b, v2.16b ; and v0.16b, v1.16b, v1.16b ; movi v1.2d,
        // #0: a copy of the complement
        { { 0x6E205841u, 0x4E211C20u, 0x6F00E401u }, 3, 0, NULL },
        // mvn v1.16b, v2.16b ; eor v1.16b, v3.16b, v1.16b: no EON
        { { 0x6E205841u, 0x6E211C61u }, 2, 0, NULL },
        // mvn v1.16b, v2.16b ; bic v1.16b, v3.16b, v1.16b
        { { 0x6E205841u, 0x4E611C61u }, 2, 0, NULL },
        // mvn v1.16b, v2.16b ; and v0.16b, v3.16b, v1.16b: nothing
        // proves v1 dead
        { { 0x6E205841u, 0x4E211C60u }, 2, 0, NULL },
        // mvn v1.16b, v2.16b ; and v0.16b, v3.16b, v1.16b ; add v4.16b,
        // v1.16b, v1.16b ; movi v1.2d, #0: the complement is read again
        { { 0x6E205841u, 0x4E211C60u, 0x4E218424u, 0x6F00E401u }, 4, 0,
          NULL },
        // mvn v1.16b, v2.16b ; add x5, x6, x7 ; and v1.16b, v3.16b,
        // v1.16b: not adjacent
        { { 0x6E205841u, 0x8B0700C5u, 0x4E211C61u }, 3, 0, NULL },
        // mvn v1.16b, v2.16b ; and v1.16b, v3.16b, v4.16b: the
        // complement is not read
        { { 0x6E205841u, 0x4E241C61u }, 2, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("vector_not_fold", i, F, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_vector_sra_fold(void)
{
    static const char *const F =
        "vector shift right + ADD foldable to shift-right-accumulate";
    // movi v1.2d, #0, which ends v1
    const uint32_t K = 0x6F00E401u;
    const struct {
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // ushr v1.4s, v2.4s, #3 ; add v0.4s, v0.4s, v1.4s
        { { 0x6F3D0441u, 0x4EA18400u, K }, 3, 1,
          "-> usra v0.4s, v2.4s, #3" },
        // sshr v1.16b, v2.16b, #7 ; add v0.16b, v1.16b, v0.16b: the
        // shifted value first
        { { 0x4F090441u, 0x4E208420u, K }, 3, 1,
          "-> ssra v0.16b, v2.16b, #7" },
        // urshr v1.2d, v2.2d, #63 ; add v0.2d, v0.2d, v1.2d
        { { 0x6F412441u, 0x4EE18400u, K }, 3, 1,
          "-> ursra v0.2d, v2.2d, #63" },
        // srshr v1.8h, v2.8h, #1 ; add v0.8h, v0.8h, v1.8h
        { { 0x4F1F2441u, 0x4E618400u, K }, 3, 1,
          "-> srsra v0.8h, v2.8h, #1" },
        // ushr v1.4s, v2.4s, #3 ; add v0.2s, v0.2s, v1.2s: a narrower
        // ADD
        { { 0x6F3D0441u, 0x0EA18400u, K }, 3, 1,
          "-> usra v0.2s, v2.2s, #3" },
        // ushr v1.4s, v0.4s, #3 ; add v0.4s, v0.4s, v1.4s: the sum's
        // register shifted
        { { 0x6F3D0401u, 0x4EA18400u, K }, 3, 1,
          "-> usra v0.4s, v0.4s, #3" },
        // ushr v1.4s, v1.4s, #3 ; add v0.4s, v0.4s, v1.4s: a shift in
        // place, which the rewrite deletes
        { { 0x6F3D0421u, 0x4EA18400u, K }, 3, 1,
          "-> usra v0.4s, v1.4s, #3" },
        // ushr v1.2s, v2.2s, #3 ; add v0.4s, v0.4s, v1.4s: the top
        // half of v1 is zero
        { { 0x2F3D0441u, 0x4EA18400u, K }, 3, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; add v0.8h, v0.8h, v1.8h: another
        // lane size
        { { 0x6F3D0441u, 0x4E618400u, K }, 3, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; add v3.4s, v0.4s, v1.4s: the sum goes
        // to a third register
        { { 0x6F3D0441u, 0x4EA18403u, K }, 3, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; add v1.4s, v0.4s, v1.4s: or to the
        // shifted value's
        { { 0x6F3D0441u, 0x4EA18401u }, 2, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; add v0.4s, v0.4s, v1.4s: nothing
        // proves v1 dead
        { { 0x6F3D0441u, 0x4EA18400u }, 2, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; add v0.4s, v0.4s, v1.4s ; mov v4.16b,
        // v1.16b: the shifted value is read again
        { { 0x6F3D0441u, 0x4EA18400u, 0x4EA11C24u, K }, 4, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; sub v0.4s, v0.4s, v1.4s
        { { 0x6F3D0441u, 0x6EA18400u, K }, 3, 0, NULL },
        // shl v1.4s, v2.4s, #3 ; add v0.4s, v0.4s, v1.4s
        { { 0x4F235441u, 0x4EA18400u, K }, 3, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; add x5, x6, x7 ; add v0.4s, v0.4s,
        // v1.4s: not adjacent
        { { 0x6F3D0441u, 0x8B0700C5u, 0x4EA18400u, K }, 4, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; add v0.4s, v1.4s, v1.4s: the shifted
        // value doubled
        { { 0x6F3D0441u, 0x4EA18420u, K }, 3, 0, NULL },
        // ushr v1.4s, v2.4s, #3 ; add v1.4s, v1.4s, v1.4s: and written
        // over itself
        { { 0x6F3D0441u, 0x4EA18421u, K }, 3, 0, NULL },
        // ushr d1, d2, #3 ; add d0, d0, d1: the scalar forms
        { { 0x7F7D0441u, 0x5EE18400u, K }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("vector_sra_fold", i, F, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_vector_shll_fold(void)
{
    static const char *const F =
        "vector USHLL/SSHLL + SHL foldable to one widening shift";
    // movi v1.2d, #0, which ends v1
    const uint32_t K = 0x6F00E401u;
    const struct {
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // uxtl v1.8h, v2.8b ; shl v1.8h, v1.8h, #3
        { { 0x2F08A441u, 0x4F135421u }, 2, 1, "-> ushll v1.8h, v2.8b, #3" },
        // sxtl v1.4s, v2.4h ; shl v0.4s, v1.4s, #15 ; movi v1.2d, #0
        { { 0x0F10A441u, 0x4F2F5420u, K }, 3, 1,
          "-> sshll v0.4s, v2.4h, #15" },
        // ushll v1.8h, v2.8b, #7 ; shl v1.8h, v1.8h, #1: the whole
        // extension shifted out
        { { 0x2F0FA441u, 0x4F115421u }, 2, 1, "-> shll v1.8h, v2.8b, #8" },
        // sshll v1.8h, v2.8b, #7 ; shl v1.8h, v1.8h, #1
        { { 0x0F0FA441u, 0x4F115421u }, 2, 1, "-> shll v1.8h, v2.8b, #8" },
        // uxtl2 v1.2d, v2.4s ; shl v1.2d, v1.2d, #5: the top half
        { { 0x6F20A441u, 0x4F455421u }, 2, 1,
          "-> ushll2 v1.2d, v2.4s, #5" },
        // ushll v1.8h, v2.8b, #2 ; shl v1.8h, v1.8h, #3
        { { 0x2F0AA441u, 0x4F135421u }, 2, 1, "-> ushll v1.8h, v2.8b, #5" },
        // uxtl v1.8h, v1.8b ; shl v1.8h, v1.8h, #3: widened in place,
        // which the rewrite deletes
        { { 0x2F08A421u, 0x4F135421u }, 2, 1, "-> ushll v1.8h, v1.8b, #3" },
        // uxtl v1.2d, v2.2s ; shl v1.2d, v1.2d, #32
        { { 0x2F20A441u, 0x4F605421u }, 2, 1, "-> shll v1.2d, v2.2s, #32" },
        // uxtl v1.8h, v2.8b ; shl v1.8h, v1.8h, #9: bit 7 of the byte
        // is lost
        { { 0x2F08A441u, 0x4F195421u }, 2, 0, NULL },
        // ushll v1.8h, v2.8b, #7 ; shl v1.8h, v1.8h, #2
        { { 0x2F0FA441u, 0x4F125421u }, 2, 0, NULL },
        // uxtl v1.8h, v2.8b ; shl v1.4h, v1.4h, #3: a 64-bit SHL
        // zeroes the top half
        { { 0x2F08A441u, 0x0F135421u }, 2, 0, NULL },
        // uxtl v1.8h, v2.8b ; shl v1.4s, v1.4s, #3: other lanes
        { { 0x2F08A441u, 0x4F235421u }, 2, 0, NULL },
        // uxtl v1.8h, v2.8b ; shl v1.8h, v3.8h, #3: the widened value
        // is not read
        { { 0x2F08A441u, 0x4F135461u }, 2, 0, NULL },
        // uxtl v1.8h, v2.8b ; shl v0.8h, v1.8h, #3: nothing proves v1
        // dead
        { { 0x2F08A441u, 0x4F135420u }, 2, 0, NULL },
        // uxtl v1.8h, v2.8b ; shl v0.8h, v1.8h, #3 ; mov v4.16b,
        // v1.16b ; movi v1.2d, #0: the widened value is read again
        { { 0x2F08A441u, 0x4F135420u, 0x4EA11C24u, K }, 4, 0, NULL },
        // uxtl v1.8h, v2.8b ; add x5, x6, x7 ; shl v1.8h, v1.8h, #3:
        // not adjacent
        { { 0x2F08A441u, 0x8B0700C5u, 0x4F135421u }, 3, 0, NULL },
        // uxtl v1.8h, v2.8b ; ushr v1.8h, v1.8h, #3
        { { 0x2F08A441u, 0x6F1D0421u }, 2, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("vector_shll_fold", i, F, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_index_offset_fold(void)
{
    const char *name = "index shift + ADD + register-offset LDR/STR "
                       "foldable to scaled register offset";
    // KILL overwrites x9: mov x9, #0xd1ed.
    enum { KILL = 0xD29A3DA9u };
    static const struct {
        uint32_t words[5];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // ubfiz x22, x15, #3, #32 ; add x22, x22, #7 ;
        // ldr d1, [x23, x22] ; mov x22, #0 -- V8's FixedDoubleArray
        // load. Without the MOV nothing proves x22 dead.
        { { 0xD37D7DF6u, 0x91001ED6u, 0xFC766AE1u, 0xD2800016u }, 4, 1,
          "-> add x22, x23, #0x7 ; ldr d1, [x22, w15, uxtw #3]" },
        { { 0xD37D7DF6u, 0x91001ED6u, 0xFC766AE1u }, 3, 0, NULL },
        // lsl x12, x13, #2 ; sub x12, x12, #1, lsl #12 ;
        // ldr w12, [x11, x12]: the load kills the index register.
        { { 0xD37EF5ACu, 0xD140058Cu, 0xB86C696Cu }, 3, 1,
          "-> sub x12, x11, #0x1, lsl #12 ; ldr w12, [x12, x13, lsl #2]" },
        // sbfiz x9, x13, #1, #32 ; add x9, x9, #15 ; strh w0, [sp, x9]
        { { 0x937F7DA9u, 0x91003D29u, 0x78296BE0u, KILL }, 4, 1,
          "-> add x9, sp, #0xf ; strh w0, [x9, w13, sxtw #1]" },
        // ubfiz x9, x1, #4, #32 ; add x9, x9, #16 ; ldr q0, [x2, x9]
        { { 0xD37C7C29u, 0x91004129u, 0x3CE96840u, KILL }, 4, 1,
          "-> add x9, x2, #0x10 ; ldr q0, [x9, w1, uxtw #4]" },
        // ubfiz x9, x1, #2, #32 ; add x9, x9, #8 ; ldrsw x3, [x1, x9]
        { { 0xD37E7C29u, 0x91002129u, 0xB8A96823u, KILL }, 4, 1,
          "-> add x9, x1, #0x8 ; ldrsw x3, [x9, w1, uxtw #2]" },
        // A shift of 2 under an 8-byte load.
        { { 0xD37E7C29u, 0x91001D29u, 0xF8696840u, KILL }, 4, 0, NULL },
        // ubfiz x9, x9: the index shifted in place.
        { { 0xD37E7D29u, 0x91001D29u, 0xB8696840u, KILL }, 4, 0, NULL },
        // ldr w0, [x9, x9]: the base is the index register.
        { { 0xD37EF429u, 0x91001D29u, 0xB8696920u, KILL }, 4, 0, NULL },
        // str x9, [x2, x9]: the store writes the sum.
        { { 0xD37DF029u, 0x91001D29u, 0xF8296849u, KILL }, 4, 0, NULL },
        // add x3, x3, x9 reads the sum afterwards.
        { { 0xD37E7C29u, 0x91001D29u, 0xB8696840u, 0x8B090063u, KILL }, 5, 0,
          NULL },
        // An EOR between the ADD and the load.
        { { 0xD37E7C29u, 0x91001D29u, 0xCA050084u, 0xB8696840u, KILL }, 5, 0,
          NULL },
        // ADDS, and an ADD of another register.
        { { 0xD37E7C29u, 0xB1001D29u, 0xB8696840u, KILL }, 4, 0, NULL },
        { { 0xD37E7C29u, 0x91001CC9u, 0xB8696840u, KILL }, 4, 0, NULL },
        // ldr w0, [x2, x9, lsl #2]: the access scales the sum.
        { { 0xD37EF429u, 0x91001D29u, 0xB8697840u, KILL }, 4, 0, NULL },
        // lsl w9, w1, #2 wraps at 32 bits.
        { { 0x531E7429u, 0x91001D29u, 0xB8696840u, KILL }, 4, 0, NULL },
        // prfm pldl1keep, [x2, x9]
        { { 0xD37DF029u, 0x91002129u, 0xF8A96840u, KILL }, 4, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_word_case("index_offset_fold", i, name, cases[i].words, cases[i].n,
                        cases[i].expect, cases[i].detail);
    }
}

static void test_ldr_sext_fold(void)
{
    uint8_t code[12];

    // ldrb w3, [x1] ; sxtb w3, w3 -> ldrsb w3, [x1] (flag).
    ldrb_w(&code[0], 3, 1, 0);
    sxtb_w(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // ldrb w3, [x1] ; sxtb x3, w3 -> ldrsb x3, [x1] (X-form
    // consumer widens to 64 bits; flag).
    ldrb_w(&code[0], 3, 1, 0);
    sxtb_x(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // ldrh w4, [x1, #2] ; sxth w4, w4 -> ldrsh w4, [x1, #2] (flag).
    ldrh_w(&code[0], 4, 1, 1);
    sxth_w(&code[4], 4, 4);
    assert(run_helper_check(code, 8) == 1);

    // ldrh w4, [x1] ; sxth x4, w4 -> ldrsh x4, [x1] (flag).
    ldrh_w(&code[0], 4, 1, 0);
    sxth_x(&code[4], 4, 4);
    assert(run_helper_check(code, 8) == 1);

    // ldr w2, [sp, #4] ; sxtw x2, w2 -> ldrsw x2, [sp, #4] (flag).
    ldr_w(&code[0], 2, 31, 1);
    sxtw_x(&code[4], 2, 2);
    assert(run_helper_check(code, 8) == 1);

    // Negative: threshold above the access width -- sxth after ldrb
    // sign-extends from a bit the load zeroed (a no-op, but not this
    // check's rewrite).
    ldrb_w(&code[0], 3, 1, 0);
    sxth_w(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: threshold below the access width -- the LDRSB rewrite
    // would shrink the 4-byte access to 1 byte.
    ldr_w(&code[0], 2, 1, 0);
    sxtb_w(&code[4], 2, 2);
    assert(run_helper_check(code, 8) == 0);

    // Negative: the sign-extend reads/writes a different register.
    ldrb_w(&code[0], 3, 1, 0);
    sxtb_w(&code[4], 5, 5);
    assert(run_helper_check(code, 8) == 0);

    // Negative: consumer source differs from its destination (not an
    // in-place re-extension of the loaded register).
    ldrb_w(&code[0], 3, 1, 0);
    sxtb_w(&code[4], 4, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: X-form load is full-width -- LDRSW after it would
    // shrink the 8-byte access to 4.
    ldr_x(&code[0], 2, 1, 0);
    sxtw_x(&code[4], 2, 2);
    assert(run_helper_check(code, 8) == 0);

    // Negative: intervening instruction expires the pending load.
    ldrb_w(&code[0], 3, 1, 0);
    movz_w(&code[4], 5, 1);
    sxtb_w(&code[8], 3, 3);
    assert(run_helper_check(code, 12) == 0);

    // -- W-form sign-extending producers: the re-extension to X folds
    //    into the X-form load. --

    // ldrsb w8, [x9] ; sxtb x8, w8 -> ldrsb x8, [x9].
    ldrsb_w(&code[0], 8, 9, 0);
    sxtb_x(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // Threshold above the access width is still exact: bits 8..31 of
    // the LDRSB result are sign copies, so SXTH and SXTW reproduce
    // the X-form load too.
    ldrsb_w(&code[0], 8, 9, 0);
    sxth_x(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    ldrsb_w(&code[0], 8, 9, 0);
    sxtw_x(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // LDRSH with an offset; the offset carries over.
    ldrsh_w(&code[0], 8, 9, 1);  // imm12=1 -> byte offset 2
    sxth_x(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    ldrsh_w(&code[0], 8, 9, 0);
    sxtw_x(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // Negative: threshold below the access width -- bit 7 of a loaded
    // halfword is data, not the sign, so SXTB is not the load's value.
    ldrsh_w(&code[0], 8, 9, 0);
    sxtb_x(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 0);

    // W-form consumer after a W-form sign-extending load is a no-op
    // (not this fold); the redundant-sext check flags it instead, so
    // the count is 1, not 2 -- locking in that the two checks do not
    // double-fire.
    ldrsb_w(&code[0], 8, 9, 0);
    sxtb_w(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // X-form sign-extending producer: already fully extended, so the
    // re-extension is the redundant-sext check's finding alone (1).
    ldrsb_x(&code[0], 8, 9, 0);
    sxtb_x(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // Negative: the re-extension targets a different register (leaves
    // the loaded W register live).
    ldrsb_w(&code[0], 8, 9, 0);
    sxtb_x(&code[4], 10, 8);
    assert(run_helper_check(code, 8) == 0);
}

// Encode NEG Xd, Xm (the SUB Xd, XZR, Xm alias, no shift, non-S).
// Base 0xCB0003E0: sf=1, op=1 (SUB), S=0, class=01011, shift_type=LSL,
// bit 21=0, imm6=0, Rn=31 (XZR).
static void neg_x(uint8_t out[4], unsigned rd, unsigned rs)
{
    uint32_t op = 0xCB0003E0u
        | ((rs & 0x1Fu) << 16)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// Encode NEG Wd, Wm. Base 0x4B0003E0 (sf=0 variant).
static void neg_w(uint8_t out[4], unsigned rd, unsigned rs)
{
    uint32_t op = 0x4B0003E0u
        | ((rs & 0x1Fu) << 16)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// Encode NEGS Xd, Xm (the SUBS Xd, XZR, Xm alias). Base 0xEB0003E0
// adds S=1 to NEG's encoding.
static void negs_x(uint8_t out[4], unsigned rd, unsigned rs)
{
    uint32_t op = 0xEB0003E0u
        | ((rs & 0x1Fu) << 16)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

static void test_neg_add_sub_fold(void)
{
    uint8_t code[16];

    // Canonical X-form, nt in Rm slot:
    //   neg x3, x1 ; add x3, x2, x3 -> sub x3, x2, x1.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 3, 2, 3);
    assert(run_helper_check(code, 8) == 1);

    // Commuted X-form, nt in Rn slot:
    //   neg x3, x1 ; add x3, x3, x2 -> sub x3, x2, x1.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 3, 3, 2);
    assert(run_helper_check(code, 8) == 1);

    // W-form variant.
    neg_w(&code[0], 3, 1);
    add_w(&code[4], 3, 2, 3);
    assert(run_helper_check(code, 8) == 1);

    // SUB consumer with nt in Rm slot:
    //   neg x3, x1 ; sub x3, x2, x3 -> add x3, x2, x1.
    neg_x(&code[0], 3, 1);
    sub_x(&code[4], 3, 2, 3);
    assert(run_helper_check(code, 8) == 1);

    // Negative: SUB with nt in Rn (xd = -xs - xc) -- no single-insn fold.
    neg_x(&code[0], 3, 1);
    sub_x(&code[4], 3, 3, 4);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADDS (S-variant) -- flag definition differs.
    neg_x(&code[0], 3, 1);
    encode_sr(&code[4], 0xAB000000u, 3, 2, 3);  // ADDS X3, X2, X3
    assert(run_helper_check(code, 8) == 0);

    // Negative: SUBS (S-variant).
    neg_x(&code[0], 3, 1);
    subs_x(&code[4], 3, 2, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: fresh destination with no later kill -- the deferred
    // finding's liveness scan never proves the negation dead.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 5, 2, 3);
    assert(run_helper_check(code, 8) == 0);

    // The same pair with a trailing kill emits the deferred finding:
    // -> sub x5, x2, x1.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 5, 2, 3);
    assert(run_reg_dead(code, 8, 3) == 1);

    // Fresh destination, but the negation is read again before dying:
    // discarded.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 5, 2, 3);
    add_x(&code[8], 6, 3, 7);
    assert(run_reg_dead(code, 12, 3) == 0);

    // XZR surviving operand is a double-negation shape (add xd, xzr,
    // xt is a copy of the negation; its fold is NEG, not this one);
    // excluded even with a kill.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 5, 31, 3);
    assert(run_reg_dead(code, 8, 3) == 0);

    // Rd = 31 consumer (dead write) is excluded even with a kill.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 31, 2, 3);
    assert(run_reg_dead(code, 8, 3) == 0);

    // -- CSEL consumers: CSNEG's else-branch is a negation. --

    // Else slot: neg x3, x1 ; csel x3, x2, x3, lt
    //   -> csneg x3, x2, x1, lt (flag; condition carries over).
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 1);

    // Then slot: neg x3, x1 ; csel x3, x3, x2, lt
    //   -> csneg x3, x2, x1, ge (flag; operands swap, condition
    //   inverts).
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 3, 3, 2, 11);
    assert(run_helper_check(code, 8) == 1);

    // W-form, else slot.
    neg_w(&code[0], 3, 1);
    csel_w(&code[4], 3, 2, 3, 8);
    assert(run_helper_check(code, 8) == 1);

    // Fresh destination: the select leaves the negation alive, so
    // emission defers; the appended kill lets it emit
    // (-> csneg x5, x2, x1, eq).
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 5, 2, 3, 0);
    assert(run_reg_dead(code, 8, 3) == 1);

    // Fresh destination without a kill: nothing is emitted.
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 5, 2, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Fresh destination, but the negation is read again before dying:
    // discarded.
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 5, 2, 3, 0);
    add_x(&code[8], 6, 3, 7);
    assert(run_reg_dead(code, 12, 3) == 0);

    // XZR surviving operand folds and renders as xzr:
    // csel x3, xzr, x3, lt -> csneg x3, xzr, x1, lt.
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 3, 31, 3, 11);
    assert(run_helper_check(code, 8) == 1);

    // Both CSEL operands are the negation: check_csel_self's
    // same-operand identity, not this fold (the 1 finding here is
    // csel_self's; ours matching too would make it 2).
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 5, 3, 3, 11);
    assert(run_reg_dead(code, 8, 3) == 1);

    // AL and NV conditions are excluded: the select is unconditional,
    // and the then-slot inversion (AL <-> NV) would still be taken.
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 3, 2, 3, 14);
    assert(run_helper_check(code, 8) == 0);
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 3, 2, 3, 15);
    assert(run_helper_check(code, 8) == 0);

    // Rd = 31 (select discarded) is excluded even with a kill.
    neg_x(&code[0], 3, 1);
    csel_x(&code[4], 31, 2, 3, 11);
    assert(run_reg_dead(code, 8, 3) == 0);

    // Width mismatch (X-form NEG, W-form CSEL).
    neg_x(&code[0], 3, 1);
    csel_w(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 0);

    // CSINC (op2 = 01) is not CSEL: its else-branch is Rm+1, not a
    // negation.
    neg_x(&code[0], 3, 1);
    write_le32(&code[4], 0x9A800400u | (3u << 16) | (11u << 12)
        | (2u << 5) | 3u);      // csinc x3, x2, x3, lt
    assert(run_helper_check(code, 8) == 0);

    // NEGS producer (flag-setting) does not open the pending state.
    write_le32(&code[0], 0xEB0103E3u);  // negs x3, x1
    csel_x(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 0);

    // Negative: accumulator equals nt (xc == xt aliasing).
    //   neg x3, x1 ; add x3, x3, x3 (= -2*x1, not foldable as 1 insn).
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 3, 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: width mismatch (NEG W, ADD X).
    neg_w(&code[0], 3, 1);
    add_x(&code[4], 3, 2, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADD does not consume nt at all.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 6, 4, 5);
    assert(run_helper_check(code, 8) == 0);

    // Negative: shifted ADD consumer (imm6 != 0).
    neg_x(&code[0], 3, 1);
    {
        uint32_t op_lsl1 = 0x8B000000u
            | (3u << 16) | (1u << 10) | (2u << 5) | 3u;  // add x3, x2, x3, lsl #1
        write_le32(&code[4], op_lsl1);
    }
    assert(run_helper_check(code, 8) == 0);

    // Negative: intervening instruction breaks adjacency.
    neg_x(&code[0], 3, 1);
    add_x(&code[4], 5, 5, 6);
    add_x(&code[8], 3, 2, 3);
    assert(run_helper_check(code, 12) == 0);

    // Negative: NEGS (S-variant producer) -- flag-setting NEG, excluded.
    negs_x(&code[0], 3, 1);
    add_x(&code[4], 3, 2, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: NEG writes XZR (Rd=31) -- dead-store, no pending.
    neg_x(&code[0], 31, 1);
    add_x(&code[4], 31, 2, 31);
    assert(run_helper_check(code, 8) == 0);

    // Negative: NEG of XZR (Rs=31) computes 0 -- degenerate, skipped.
    neg_x(&code[0], 3, 31);
    add_x(&code[4], 3, 2, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: bare NEG with no consumer (pending expires at flush).
    neg_x(&code[0], 3, 1);
    assert(run_helper_check(code, 4) == 0);

    // Negative: real SUB (not the NEG alias) -- Rn != XZR.
    sub_x(&code[0], 3, 4, 1);  // sub x3, x4, x1 (not neg x3, x1)
    add_x(&code[4], 3, 2, 3);
    assert(run_helper_check(code, 8) == 0);
}

static void test_mvn_logic_fold(void)
{
    uint8_t code[16];

    // -- Positives. --

    // mvn w0, w1 ; and w0, w3, w0  -> bic w0, w3, w1 (Rm slot).
    mvn_w(&code[0], 0, 1);
    and_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // mvn w0, w1 ; and w0, w0, w3  -> bic w0, w3, w1 (Rn slot, AND
    // commutes so the result is swapped into Rm).
    mvn_w(&code[0], 0, 1);
    and_w(&code[4], 0, 0, 3);
    assert(run_helper_check(code, 8) == 1);

    // ORR -> ORN, EOR -> EON, ANDS -> BICS.
    mvn_w(&code[0], 0, 1);
    orr_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);
    mvn_w(&code[0], 0, 1);
    eor_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);
    mvn_w(&code[0], 0, 1);
    ands_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // X-form: mvn x0, x1 ; and x0, x3, x0 -> bic x0, x3, x1.
    mvn_x(&code[0], 0, 1);
    and_x(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // Fresh destination with no later kill -- the deferred finding's
    // liveness scan never proves the complement dead.
    mvn_w(&code[0], 0, 1);
    and_w(&code[4], 5, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // The same pair with a trailing kill emits the deferred finding:
    // -> bic w5, w3, w1.
    mvn_w(&code[0], 0, 1);
    and_w(&code[4], 5, 3, 0);
    assert(run_reg_dead(code, 8, 0) == 1);

    // Fresh destination, but the complement is read again before
    // dying: discarded.
    mvn_w(&code[0], 0, 1);
    and_w(&code[4], 5, 3, 0);
    orr_w(&code[8], 6, 7, 0);
    assert(run_reg_dead(code, 12, 0) == 0);

    // XZR surviving operand: "orr rd, xzr, t" is the MOV alias (its
    // fold is MVN itself) and the AND/EOR forms are constant shapes;
    // excluded even with a kill.
    mvn_w(&code[0], 0, 1);
    orr_w(&code[4], 5, 31, 0);
    assert(run_reg_dead(code, 8, 0) == 0);

    // Rd = 31 consumer (dead write / TST alias) is excluded.
    mvn_w(&code[0], 0, 1);
    and_w(&code[4], 31, 3, 0);
    assert(run_reg_dead(code, 8, 0) == 0);

    // Consumer does not read the MVN dest.
    mvn_w(&code[0], 0, 1);
    and_w(&code[4], 2, 3, 4);
    assert(run_helper_check(code, 8) == 0);

    // Both consumer sources are the MVN dest (and w0,w0,w0). This check
    // must not fire (the independent operand would be the MVN dest);
    // check_self_op handles `and Rd,Rs,Rs` instead, so total == 1.
    mvn_w(&code[0], 0, 1);
    and_w(&code[4], 0, 0, 0);
    assert(run_helper_check(code, 8) == 1);

    // Consumer is already a negated form (BIC, N=1): this check only
    // matches AND/ORR/EOR/ANDS (N=0), so no fold here.
    mvn_w(&code[0], 0, 1);
    bic_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Width mismatch (W MVN, X consumer).
    mvn_w(&code[0], 0, 1);
    and_x(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Shifted MVN (mvn w0, w1, lsl #2) is not matched (imm6 != 0).
    {
        uint32_t op = 0x2A2003E0u | (2u << 10) | (1u << 16);  // lsl #2, Rm=1
        write_le32(&code[0], op);
    }
    and_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // MVN dest = ZR (Rd=31) does not open: mvn wzr, w1 ; and wzr, w3, wzr.
    // Without the guard this would wrongly fold to `bic wzr, w3, w1`.
    mvn_w(&code[0], 31, 1);
    and_w(&code[4], 31, 3, 31);
    assert(run_helper_check(code, 8) == 0);

    // MVN of ZR (Rs=31, = mov Rd,#-1) is a constant idiom, not opened.
    mvn_w(&code[0], 0, 31);
    and_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction expires the pending MVN.
    mvn_w(&code[0], 0, 1);
    movz_w(&code[4], 5, 1);
    and_w(&code[8], 0, 3, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- CSEL consumers: CSINV's else-branch is a complement. --

    // Else slot: mvn x3, x1 ; csel x3, x2, x3, lt
    //   -> csinv x3, x2, x1, lt (flag; condition carries over).
    mvn_x(&code[0], 3, 1);
    csel_x(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 1);

    // Then slot: mvn x3, x1 ; csel x3, x3, x2, lt
    //   -> csinv x3, x2, x1, ge (operands swap, condition inverts).
    mvn_x(&code[0], 3, 1);
    csel_x(&code[4], 3, 3, 2, 11);
    assert(run_helper_check(code, 8) == 1);

    // W-form, else slot.
    mvn_w(&code[0], 3, 1);
    csel_w(&code[4], 3, 2, 3, 8);
    assert(run_helper_check(code, 8) == 1);

    // Fresh destination defers; the appended kill lets it emit.
    mvn_x(&code[0], 3, 1);
    csel_x(&code[4], 5, 2, 3, 0);
    assert(run_reg_dead(code, 8, 3) == 1);

    // Fresh destination without a kill: nothing.
    mvn_x(&code[0], 3, 1);
    csel_x(&code[4], 5, 2, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Both CSEL operands are the complement: check_csel_self's
    // shape (the 1 finding here is csel_self's).
    mvn_x(&code[0], 3, 1);
    csel_x(&code[4], 5, 3, 3, 11);
    assert(run_reg_dead(code, 8, 3) == 1);

    // AL condition is excluded.
    mvn_x(&code[0], 3, 1);
    csel_x(&code[4], 3, 2, 3, 14);
    assert(run_helper_check(code, 8) == 0);

    // Width mismatch (X-form MVN, W-form CSEL).
    mvn_x(&code[0], 3, 1);
    csel_w(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 0);
}

// LDR (literal): opc(2) 011 V 00 imm19 Rt. imm19 in words, signed.
static void ldr_lit(uint8_t out[4], unsigned opc, unsigned v,
                    int imm19, unsigned rt)
{
    write_le32(out, 0x18000000u | ((opc & 3u) << 30) | ((v & 1u) << 26)
        | (((uint32_t)imm19 & 0x7FFFFu) << 5) | (rt & 0x1Fu));
}

static void test_ldr_literal_const(void)
{
    uint8_t code[16];

    // ldr w0, <literal 0x2a> -> mov w0, #0x2a. The pool word itself
    // does not decode as an instruction; the driver skips it as
    // data-in-text.
    ldr_lit(&code[0], 0, 0, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0x2Au);
    assert(run_buffer_check(code, 12) == 1);

    // X-form, bitmask-immediate value.
    ldr_lit(&code[0], 1, 0, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0xAAAAAAAAu);
    write_le32(&code[12], 0xAAAAAAAAu);
    assert(run_buffer_check(code, 16) == 1);

    // X-form, MOVN-encodable value (all-ones but one halfword).
    ldr_lit(&code[0], 1, 0, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0xFFFF1234u);
    write_le32(&code[12], 0xFFFFFFFFu);
    assert(run_buffer_check(code, 16) == 1);

    // FP single: 1.0f is FMOV-imm8 encodable -> fmov s0, #1.0.
    ldr_lit(&code[0], 0, 1, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0x3F800000u);
    assert(run_buffer_check(code, 12) == 1);

    // FP double: 1.5 -> fmov d0, #1.5.
    ldr_lit(&code[0], 1, 1, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0u);
    write_le32(&code[12], 0x3FF80000u);
    assert(run_buffer_check(code, 16) == 1);

    // A negative literal offset reaches a pool before the load.
    write_le32(&code[0], 0x2Au);
    ldr_lit(&code[4], 0, 0, -1, 0);
    ret_(&code[8]);
    assert(run_buffer_check(code, 12) == 1);

    // Unencodable GPR value: two independent halfwords, no bitmask.
    ldr_lit(&code[0], 0, 0, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0x12345678u);
    assert(run_buffer_check(code, 12) == 0);

    // Unencodable FP value (extra fraction bits).
    ldr_lit(&code[0], 0, 1, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0x3F800001u);
    assert(run_buffer_check(code, 12) == 0);

    // Target outside the scanned buffer: silently skipped.
    ldr_lit(&code[0], 0, 0, 4, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0x2Au);
    assert(run_buffer_check(code, 12) == 0);

    // LDRSW literal: the materialisation is the sign-extended value.
    ldr_lit(&code[0], 2, 0, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0x2Au);
    assert(run_buffer_check(code, 12) == 1);

    // Negative loaded word: sext(0xfffffff6) = -10, MOVN-encodable
    // at X width.
    ldr_lit(&code[0], 2, 0, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0xFFFFFFF6u);
    assert(run_buffer_check(code, 12) == 1);

    // A sign-extended value can still be unencodable.
    ldr_lit(&code[0], 2, 0, 2, 0);
    ret_(&code[4]);
    write_le32(&code[8], 0x12345678u);
    assert(run_buffer_check(code, 12) == 0);

    // A literal load to ZR is a discarded load.
    ldr_lit(&code[0], 0, 0, 2, 31);
    ret_(&code[4]);
    write_le32(&code[8], 0x2Au);
    assert(run_buffer_check(code, 12) == 0);

    // -- Q literals: the integer MOVI/MVNI immediates. --
    uint8_t qcode[24];

    // All bytes equal -> movi v0.16b.
    ldr_lit(&qcode[0], 2, 1, 2, 0);
    ret_(&qcode[4]);
    write_le32(&qcode[8],  0x2A2A2A2Au);
    write_le32(&qcode[12], 0x2A2A2A2Au);
    write_le32(&qcode[16], 0x2A2A2A2Au);
    write_le32(&qcode[20], 0x2A2A2A2Au);
    assert(run_buffer_check(qcode, 24) == 1);

    // Halfword-replicated 0x0100 -> movi v0.8h, #1, lsl #8.
    ldr_lit(&qcode[0], 2, 1, 2, 0);
    ret_(&qcode[4]);
    write_le32(&qcode[8],  0x01000100u);
    write_le32(&qcode[12], 0x01000100u);
    write_le32(&qcode[16], 0x01000100u);
    write_le32(&qcode[20], 0x01000100u);
    assert(run_buffer_check(qcode, 24) == 1);

    // Word-replicated shifting-ones 0x0001ffff -> movi .4s, msl #16.
    ldr_lit(&qcode[0], 2, 1, 2, 0);
    ret_(&qcode[4]);
    write_le32(&qcode[8],  0x0001FFFFu);
    write_le32(&qcode[12], 0x0001FFFFu);
    write_le32(&qcode[16], 0x0001FFFFu);
    write_le32(&qcode[20], 0x0001FFFFu);
    assert(run_buffer_check(qcode, 24) == 1);

    // Word-replicated 0xffff00ff -> mvni v0.4s, #0xff, lsl #8.
    ldr_lit(&qcode[0], 2, 1, 2, 0);
    ret_(&qcode[4]);
    write_le32(&qcode[8],  0xFFFF00FFu);
    write_le32(&qcode[12], 0xFFFF00FFu);
    write_le32(&qcode[16], 0xFFFF00FFu);
    write_le32(&qcode[20], 0xFFFF00FFu);
    assert(run_buffer_check(qcode, 24) == 1);

    // Per-byte 00/FF mask within the element -> movi v0.2d.
    ldr_lit(&qcode[0], 2, 1, 2, 0);
    ret_(&qcode[4]);
    write_le32(&qcode[8],  0x00000000u);
    write_le32(&qcode[12], 0xFFFFFFFFu);
    write_le32(&qcode[16], 0x00000000u);
    write_le32(&qcode[20], 0xFFFFFFFFu);
    assert(run_buffer_check(qcode, 24) == 1);

    // Unequal halves can never come from a MOVI.
    ldr_lit(&qcode[0], 2, 1, 2, 0);
    ret_(&qcode[4]);
    write_le32(&qcode[8],  0x2A2A2A2Au);
    write_le32(&qcode[12], 0x2A2A2A2Au);
    write_le32(&qcode[16], 0x2A2A2A2Au);
    write_le32(&qcode[20], 0x2A2A2A2Bu);
    assert(run_buffer_check(qcode, 24) == 0);

    // Equal halves with no integer MOVI pattern.
    ldr_lit(&qcode[0], 2, 1, 2, 0);
    ret_(&qcode[4]);
    write_le32(&qcode[8],  0x12345678u);
    write_le32(&qcode[12], 0x9ABCDEF0u);
    write_le32(&qcode[16], 0x12345678u);
    write_le32(&qcode[20], 0x9ABCDEF0u);
    assert(run_buffer_check(qcode, 24) == 0);

    // A truncated Q pool at the buffer edge is skipped.
    ldr_lit(&qcode[0], 2, 1, 2, 0);
    ret_(&qcode[4]);
    write_le32(&qcode[8],  0x2A2A2A2Au);
    write_le32(&qcode[12], 0x2A2A2A2Au);
    assert(run_buffer_check(qcode, 16) == 0);
}

static void test_v8pool_skip(void)
{
    uint8_t code[16];

    // A V8 constant pool: LDR XZR, (literal) marker whose imm19 counts
    // the data words after it. The two pool words decode as
    // "mov x1, x1" / "mov x2, x2" -- guaranteed findings if the scan
    // ever reads them as code -- and the self-MOV after the pool
    // proves the scan resumes at the right word.
    ldr_lit(&code[0], 1, 0, 2, 31);       // pool marker, 2 data words
    write_le32(&code[4], 0xAA0103E1u);    // pool data ("mov x1, x1")
    write_le32(&code[8], 0xAA0203E2u);    // pool data ("mov x2, x2")
    write_le32(&code[12], 0xAA0303E3u);   // real code: mov x3, x3
    assert(run_driver_check(code, 16, ARMLINT_FEATURE_V8POOL) == 1);
    // The CLI's -m v8 mask (both V8 bits) skips it the same way.
    assert(run_driver_check(code, 16, ARMLINT_FEATURE_V8) == 1);

    // Without the feature the same bytes decode as three self-MOVs:
    // the marker is knowledge about V8's stream, not general AArch64.
    assert(run_driver_check(code, 16, 0) == 3);

    // The literal check reads THROUGH a skipped pool: the load's
    // target is pool data, which stays readable in the buffer even
    // though it is never decoded.
    ldr_lit(&code[0], 1, 0, 2, 0);        // ldr x0, <literal at +8>
    ldr_lit(&code[4], 1, 0, 2, 31);       // pool marker, 2 data words
    write_le32(&code[8], 0x2Au);          // literal low word: 42
    write_le32(&code[12], 0u);            // literal high word
    assert(run_driver_check(code, 16, ARMLINT_FEATURE_V8POOL) == 1);

    // A marker whose pool would run past the buffer is not a pool:
    // it decodes as a discarded literal load and scanning continues
    // with the real instructions after it.
    ldr_lit(&code[0], 1, 0, 40, 31);      // claims 40 words; 3 remain
    write_le32(&code[4], 0xAA0103E1u);    // mov x1, x1
    write_le32(&code[8], 0xAA0203E2u);    // mov x2, x2
    write_le32(&code[12], 0xAA0303E3u);   // mov x3, x3
    assert(run_driver_check(code, 16, ARMLINT_FEATURE_V8POOL) == 3);
}

static void test_smpatch_placeholder(void)
{
    uint8_t code[16];

    // ldr x16, <literal -1>: in a SpiderMonkey dump the all-ones word
    // is the placeholder Ion later patches with an inline-cache
    // pointer, so -m spidermonkey leaves it alone. Without the bit it
    // is a pooled -1 that MOVN materialises in one instruction.
    ldr_lit(&code[0], 1, 0, 2, 16);
    ret_(&code[4]);
    write_le32(&code[8], 0xFFFFFFFFu);
    write_le32(&code[12], 0xFFFFFFFFu);
    assert(run_features_buffer_check(code, 16, ARMLINT_FEATURE_SMPATCH) == 0);
    assert(run_features_buffer_check(code, 16, 0) == 1);

    // Only the 64-bit all-ones value is a placeholder: a W-form -1
    // and an X-form value one halfword short of all-ones still fold.
    ldr_lit(&code[0], 0, 0, 2, 16);
    assert(run_features_buffer_check(code, 16, ARMLINT_FEATURE_SMPATCH) == 1);
    ldr_lit(&code[0], 1, 0, 2, 16);
    write_le32(&code[8], 0xFFFF1234u);
    assert(run_features_buffer_check(code, 16, ARMLINT_FEATURE_SMPATCH) == 1);
}

// ADR: op(31)=0 immlo(30:29) 10000 immhi(23:5) Rd; disp in bytes.
static void adr_(uint8_t out[4], unsigned rd, int disp)
{
    uint32_t d = (uint32_t)disp & 0x1FFFFFu;
    write_le32(out, 0x10000000u | ((d & 3u) << 29)
        | (((d >> 2) & 0x7FFFFu) << 5) | (rd & 0x1Fu));
}

static void br_(uint8_t out[4], unsigned rn)
{
    write_le32(out, 0xD61F0000u | ((rn & 0x1Fu) << 5));
}

static void blr_(uint8_t out[4], unsigned rn)
{
    write_le32(out, 0xD63F0000u | ((rn & 0x1Fu) << 5));
}

// The zero-modifier authenticated indirect branches (Armv8.3).
static void braaz_(uint8_t out[4], unsigned rn)
{
    write_le32(out, 0xD61F081Fu | ((rn & 0x1Fu) << 5));
}

static void blraaz_(uint8_t out[4], unsigned rn)
{
    write_le32(out, 0xD63F081Fu | ((rn & 0x1Fu) << 5));
}

// The B-key zero-discriminator twins (op3 bit 10 set)...
static void brabz_(uint8_t out[4], unsigned rn)
{
    write_le32(out, 0xD61F0C1Fu | ((rn & 0x1Fu) << 5));
}

static void blrabz_(uint8_t out[4], unsigned rn)
{
    write_le32(out, 0xD63F0C1Fu | ((rn & 0x1Fu) << 5));
}

// ...and the register-diversified forms (Z = 1, bit 24; op4 = Rm, the
// modifier, where 31 names SP).
static void braa_(uint8_t out[4], unsigned rn, unsigned rm)
{
    write_le32(out, 0xD71F0800u | ((rn & 0x1Fu) << 5) | (rm & 0x1Fu));
}

static void blraa_(uint8_t out[4], unsigned rn, unsigned rm)
{
    write_le32(out, 0xD73F0800u | ((rn & 0x1Fu) << 5) | (rm & 0x1Fu));
}

static void blrab_(uint8_t out[4], unsigned rn, unsigned rm)
{
    write_le32(out, 0xD73F0C00u | ((rn & 0x1Fu) << 5) | (rm & 0x1Fu));
}

// LDRSW Xt, [Xn, Xm, lsl #2] -- register offset, sign-extended word.
// Base 0xB8A00800 with option=011 (UXTX/LSL), S=1: bits 15:12 = 0b0111.
static void ldrsw_reg_lsl2(uint8_t out[4], unsigned rt, unsigned rn,
                           unsigned rm)
{
    uint32_t op = 0xB8A00800u
        | ((rm & 0x1Fu) << 16)
        | (0x7u << 12)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static void test_cssc_minmax(void)
{
    uint8_t code[12];

    // cmp x1, x2 ; csel x0, x1, x2, gt ; cmp x9, #0 -- the trailing
    // compare overwrites NZCV, committing the deferred finding
    // (-> smax x0, x1, x2).
    cmp_x_reg(&code[0], 1, 2);
    csel_x(&code[4], 0, 1, 2, 12);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);

    // GE works too (the equal case selects equal values).
    cmp_x_reg(&code[0], 1, 2);
    csel_x(&code[4], 0, 1, 2, 10);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);

    // LT selects the smaller: smin.
    cmp_x_reg(&code[0], 1, 2);
    csel_x(&code[4], 0, 1, 2, 11);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);

    // Unsigned HI: umax. W form.
    cmp_w_reg(&code[0], 1, 2);
    csel_w(&code[4], 0, 1, 2, 8);
    write_le32(&code[8], 0x7100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);

    // Swapped CSEL operands flip the direction (GT + swapped = smin).
    cmp_x_reg(&code[0], 1, 2);
    csel_x(&code[4], 0, 2, 1, 12);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);

    // The rewrite deletes the compare and sets no flags: a later
    // flag reader discards the deferred finding.
    cmp_x_reg(&code[0], 1, 2);
    csel_x(&code[4], 0, 1, 2, 12);
    write_le32(&code[8], 0x54000000u | (2u << 5) | 0u);   // b.eq
    assert(run_cssc_check(code, 12) == 0);

    // EQ selects neither extreme.
    cmp_x_reg(&code[0], 1, 2);
    csel_x(&code[4], 0, 1, 2, 0);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 0);

    // A CSEL of unrelated registers is not the pair's selection.
    cmp_x_reg(&code[0], 1, 2);
    csel_x(&code[4], 0, 3, 4, 12);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 0);

    // Without -m cssc the check is silent on the same bytes.
    cmp_x_reg(&code[0], 1, 2);
    csel_x(&code[4], 0, 1, 2, 12);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_helper_check(code, 12) == 0);
}

static void test_cssc_minmax_imm(void)
{
    static const char *const F = "CMP + CSEL foldable to MAX/MIN (CSSC)";
    // cmp x9, #0, which ends the flags
    const uint32_t K = 0xF100013Fu;
    const struct {
        uint32_t words[4];
        size_t n;
        int expect;
        const char *detail;
    } cases[] = {
        // mov w9, #10 ; cmp w1, #10 ; csel w0, w1, w9, lo
        { { 0x52800149u, 0x7100283Fu, 0x1A893020u, K }, 4, 1,
          "-> umin w0, w1, #10" },
        // cmp x1, #0 ; csel x0, x1, xzr, gt: ZR holds 0
        { { 0xF100003Fu, 0x9A9FC020u, K }, 3, 1, "-> smax x0, x1, #0" },
        // mov w9, #-5 ; cmn w1, #5 ; csel w0, w1, w9, gt: CMN compares
        // against -5
        { { 0x12800089u, 0x3100143Fu, 0x1A89C020u, K }, 4, 1,
          "-> smax w0, w1, #-5" },
        // mov w9, #10 ; cmp w1, #10 ; csel w0, w9, w1, lo: the constant
        // where w1 is below it
        { { 0x52800149u, 0x7100283Fu, 0x1A813120u, K }, 4, 1,
          "-> umax w0, w1, #10" },
        // mov x9, #10 ; cmp x1, #10 ; csel x0, x1, x9, le
        { { 0xD2800149u, 0xF100283Fu, 0x9A89D020u, K }, 4, 1,
          "-> smin x0, x1, #10" },
        // mov w9, #200 ; cmp w1, #200 ; csel w0, w1, w9, lo: 200 fits
        // the unsigned form
        { { 0x52801909u, 0x7103203Fu, 0x1A893020u, K }, 4, 1,
          "-> umin w0, w1, #200" },
        // mov w9, #200 ; cmp w1, #200 ; csel w0, w1, w9, lt: and not
        // the signed one
        { { 0x52801909u, 0x7103203Fu, 0x1A89B020u, K }, 4, 0, NULL },
        // mov w9, #300 ; cmp w1, #300 ; csel w0, w1, w9, lo
        { { 0x52802589u, 0x7104B03Fu, 0x1A893020u, K }, 4, 0, NULL },
        // mov w9, #11 ; cmp w1, #10 ; csel w0, w1, w9, lo: another
        // constant
        { { 0x52800169u, 0x7100283Fu, 0x1A893020u, K }, 4, 0, NULL },
        // cmp w1, #10 ; csel w0, w1, w9, lo: w9 is not known
        { { 0x7100283Fu, 0x1A893020u, K }, 3, 0, NULL },
        // mov w9, #10 ; cmp w1, #10 ; csel w0, w1, w9, eq
        { { 0x52800149u, 0x7100283Fu, 0x1A890020u, K }, 4, 0, NULL },
        // mov w9, #10 ; cmp w1, #10 ; csel x0, x1, x9, lo: the select
        // is wider than the compare
        { { 0x52800149u, 0x7100283Fu, 0x9A893020u, K }, 4, 0, NULL },
        // mov w9, #-5 ; cmn w1, #5 ; csel w0, w1, w9, hi: no unsigned
        // form takes 0xfffffffb
        { { 0x12800089u, 0x3100143Fu, 0x1A898020u, K }, 4, 0, NULL },
        // mov w9, #10 ; cmp w1, #10 ; csel w0, w1, w9, lo: the flags
        // are not known dead
        { { 0x52800149u, 0x7100283Fu, 0x1A893020u }, 3, 0, NULL },
        // cmp w1, #10 ; csel w0, w1, w1, lo
        { { 0x7100283Fu, 0x1A813020u, K }, 3, 0, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t code[16];
        for (size_t k = 0; k < cases[i].n; k++) {
            write_le32(&code[4 * k], cases[i].words[k]);
        }
        char detail[ARMLINT_FINDING_DETAIL_LEN] = "";
        int got = run_named_buffer_features(code, cases[i].n * 4u,
                                            ARMLINT_FEATURE_CSSC, F, detail,
                                            sizeof(detail));
        if (got != cases[i].expect
                || (cases[i].detail != NULL
                    && strcmp(detail, cases[i].detail) != 0)) {
            fprintf(stderr, "test_cssc_minmax_imm case %zu: %d findings, "
                    "detail \"%s\"\n", i, got, detail);
            assert(0);
        }
    }
}

// Raw CSNEG: sf 1 0 11010100 Rm cond 0 1 Rn Rd.
static void csneg_raw(uint8_t out[4], unsigned sf, unsigned rd,
                      unsigned rn, unsigned rm, unsigned cond)
{
    write_le32(out, 0x5A800400u | ((sf & 1u) << 31)
        | ((rm & 0x1Fu) << 16) | ((cond & 0xFu) << 12)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_cssc_abs(void)
{
    uint8_t code[12];

    // cmp x1, #0 ; cneg x0, x1, mi (raw csneg x0, x1, x1, pl) ;
    // cmp x9, #0 -> abs x0, x1 once the trailing compare overwrites
    // NZCV.
    write_le32(&code[0], 0xF100001Fu | (1u << 5));
    csneg_raw(&code[4], 1, 0, 1, 1, 5);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);

    // cneg ..., lt (raw GE) and ..., le (raw GT) compute abs too.
    write_le32(&code[0], 0xF100001Fu | (1u << 5));
    csneg_raw(&code[4], 1, 0, 1, 1, 10);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);
    write_le32(&code[0], 0xF100001Fu | (1u << 5));
    csneg_raw(&code[4], 1, 0, 1, 1, 12);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);

    // W form, in-place destination.
    write_le32(&code[0], 0x7100001Fu | (1u << 5));
    csneg_raw(&code[4], 0, 1, 1, 1, 5);
    write_le32(&code[8], 0x7100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 1);

    // cneg ..., pl (raw MI) negates the wrong case: -abs, not abs.
    write_le32(&code[0], 0xF100001Fu | (1u << 5));
    csneg_raw(&code[4], 1, 0, 1, 1, 4);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 0);

    // The CNEG must read the compared register.
    write_le32(&code[0], 0xF100001Fu | (1u << 5));
    csneg_raw(&code[4], 1, 0, 2, 2, 5);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 0);

    // A later flag reader discards (the rewrite sets no flags).
    write_le32(&code[0], 0xF100001Fu | (1u << 5));
    csneg_raw(&code[4], 1, 0, 1, 1, 5);
    write_le32(&code[8], 0x54000000u | (2u << 5) | 0u);   // b.eq
    assert(run_cssc_check(code, 12) == 0);

    // A nonzero compare immediate is not the sign test.
    write_le32(&code[0], 0xF100001Fu | (1u << 5) | (1u << 10));
    csneg_raw(&code[4], 1, 0, 1, 1, 5);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_cssc_check(code, 12) == 0);

    // Silent without the feature.
    write_le32(&code[0], 0xF100001Fu | (1u << 5));
    csneg_raw(&code[4], 1, 0, 1, 1, 5);
    write_le32(&code[8], 0xF100001Fu | (9u << 5));
    assert(run_helper_check(code, 12) == 0);
}

static void test_cssc_ctz(void)
{
    uint8_t code[12];

    // rbit x0, x1 ; clz x0, x0 -> ctz x0, x1 (flag; the CLZ
    // overwrites the reversed value -- structural kill, no flags
    // involved).
    write_le32(&code[0], 0xDAC00000u | (1u << 5) | 0u);
    write_le32(&code[4], 0xDAC01000u | (0u << 5) | 0u);
    assert(run_cssc_check(code, 8) == 1);

    // Fresh CLZ destination defers on the reversed register; the
    // appended kill commits it.
    write_le32(&code[0], 0xDAC00000u | (1u << 5) | 2u);
    write_le32(&code[4], 0xDAC01000u | (2u << 5) | 0u);
    movz_x(&code[8], 2, 1, 0);
    assert(run_cssc_check(code, 12) == 1);
    assert(run_cssc_check(code, 8) == 0);

    // In-place rbit: deleting it leaves the source intact at the CLZ.
    write_le32(&code[0], 0xDAC00000u | (1u << 5) | 1u);
    write_le32(&code[4], 0xDAC01000u | (1u << 5) | 1u);
    assert(run_cssc_check(code, 8) == 1);

    // W form.
    write_le32(&code[0], 0x5AC00000u | (1u << 5) | 0u);
    write_le32(&code[4], 0x5AC01000u | (0u << 5) | 0u);
    assert(run_cssc_check(code, 8) == 1);

    // The CLZ must read the reversed register.
    write_le32(&code[0], 0xDAC00000u | (1u << 5) | 0u);
    write_le32(&code[4], 0xDAC01000u | (2u << 5) | 0u);
    DEAD_WRITES_UNCOUNTED(assert(run_cssc_check(code, 8) == 0););

    // Width mismatch.
    write_le32(&code[0], 0xDAC00000u | (1u << 5) | 0u);
    write_le32(&code[4], 0x5AC01000u | (0u << 5) | 0u);
    assert(run_cssc_check(code, 8) == 0);

    // CLS (opcode 000101) is not CLZ.
    write_le32(&code[0], 0xDAC00000u | (1u << 5) | 0u);
    write_le32(&code[4], 0xDAC01400u | (0u << 5) | 0u);
    assert(run_cssc_check(code, 8) == 0);

    // Silent without the feature.
    write_le32(&code[0], 0xDAC00000u | (1u << 5) | 0u);
    write_le32(&code[4], 0xDAC01000u | (0u << 5) | 0u);
    assert(run_helper_check(code, 8) == 0);
}

static void test_cssc_popcount(void)
{
    uint8_t code[24];

    // fmov d0, x1 ; cnt v0.8b ; addv b0 ; fmov w0, s0 ; (v0 dies at
    // the trailing fmov d0, x5) -> cnt x0, x1.
    write_le32(&code[0],  0x9E670000u | (1u << 5) | 0u);
    write_le32(&code[4],  0x0E205800u | (0u << 5) | 0u);
    write_le32(&code[8],  0x0E31B800u | (0u << 5) | 0u);
    write_le32(&code[12], 0x1E260000u | (0u << 5) | 0u);
    write_le32(&code[16], 0x9E670000u | (5u << 5) | 0u);
    assert(run_cssc_check(code, 20) == 1);

    // W-source chain, 16B forms, X-from-D close: -> cnt w2, w1.
    write_le32(&code[0],  0x1E270000u | (1u << 5) | 3u);
    write_le32(&code[4],  0x4E205800u | (3u << 5) | 3u);
    write_le32(&code[8],  0x4E31B800u | (3u << 5) | 3u);
    write_le32(&code[12], 0x9E660000u | (3u << 5) | 2u);
    write_le32(&code[16], 0x9E670000u | (5u << 5) | 3u);
    assert(run_cssc_check(code, 20) == 1);

    // A later read of the vector temporary discards the deferral.
    write_le32(&code[0],  0x9E670000u | (1u << 5) | 0u);
    write_le32(&code[4],  0x0E205800u | (0u << 5) | 0u);
    write_le32(&code[8],  0x0E31B800u | (0u << 5) | 0u);
    write_le32(&code[12], 0x1E260000u | (0u << 5) | 0u);
    write_le32(&code[16], 0x1E602800u | (1u << 16) | (0u << 5) | 6u);
    assert(run_cssc_check(code, 20) == 0);

    // No later kill: never proven dead.
    write_le32(&code[0],  0x9E670000u | (1u << 5) | 0u);
    write_le32(&code[4],  0x0E205800u | (0u << 5) | 0u);
    write_le32(&code[8],  0x0E31B800u | (0u << 5) | 0u);
    write_le32(&code[12], 0x1E260000u | (0u << 5) | 0u);
    assert(run_cssc_check(code, 16) == 0);

    // A stage on a different vector register breaks the chain.
    write_le32(&code[0],  0x9E670000u | (1u << 5) | 0u);
    write_le32(&code[4],  0x0E205800u | (0u << 5) | 1u);
    write_le32(&code[8],  0x0E31B800u | (1u << 5) | 1u);
    write_le32(&code[12], 0x1E260000u | (1u << 5) | 0u);
    write_le32(&code[16], 0x9E670000u | (5u << 5) | 0u);
    assert(run_cssc_check(code, 20) == 0);

    // An intervening instruction between stages breaks adjacency.
    write_le32(&code[0],  0x9E670000u | (1u << 5) | 0u);
    movz_x(&code[4], 5, 1, 0);
    write_le32(&code[8],  0x0E205800u | (0u << 5) | 0u);
    write_le32(&code[12], 0x0E31B800u | (0u << 5) | 0u);
    write_le32(&code[16], 0x1E260000u | (0u << 5) | 0u);
    assert(run_cssc_check(code, 20) == 0);

    // Silent without the feature (the chain + kill would otherwise
    // fold).
    write_le32(&code[0],  0x9E670000u | (1u << 5) | 0u);
    write_le32(&code[4],  0x0E205800u | (0u << 5) | 0u);
    write_le32(&code[8],  0x0E31B800u | (0u << 5) | 0u);
    write_le32(&code[12], 0x1E260000u | (0u << 5) | 0u);
    write_le32(&code[16], 0x9E670000u | (5u << 5) | 0u);
    assert(run_helper_check(code, 20) == 0);
}

// Every condition CB<cc> can express, and the six it cannot.
static const unsigned cmpbr_conds[10] = {
    0, 1, 2, 3, 8, 9, 10, 11, 12, 13,   // EQ NE HS LO HI LS GE LT GT LE
};
static const unsigned cmpbr_conds_absent[6] = {
    4, 5, 6, 7, 14, 15,                 // MI PL VS VC AL NV
};

// The canonical 16-byte frame these cases share:
//
//   0: <the compare, written by the caller>
//   4: b.<cond> +8          -- taken edge lands on the RET at 12
//   8: cmp x9, #0           -- fall-through kill (NZCV overwritten)
//  12: ret                  -- taken edge's kill (flags die with the
//                              function)
//
// Both edges of the fold are therefore provable, and the caller only
// has to vary the compare and the condition.
static void cmpbr_frame(uint8_t code[16], unsigned cond)
{
    b_cond(&code[4], cond, 8);
    cmp_x_imm(&code[8], 9, 0);
    write_le32(&code[12], 0xD65F03C0u);     // ret
}

// A range case wants its target far from the pair, so it gets its own
// frame: NOPs everywhere, the pair parked mid-buffer, and a RET
// planted at the branch target.
static int cmpbr_range_case(int32_t byte_disp)
{
    static uint8_t code[3072];
    for (size_t i = 0; i < sizeof(code); i += 4) {
        write_le32(&code[i], 0xD503201Fu);  // nop
    }
    cmp_x_reg(&code[1536], 1, 2);
    b_cond(&code[1540], 12, byte_disp);     // b.gt
    cmp_x_imm(&code[1544], 9, 0);           // fall-through kill
    write_le32(&code[(size_t)(1540 + byte_disp)], 0xD65F03C0u);   // ret
    return run_cmpbr_check(code, sizeof(code));
}

// check_bcond_over_one: a B.cond to the instruction after next over a
// MOV (register, #0, #1, #-1), an ADD #1 in place, a NEG or an MVN in
// place folds to one conditional select. The side-entry gate wants the
// scanned buffer, so the driver loop runs.
// FIRST, when nonzero, runs ahead of the pair: a producer of the
// skipped instruction's register.
static int hmk_case_after(uint32_t first, uint32_t skipped, unsigned cond)
{
    uint8_t code[20];
    size_t n = 0;
    if (first != 0) {
        write_le32(&code[n], first);
        n += 4;
    }
    b_cond(&code[n], cond, 8);
    write_le32(&code[n + 4], skipped);
    write_le32(&code[n + 8], 0xAB020020u);  // adds x0, x1, x2
    ret_(&code[n + 12]);
    return run_buffer_check(code, n + 16);
}

static int hmk_case(uint32_t skipped, unsigned cond)
{
    return hmk_case_after(0, skipped, cond);
}

// ldr wRD, [sp]: a W load, so the top half of xRD is known zero.
static uint32_t hmk_w_load(unsigned rd)
{
    return 0xB94003E0u | rd;
}

static void test_bcond_over_one(void)
{
    // Each form, X width.
    assert(hmk_case(0xAA0903EAu, 10) == 1);     // mov x10, x9     -> csel
    assert(hmk_case(0xAA1F03EAu, 0) == 1);      // mov x10, xzr    -> csel zr
    assert(hmk_case(0xD2800005u, 0) == 1);      // mov x5, #0      -> csel zr
    assert(hmk_case(0xD2800025u, 1) == 1);      // mov x5, #1      -> csinc
    assert(hmk_case(0x92800005u, 1) == 1);      // mov x5, #-1     -> csinv
    assert(hmk_case(0x910004E7u, 9) == 1);      // add x7, x7, #1  -> cinc
    assert(hmk_case(0xCB0303E3u, 4) == 1);      // neg x3, x3      -> cneg
    assert(hmk_case(0xAA2303E3u, 4) == 1);      // mvn x3, x3      -> cinv

    // The W forms write Wd on the keep path too, so they need the top
    // half of Xd known zero: a W load ahead of the pair gives it.
    assert(hmk_case_after(hmk_w_load(10), 0x2A0903EAu, 10) == 1);  // mov w10, w9
    assert(hmk_case_after(hmk_w_load(5), 0x52800005u, 0) == 1);    // mov w5, #0
    assert(hmk_case_after(hmk_w_load(5), 0x12800005u, 1) == 1);    // mov w5, #-1
    assert(hmk_case_after(hmk_w_load(7), 0x110004E7u, 9) == 1);    // add w7, w7, #1
    assert(hmk_case_after(hmk_w_load(8), 0x4B0803E8u, 4) == 1);    // neg w8, w8
    assert(hmk_case_after(hmk_w_load(3), 0x2A2303E3u, 4) == 1);    // mvn w3, w3
    assert(hmk_case(0x2A0903EAu, 10) == 0);     // mov w10, w9, nothing known
    assert(hmk_case(0x52800005u, 0) == 0);      // mov w5, #0
    assert(hmk_case(0x110004E7u, 9) == 0);      // add w7, w7, #1
    // Another register's W load says nothing of this one, and an X-form
    // write after the load forgets the fact.
    assert(hmk_case_after(hmk_w_load(11), 0x2A0903EAu, 10) == 0);
    {
        uint8_t code[24];
        write_le32(&code[0], hmk_w_load(10));
        write_le32(&code[4], 0xAA0B03EAu);      // mov x10, x11
        b_cond(&code[8], 10, 8);
        write_le32(&code[12], 0x2A0903EAu);     // mov w10, w9
        write_le32(&code[16], 0xAB020020u);
        ret_(&code[20]);
        DEAD_WRITES_UNCOUNTED(assert(run_buffer_check(code, 24) == 0));
    }

    // Not the forms: another constant, a shifted #1, an ADD to another
    // register, a NEG or MVN of another register, a flag setter.
    assert(hmk_case(0xD2800045u, 0) == 0);      // mov x5, #2
    assert(hmk_case(0xD2A00025u, 0) == 0);      // mov x5, #1, lsl #16
    assert(hmk_case(0x91000507u, 0) == 0);      // add x7, x8, #1
    assert(hmk_case(0xCB0403E3u, 0) == 0);      // neg x3, x4
    assert(hmk_case(0xAA2403E3u, 0) == 0);      // mvn x3, x4
    assert(hmk_case(0xB10004E7u, 0) == 0);      // adds x7, x7, #1

    // Rd = 31 is a no-op MOV or an ADD to SP; mov Rd, Rd is the no-op
    // its own check reports.
    assert(hmk_case(0xAA0903FFu, 0) == 0);      // mov xzr, x9
    assert(hmk_case(0x910007FFu, 0) == 0);      // add sp, sp, #1
    g_uncounted = "redundant MOV to self";
    assert(hmk_case(0xAA0303E3u, 0) == 0);      // mov x3, x3
    g_uncounted = NULL;

    // The branch must step over exactly one instruction, under a
    // condition, and be B.cond proper.
    uint8_t code[20];
    b_cond(&code[0], 10, 12);                   // over two
    write_le32(&code[4], 0xAA0903EAu);
    write_le32(&code[8], 0xAA0B03ECu);          // mov x12, x11
    write_le32(&code[12], 0xAB020020u);
    ret_(&code[16]);
    assert(run_driver_check(code, 20, 0) == 0);
    assert(hmk_case(0xAA0903EAu, 14) == 0);     // b.al
    b_cond(&code[0], 10, 8);
    write_le32(&code[4], 0xAA0903EAu);
    write_le32(&code[8], 0xAB020020u);
    ret_(&code[12]);
    bc_cond(&code[0], 10, 8);
    assert(run_driver_check(code, 16, 0) == 0);

    // A branch onto the skipped instruction from elsewhere is a side
    // entry: on that path the MOV ran unconditionally.
    b_cond(&code[0], 10, 8);
    write_le32(&code[4], 0xAA0903EAu);
    write_le32(&code[8], 0xAB020020u);
    cbz_w(&code[12], 5, -8);                    // cbz w5, 4
    ret_(&code[16]);
    assert(run_driver_check(code, 20, 0) == 0);
}

// check_bcond_cmp_bcond: a B.cond, a CMP/CMN a CCMP can repeat, and a
// second B.cond that shares the first's target (OR) or sits where the
// first lands (AND) fold to a CCMP in the first branch's slot. Only the
// merged exit -- the shared target for OR, the fall-through for AND --
// must prove NZCV dead, so the driver loop runs (the target scan and
// the side-entry gate want the scanned buffer).
static void cbc_kill_w(uint8_t out[4])
{
    write_le32(out, 0x2B020020u);           // adds w0, w1, w2
}

static void cbc_read_w(uint8_t out[4])
{
    write_le32(out, 0x1A820023u);           // csel w3, w1, w2, eq
}

// A reader no zero test of w2 decides (w2 != 0 says nothing of LT);
// both write w3, which nothing overwrites, so no dead write joins in.
static void cbc_read_lt_w(uint8_t out[4])
{
    write_le32(out, 0x1A82B023u);           // csel w3, w1, w2, lt
}

// OR: b.eq L ; cmp w2, #imm ; b.eq L, with L at +28 from the start;
// what sits at the fall-through (16) and the target (28) is the
// caller's.
static void cbc_or_frame(uint8_t code[36], unsigned imm, unsigned cond2)
{
    cmp_w_imm(&code[0], 1, 3);
    b_cond(&code[4], 0, 24);                // b.eq 28
    cmp_w_imm(&code[8], 2, imm);
    b_cond(&code[12], cond2, 16);           // b.<cond2> 28
    ret_(&code[16]);
    write_le32(&code[20], 0xD503201Fu);     // nop
    write_le32(&code[24], 0xD503201Fu);
    cbc_kill_w(&code[28]);
    ret_(&code[32]);
}

// AND: b.ge S ; cmp x3, x4 ; b.lt L ; S: with S the fall-through at 16
// and L at 24.
static void cbc_and_frame(uint8_t code[32])
{
    cmp_x_reg(&code[0], 1, 2);
    b_cond(&code[4], 10, 12);               // b.ge 16
    cmp_x_reg(&code[8], 3, 4);
    b_cond(&code[12], 11, 12);              // b.lt 24
    cbc_kill_w(&code[16]);
    ret_(&code[20]);
    cbc_read_w(&code[24]);                  // the target may read: it is
    ret_(&code[28]);                        // reached through the compare
}

static void test_bcond_cmp_bcond(void)
{
    uint8_t code[48];

    // OR, immediate form: one finding.
    cbc_or_frame(code, 13, 0);
    assert(run_driver_check(code, 36, 0) == 1);

    // AND, register form, the target reading the flags: one finding.
    cbc_and_frame(code);
    assert(run_driver_check(code, 32, 0) == 1);

    // OR with a reader at the shared target: the constant flags would
    // reach it.
    cbc_or_frame(code, 13, 0);
    cbc_read_w(&code[28]);
    assert(run_driver_check(code, 36, 0) == 0);

    // AND with a reader at the fall-through: the same.
    cbc_and_frame(code);
    cbc_read_w(&code[16]);
    assert(run_driver_check(code, 32, 0) == 0);

    // The CCMP immediate is five bits: 31 folds, 32 does not.
    cbc_or_frame(code, 31, 0);
    assert(run_driver_check(code, 36, 0) == 1);
    cbc_or_frame(code, 32, 0);
    assert(run_driver_check(code, 36, 0) == 0);

    // A shifted or extended register has no CCMP spelling.
    cbc_and_frame(code);
    write_le32(&code[8], 0xEB040C7Fu);      // cmp x3, x4, lsl #3
    assert(run_driver_check(code, 32, 0) == 0);
    cbc_and_frame(code);
    write_le32(&code[8], 0xEB24407Fu);      // cmp x3, w4, uxtw
    assert(run_driver_check(code, 32, 0) == 0);

    // SP cannot be a CCMP operand.
    cbc_or_frame(code, 13, 0);
    cmp_x_imm(&code[8], 31, 13);            // cmp sp, #13
    assert(run_driver_check(code, 36, 0) == 0);

    // A zero test under EQ is the CBZ fold's; under GT it is this one's.
    // A reader at the fall-through keeps the CBZ fold out (it needs
    // both edges dead) without touching this fold's one proof.
    cbc_or_frame(code, 0, 0);
    cbc_read_lt_w(&code[16]);
    assert(run_driver_check(code, 36, 0) == 0);
    cbc_or_frame(code, 0, 12);
    cbc_read_lt_w(&code[16]);
    assert(run_driver_check(code, 36, 0) == 1);

    // A CMN folds to a CCMN.
    cbc_or_frame(code, 13, 0);
    cmn_w_imm(&code[8], 2, 5);
    assert(run_driver_check(code, 36, 0) == 1);

    // A branch onto the compare is a side entry.
    cbc_or_frame(code, 13, 0);
    cbz_w(&code[20], 5, -12);               // cbz w5, 8
    assert(run_driver_check(code, 36, 0) == 0);

    // The first branch skipping only the compare lands on the second
    // branch: a side entry too, and not the shape.
    cbc_or_frame(code, 13, 0);
    b_cond(&code[4], 0, 8);
    assert(run_driver_check(code, 36, 0) == 0);

    // BC.cond in either slot is left alone.
    cbc_or_frame(code, 13, 0);
    bc_cond(&code[4], 0, 24);
    assert(run_driver_check(code, 36, 0) == 0);
    cbc_or_frame(code, 13, 0);
    bc_cond(&code[12], 0, 16);
    assert(run_driver_check(code, 36, 0) == 0);

    // Both branches to the next instruction is neither shape: the one
    // finding is check_branch_to_next's on the second.
    cbc_or_frame(code, 13, 0);
    b_cond(&code[4], 0, 12);
    b_cond(&code[12], 0, 4);
    assert(run_driver_check(code, 36, 0) == 1);

    // Three compares to one target: two links, the middle branch
    // closing one finding and opening the next.
    cmp_w_imm(&code[0], 1, 3);
    b_cond(&code[4], 0, 32);                // b.eq 36
    cmp_w_imm(&code[8], 1, 4);
    b_cond(&code[12], 0, 24);               // b.eq 36
    cmp_w_imm(&code[16], 1, 5);
    b_cond(&code[20], 0, 16);               // b.eq 36
    ret_(&code[24]);
    write_le32(&code[28], 0xD503201Fu);
    write_le32(&code[32], 0xD503201Fu);
    cbc_kill_w(&code[36]);
    ret_(&code[40]);
    assert(run_driver_check(code, 44, 0) == 2);
}

static void test_cmpbr_fold(void)
{
    uint8_t code[24];

    // Every expressible condition folds off a plain register compare.
    for (size_t i = 0; i < 10; i++) {
        cmp_x_reg(&code[0], 1, 2);
        cmpbr_frame(code, cmpbr_conds[i]);
        assert(run_cmpbr_check(code, 16) == 1);
    }

    // MI/PL read a sign and VS/VC an overflow that no comparison of
    // two values reproduces; AL/NV are not conditions.
    for (size_t i = 0; i < 6; i++) {
        cmp_x_reg(&code[0], 1, 2);
        cmpbr_frame(code, cmpbr_conds_absent[i]);
        assert(run_cmpbr_check(code, 16) == 0);
    }

    // The W form folds the same way.
    cmp_w_reg(&code[0], 3, 4);
    cmpbr_frame(code, 9);                   // b.ls
    assert(run_cmpbr_check(code, 16) == 1);

    // The immediate comparand is an unsigned 6-bit field. EQ/NE and
    // GT/LT/HI/LO encode it directly, reaching 0..63.
    static const unsigned direct[6] = {0, 1, 12, 11, 8, 3};
    for (size_t i = 0; i < 6; i++) {
        cmp_x_imm(&code[0], 1, 63);
        cmpbr_frame(code, direct[i]);
        assert(run_cmpbr_check(code, 16) == 1);

        cmp_x_imm(&code[0], 1, 64);
        cmpbr_frame(code, direct[i]);
        assert(run_cmpbr_check(code, 16) == 0);
    }

    // GE and HS assemble as CBGT/CBHI of imm-1, so their window is
    // 1..64.
    static const unsigned minus_one[2] = {10, 2};    // GE, HS
    for (size_t i = 0; i < 2; i++) {
        cmp_x_imm(&code[0], 1, 1);
        cmpbr_frame(code, minus_one[i]);
        assert(run_cmpbr_check(code, 16) == 1);

        cmp_x_imm(&code[0], 1, 64);
        cmpbr_frame(code, minus_one[i]);
        assert(run_cmpbr_check(code, 16) == 1);

        cmp_x_imm(&code[0], 1, 65);
        cmpbr_frame(code, minus_one[i]);
        assert(run_cmpbr_check(code, 16) == 0);
    }

    // LE and LS assemble as CBLT/CBLO of imm+1, so their window stops
    // at 62.
    static const unsigned plus_one[2] = {13, 9};     // LE, LS
    for (size_t i = 0; i < 2; i++) {
        cmp_x_imm(&code[0], 1, 62);
        cmpbr_frame(code, plus_one[i]);
        assert(run_cmpbr_check(code, 16) == 1);

        cmp_x_imm(&code[0], 1, 63);
        cmpbr_frame(code, plus_one[i]);
        assert(run_cmpbr_check(code, 16) == 0);
    }

    // A zero comparand belongs to the baseline folds -- CBZ/CBNZ for
    // EQ/NE/HI/LS, TBZ/TBNZ for GE/LT, and nothing at all for the
    // constant-valued HS/LO. Arming the feature must not add a second
    // report of the same pair, so the count matches the unarmed run.
    static const unsigned zero_reserved[8] = {0, 1, 8, 9, 10, 11, 2, 3};
    for (size_t i = 0; i < 8; i++) {
        cmp_x_imm(&code[0], 1, 0);
        cmpbr_frame(code, zero_reserved[i]);
        assert(run_cmpbr_check(code, 16) == run_cmpbr_unarmed(code, 16));
    }
    // ... and that comparison has teeth: the baseline fold does fire.
    cmp_x_imm(&code[0], 1, 0);
    cmpbr_frame(code, 0);                   // b.eq -> cbz
    assert(run_cmpbr_unarmed(code, 16) == 1);

    // GT and LE do survive a zero comparand: no baseline instruction
    // tests "> 0" or "<= 0" in one word.
    cmp_x_imm(&code[0], 1, 0);
    cmpbr_frame(code, 12);                  // b.gt
    assert(run_cmpbr_unarmed(code, 16) == 0);
    assert(run_cmpbr_check(code, 16) == 1);

    cmp_x_imm(&code[0], 1, 0);
    cmpbr_frame(code, 13);                  // b.le
    assert(run_cmpbr_check(code, 16) == 1);

    // `cmp Rn, XZR` is the register spelling of `cmp Rn, #0` and
    // opens as the immediate form, so it obeys the same split.
    cmp_x_reg(&code[0], 1, 31);
    cmpbr_frame(code, 13);                  // b.le -> cble x1, #0
    assert(run_cmpbr_check(code, 16) == 1);

    cmp_x_reg(&code[0], 1, 31);
    cmpbr_frame(code, 0);                   // b.eq -> the CBZ fold
    assert(run_cmpbr_check(code, 16) == run_cmpbr_unarmed(code, 16));

    // CB replaces the compare, 4 bytes ahead of the branch, so the
    // displacement it must encode is imm19 + 1 words against a signed
    // 9-bit field: +-1KB where B.cond had +-1MB.
    assert(cmpbr_range_case(254 * 4) == 1);     // imm19 + 1 ==  255
    assert(cmpbr_range_case(255 * 4) == 0);     // imm19 + 1 ==  256
    assert(cmpbr_range_case(-257 * 4) == 1);    // imm19 + 1 == -256
    assert(cmpbr_range_case(-258 * 4) == 0);    // imm19 + 1 == -257

    // BC.cond carries the Armv8.8 branch-consistency hint, which CB
    // cannot.
    cmp_x_reg(&code[0], 1, 2);
    cmpbr_frame(code, 12);
    bc_cond(&code[4], 12, 8);
    assert(run_cmpbr_check(code, 16) == 0);

    // Rn = 31 is SP in the immediate form, which CB cannot encode,
    // and a degenerate XZR compare in the register one.
    cmp_x_imm(&code[0], 31, 16);
    cmpbr_frame(code, 12);
    assert(run_cmpbr_check(code, 16) == 0);

    cmp_x_reg(&code[0], 31, 2);
    cmpbr_frame(code, 12);
    assert(run_cmpbr_check(code, 16) == 0);

    // Shifted and shift-12 compares, CMN and TST: no CB counterpart.
    cmp_x_reg_lsl(&code[0], 1, 2, 3);
    cmpbr_frame(code, 12);
    assert(run_cmpbr_check(code, 16) == 0);

    write_le32(&code[0], 0xF140043Fu | (1u << 5));   // cmp x1, #1, lsl #12
    cmpbr_frame(code, 12);
    assert(run_cmpbr_check(code, 16) == 0);

    cmn_x_reg_sr(&code[0], 1, 2);
    cmpbr_frame(code, 12);
    assert(run_cmpbr_check(code, 16) == 0);

    tst_w_reg(&code[0], 1, 2);
    cmpbr_frame(code, 12);
    assert(run_cmpbr_check(code, 16) == 0);

    // Strict adjacency: an instruction between the compare and the
    // branch expires the pair.
    cmp_x_reg(&code[0], 1, 2);
    write_le32(&code[4], 0xD503201Fu);      // nop
    b_cond(&code[8], 12, 8);                // -> the ret at 16
    cmp_x_imm(&code[12], 9, 0);
    write_le32(&code[16], 0xD65F03C0u);     // ret
    assert(run_cmpbr_check(code, 20) == 0);

    // A RET on the fall-through is a safe terminator too: the flags
    // die with the function.
    cmp_x_reg(&code[0], 1, 2);
    cmpbr_frame(code, 12);
    write_le32(&code[8], 0xD65F03C0u);      // ret
    assert(run_cmpbr_check(code, 16) == 1);

    // A flag reader on the fall-through keeps the compare alive.
    cmp_x_reg(&code[0], 1, 2);
    cmpbr_frame(code, 12);
    write_le32(&code[8], 0x9A9FA7E0u);      // cset x0, lt
    assert(run_cmpbr_check(code, 16) == 0);

    cmp_x_reg(&code[0], 1, 2);
    cmpbr_frame(code, 12);
    b_cond(&code[8], 0, -8);                // b.eq back to the compare
    assert(run_cmpbr_check(code, 16) == 0);

    // The taken edge is proven, not assumed -- clang's three-way
    // comparator branches twice off one compare, and the target's
    // b.ge would read flags the fold deletes.
    cmp_x_reg(&code[0], 10, 11);
    b_cond(&code[4], 13, 12);               // b.le -> offset 16
    write_le32(&code[8], 0x52800020u);      // mov w0, #1
    write_le32(&code[12], 0xD65F03C0u);     // ret (fall-through kill)
    b_cond(&code[16], 10, -16);             // b.ge back to the compare
    write_le32(&code[20], 0xD65F03C0u);     // ret
    assert(run_cmpbr_check(code, 24) == 0);

    // The same shape with a flag overwrite at the target instead
    // folds: both edges now die unread.
    cmp_x_reg(&code[0], 10, 11);
    b_cond(&code[4], 13, 12);               // b.le -> offset 16
    write_le32(&code[8], 0x52800020u);      // mov w0, #1
    write_le32(&code[12], 0xD65F03C0u);     // ret
    cmp_x_imm(&code[16], 9, 0);
    write_le32(&code[20], 0xD65F03C0u);     // ret
    assert(run_cmpbr_check(code, 24) == 1);

    // Without -m cmpbr the check is silent on the same bytes.
    cmp_x_reg(&code[0], 1, 2);
    cmpbr_frame(code, 12);
    assert(run_cmpbr_unarmed(code, 16) == 0);

    // And with no scanned buffer there is no target to prove, so it
    // stays silent rather than assuming.
    cmp_x_reg(&code[0], 1, 2);
    cmpbr_frame(code, 12);
    assert(run_features_check(code, 16, ARMLINT_FEATURE_CMPBR) == 0);
}

// Words are written little-endian into a buffer; the chain check's
// proofs read it (the branch target's NZCV), so every case runs with
// one.
static const char *const kCcc = "CMP + CCMP chain decidable by one compare";

static int run_ccc_words(const uint32_t *words, size_t n, char *detail)
{
    uint8_t code[64];
    assert(n * 4u <= sizeof(code));
    for (size_t i = 0; i < n; i++) {
        write_le32(&code[4u * i], words[i]);
    }
    detail[0] = '\0';
    return run_named_buffer_check(code, n * 4u, kCcc, detail,
                                  ARMLINT_FINDING_DETAIL_LEN);
}

static void test_ccmp_chain(void)
{
    char d[ARMLINT_FINDING_DETAIL_LEN];

    // -- Positives. Each fall-through and each branch target overwrites
    //    NZCV before reading it. --

    // rustc_ast's attribute test: x != 254 && x == 21 is x == 21.
    const uint32_t rustc[] = {
        0x7103F93Fu,    // cmp  w9, #254
        0x7A551920u,    // ccmp w9, #21, #0, ne
        0x54000060u,    // b.eq #12            -> 0x14
        0x7100041Fu,    // cmp  w0, #1         (fall-through overwrite)
        0xD65F03C0u,    // ret
        0x7100083Fu,    // cmp  w1, #2         (target overwrite)
        0xD65F03C0u,    // ret
    };
    assert(run_ccc_words(rustc, 7, d) == 1);
    assert(strcmp(d, "-> cmp w9, #0x15 ; b.eq 0x14") == 0);

    // uutils' one compare twice: cmp x9, #2 ; ccmp x9, #2, #0, hs.
    const uint32_t twice[] = {
        0xF100093Fu, 0xFA422920u, 0x54000060u, 0x7100041Fu, 0xD65F03C0u,
        0x7100083Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(twice, 7, d) == 1);
    assert(strcmp(d, "-> cmp x9, #0x2 ; b.eq 0x14") == 0);

    // Three links, a new constant: x not in {13, 22} and x >= 29 is
    // x >= 29.
    const uint32_t three[] = {
        0x7100351Fu,    // cmp  w8, #13
        0x7A561904u,    // ccmp w8, #22, #4, ne
        0x7A5D1900u,    // ccmp w8, #29, #0, ne
        0x54000062u,    // b.hs #12            -> 0x18
        0x7100041Fu, 0xD65F03C0u, 0x7100083Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(three, 8, d) == 1);
    assert(strcmp(d, "-> cmp w8, #0x1d ; b.hs 0x18") == 0);

    // A new spelling: cmn w8, #1 ; ccmp w8, #1, #0, ne is x == 1.
    const uint32_t spell[] = {
        0x3100051Fu, 0x7A411900u, 0x54000060u, 0x7100041Fu, 0xD65F03C0u,
        0x7100083Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(spell, 7, d) == 1);
    assert(strcmp(d, "-> cmp w8, #0x1 ; b.eq 0x14") == 0);

    // A compare with zero under EQ ahead of a branch is CBZ:
    // x != 5 && x == 0.
    const uint32_t zero[] = {
        0x7100141Fu,    // cmp  w0, #5
        0x7A401800u,    // ccmp w0, #0, #0, ne
        0x54000060u, 0x7100083Fu, 0xD65F03C0u, 0x7100083Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(zero, 7, d) == 1);
    assert(strcmp(d, "-> cbz w0, 0x14") == 0);

    // CSEL-family readers keep their operands. CSET prints its
    // condition inverted, which the rendering follows.
    const uint32_t cset[] = {
        0xF1000D1Fu,    // cmp  x8, #3
        0xFA441900u,    // ccmp x8, #4, #0, ne
        0x1A9F17E0u,    // cset w0, eq
        0xEB02003Fu,    // cmp  x1, x2
        0xD65F03C0u,
    };
    assert(run_ccc_words(cset, 5, d) == 1);
    assert(strcmp(d, "-> cmp x8, #0x4 ; cset w0, eq") == 0);
    const uint32_t csel[] = {
        0xF1000D1Fu, 0xFA441900u,
        0x9A820020u,    // csel x0, x1, x2, eq
        0xEB02003Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(csel, 5, d) == 1);
    assert(strcmp(d, "-> cmp x8, #0x4 ; csel x0, x1, x2, eq") == 0);

    // -- Negatives. --

    // x == 3 || x == 4 is two values, which no one compare tests.
    const uint32_t two[] = {
        0xF1000D1Fu,
        0xFA441904u,    // ccmp x8, #4, #4, ne
        0x1A9F17E0u, 0xEB02003Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(two, 5, d) == 0);

    // A predicate that is constant (x >= 0 unsigned, twice) decides
    // nothing: another fold, not this one.
    const uint32_t constant[] = {
        0x7100001Fu,    // cmp  w0, #0
        0x7A402802u,    // ccmp w0, #0, #2, hs
        0x54000062u,    // b.hs #12
        0x7100041Fu, 0xD65F03C0u, 0x7100083Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(constant, 7, d) == 0);

    // The fall-through reads the chain's flags again.
    const uint32_t ft_read[] = {
        0x7103F93Fu, 0x7A551920u, 0x54000060u,
        0x54000043u,    // b.lo #8
        0xD65F03C0u, 0x7100083Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(ft_read, 7, d) == 0);

    // The branch target reads them.
    const uint32_t tgt_read[] = {
        0x7103F93Fu, 0x7A551920u, 0x54000060u, 0x7100041Fu, 0xD65F03C0u,
        0x54000048u,    // b.hi #8 (the target)
        0xD65F03C0u, 0xD65F03C0u,
    };
    assert(run_ccc_words(tgt_read, 8, d) == 0);

    // A branch lands on the CCMP, which it reaches without the CMP.
    const uint32_t side[] = {
        0x7103F93Fu, 0x7A551920u,
        0x54000080u,    // b.eq #16            -> 0x18
        0x7100041Fu,
        0xB5FFFFA3u,    // cbnz x3, #-12       -> the CCMP
        0xD65F03C0u, 0x7100083Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(side, 8, d) == 0);

    // The CCMP compares another register.
    const uint32_t other[] = {
        0x7103F93Fu,
        0x7A551940u,    // ccmp w10, #21, #0, ne
        0x54000060u, 0x7100041Fu, 0xD65F03C0u, 0x7100083Fu, 0xD65F03C0u,
    };
    assert(run_ccc_words(other, 7, d) == 0);
}

// EOR / BIC (vector, three-same). q selects the 8B (0) or 16B (1)
// form; BIC computes Vd = Vn AND NOT Vm.
static void vec_eor(uint8_t out[4], unsigned q, unsigned rd,
                    unsigned rn, unsigned rm)
{
    write_le32(out, 0x2E201C00u | ((q & 1u) << 30)
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void vec_bic(uint8_t out[4], unsigned q, unsigned rd,
                    unsigned rn, unsigned rm)
{
    write_le32(out, 0x0E601C00u | ((q & 1u) << 30)
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// AND (vector, 16B) -- a different op in the same encoding class,
// which must not open the fold.
static void vec_and(uint8_t out[4], unsigned rd, unsigned rn,
                    unsigned rm)
{
    write_le32(out, 0x4E201C00u
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void vec_orr(uint8_t out[4], unsigned q, unsigned rd,
                    unsigned rn, unsigned rm)
{
    write_le32(out, 0x0EA01C00u | ((q & 1u) << 30)
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void vec_orn(uint8_t out[4], unsigned q, unsigned rd,
                    unsigned rn, unsigned rm)
{
    write_le32(out, 0x0EE01C00u | ((q & 1u) << 30)
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// SUB (vector, three-same): size at bits 23..22 picks the element
// width and every one of them collapses to zero.
static void vec_sub(uint8_t out[4], unsigned q, unsigned size,
                    unsigned rd, unsigned rn, unsigned rm)
{
    write_le32(out, 0x2E208400u | ((q & 1u) << 30) | ((size & 3u) << 22)
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// BSL (vector): shares EOR's U bit, separated by size. It reads the
// destination as a third source, so it is a different shape.
static void vec_bsl(uint8_t out[4], unsigned q, unsigned rd,
                    unsigned rn, unsigned rm)
{
    write_le32(out, 0x2E601C00u | ((q & 1u) << 30)
        | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// The vector twin of the self-op identity. Every case is 1-for-1 with
// no liveness argument, so run_helper_check counts it directly.
// Logical and ADD/SUB shifted-register encoders with an explicit Rm,
// so a test can put the zero register there. opc/N pick the member of
// the logical class; S picks the flag-setting variants, which this
// check must decline.
static void log_sr(uint8_t out[4], unsigned sf, unsigned opc, unsigned n,
                   unsigned rd, unsigned rn, unsigned rm)
{
    write_le32(out, 0x0A000000u | ((sf & 1u) << 31) | ((opc & 3u) << 29)
        | ((n & 1u) << 21) | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void addsub_sr(uint8_t out[4], unsigned sf, unsigned is_sub,
                      unsigned s_bit, unsigned rd, unsigned rn,
                      unsigned rm)
{
    write_le32(out, 0x0B000000u | ((sf & 1u) << 31) | ((is_sub & 1u) << 30)
        | ((s_bit & 1u) << 29) | ((rm & 0x1Fu) << 16)
        | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

// An ALU op whose Rm is the zero register collapses. The canonical
// degenerate spellings put ZR in Rn instead, so the whole alias table
// stays out without being enumerated.
static void test_zr_operand_alu(void)
{
    uint8_t code[4];
    const unsigned ZR = 31;

    // Collapses to a copy of Rn.
    log_sr(&code[0], 0, 1, 0, 0, 1, ZR);        // orr w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);
    log_sr(&code[0], 1, 1, 0, 0, 1, ZR);        // orr x0, x1, xzr
    assert(run_helper_check(code, 4) == 1);
    log_sr(&code[0], 0, 2, 0, 0, 1, ZR);        // eor w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);
    log_sr(&code[0], 0, 0, 1, 0, 1, ZR);        // bic w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);
    addsub_sr(&code[0], 0, 0, 0, 0, 1, ZR);     // add w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);
    addsub_sr(&code[0], 0, 1, 0, 0, 1, ZR);     // sub w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);

    // Collapses to zero.
    log_sr(&code[0], 0, 0, 0, 0, 1, ZR);        // and w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);
    mul_w(&code[0], 0, 1, ZR);                  // mul w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);

    // Collapses to all-ones, and to NOT Rn.
    log_sr(&code[0], 0, 1, 1, 0, 1, ZR);        // orn w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);
    log_sr(&code[0], 0, 2, 1, 0, 1, ZR);        // eon w0, w1, wzr
    assert(run_helper_check(code, 4) == 1);

    // N) The canonical spellings, which all put ZR in Rn. Flagging any
    //    of these would report the assembler's own output for `mov`,
    //    `neg` and `mvn`.
    log_sr(&code[0], 0, 1, 0, 0, ZR, 1);        // mov w0, w1
    assert(run_helper_check(code, 4) == 0);
    addsub_sr(&code[0], 0, 1, 0, 0, ZR, 1);     // neg w0, w1
    assert(run_helper_check(code, 4) == 0);
    log_sr(&code[0], 0, 1, 1, 0, ZR, 1);        // mvn w0, w1
    assert(run_helper_check(code, 4) == 0);

    // N) The S-variants. Their flag write is a second result the
    //    rewrite would drop, so they belong to the dead-flag candidate
    //    rather than here. This is not hypothetical: the first version
    //    of the ADD/SUB mask left the S bit free and reported three
    //    `adds` in Go, which is how the corpus figure came out at 95
    //    instead of the swept 90.
    addsub_sr(&code[0], 0, 0, 1, 0, 1, ZR);     // adds w0, w1, wzr
    assert(run_helper_check(code, 4) == 0);
    addsub_sr(&code[0], 0, 1, 1, 0, 1, ZR);     // subs w0, w1, wzr
    assert(run_helper_check(code, 4) == 0);
    log_sr(&code[0], 0, 3, 0, 0, 1, ZR);        // ands w0, w1, wzr
    assert(run_helper_check(code, 4) == 0);

    // N) A ZR destination writes nothing at all; that is the
    //    dead-ZR-write candidate, which the corpus measures at zero.
    log_sr(&code[0], 0, 1, 0, ZR, 1, ZR);
    assert(run_helper_check(code, 4) == 0);

    // N) A real Rm is not this shape.
    log_sr(&code[0], 0, 1, 0, 0, 1, 2);         // orr w0, w1, w2
    assert(run_helper_check(code, 4) == 0);
}

static void test_vector_self_op(void)
{
    uint8_t code[8];
    const char *name = "vector self-op identity";

    // Collapses to zero. The corpus shape, and all 351 of its sites are
    // in place: eor v26.16b, v26.16b, v26.16b.
    vec_eor(&code[0], 1, 26, 26, 26);       // -> movi v26.2d, #0
    assert(run_helper_check(code, 4) == 1);
    vec_eor(&code[0], 1, 4, 0, 0);          // fresh destination
    assert(run_helper_check(code, 4) == 1);
    vec_eor(&code[0], 0, 4, 0, 0);          // D-form source, same rewrite
    assert(run_helper_check(code, 4) == 1);

    // BIC and SUB reach zero too; SUB at every element size.
    vec_bic(&code[0], 1, 4, 0, 0);
    assert(run_helper_check(code, 4) == 1);
    for (unsigned size = 0; size < 4; size++) {
        vec_sub(&code[0], 1, size, 4, 0, 0);
        assert(run_helper_check(code, 4) == 1);
    }

    // AND with a fresh destination is a register copy.
    vec_and(&code[0], 4, 0, 0);             // -> mov v4.16b, v0.16b
    assert(run_helper_check(code, 4) == 1);

    // In place, AND and ORR write a register its own value: deletable.
    vec_and(&code[0], 0, 0, 0);
    assert(run_helper_check(code, 4) == 1);
    vec_orr(&code[0], 1, 7, 7, 7);
    assert(run_helper_check(code, 4) == 1);

    // ... at 16B. At 8B the identity still zeroes bits 64..127, which
    // deleting it would keep (tools/rwfuzz found the deletion).
    vec_orr(&code[0], 0, 7, 7, 7);
    assert(run_helper_check(code, 4) == 0);

    // N) The one member that must never be flagged: `orr Vd, Vn, Vn`
    //    with Rd != Rn IS the canonical vector MOV, emitted for every
    //    `mov vd.16b, vn.16b`. Counting these inflated a first pass
    //    over this shape from 353 to 2,158.
    vec_orr(&code[0], 1, 4, 0, 0);
    assert(run_helper_check(code, 4) == 0);
    vec_orr(&code[0], 0, 4, 0, 0);
    assert(run_helper_check(code, 4) == 0);

    // N) Sources differ: not a self-op at all.
    vec_eor(&code[0], 1, 4, 0, 1);
    assert(run_helper_check(code, 4) == 0);
    vec_and(&code[0], 4, 0, 1);
    assert(run_helper_check(code, 4) == 0);

    // N) ORN of a register with itself is all-ones, not zero and not
    //    the operand -- a different rewrite, and absent from the
    //    corpus. Left out rather than mis-reported.
    vec_orn(&code[0], 1, 4, 0, 0);
    assert(run_helper_check(code, 4) == 0);

    // N) BSL shares EOR's U bit but reads the destination as a third
    //    source, so it is a different shape even with Vn == Vm.
    vec_bsl(&code[0], 1, 4, 0, 0);
    assert(run_helper_check(code, 4) == 0);

    // The scalar twin still owns the general-register forms; this
    // check must not also claim them.
    eor_x(&code[0], 3, 5, 5);
    assert(run_named_check(code, 4, name) == 0);
    assert(run_helper_check(code, 4) == 1);
}

static void test_sha3_fold(void)
{
    uint8_t code[16];

    // eor v0,v1,v2 ; eor v0,v0,v3 -> eor3 v0,v1,v2,v3. The consumer
    // overwrites the temp, so it dies structurally and the finding
    // emits at the pair.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 1, 0, 0, 3);
    assert(run_sha3_check(code, 8) == 1);

    // The temp in the consumer's other source slot folds too: EOR3 is
    // symmetric in its three sources.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 1, 0, 3, 0);
    assert(run_sha3_check(code, 8) == 1);

    // The in-place spelling compilers actually emit -- deleting the
    // producer leaves v8 holding the value the producer read.
    vec_eor(&code[0], 1, 8, 8, 9);
    vec_eor(&code[4], 1, 8, 8, 10);
    assert(run_sha3_check(code, 8) == 1);

    // bic v0,v2,v3 ; eor v0,v1,v0 -> bcax v0,v1,v2,v3.
    vec_bic(&code[0], 1, 0, 2, 3);
    vec_eor(&code[4], 1, 0, 1, 0);
    assert(run_sha3_check(code, 8) == 1);

    // The 8B forms have no EOR3/BCAX counterpart: the fused
    // instruction would write the upper half the pair zeroes.
    vec_eor(&code[0], 0, 0, 1, 2);
    vec_eor(&code[4], 0, 0, 0, 3);
    assert(run_sha3_check(code, 8) == 0);

    // Mixed widths do not fold either, in either order.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 0, 0, 0, 3);
    assert(run_sha3_check(code, 8) == 0);
    vec_eor(&code[0], 0, 0, 1, 2);
    vec_eor(&code[4], 1, 0, 0, 3);
    assert(run_sha3_check(code, 8) == 0);

    // Both consumer sources are the temp: the EOR cancels to zero,
    // which no three-operand form reproduces. Named, because the
    // consumer is a vector self-op and check_vector_self_op reports it
    // -- correctly, and on the very shape this case is built from.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 1, 4, 0, 0);
    assert(run_named_features_check(code, 8, ARMLINT_FEATURE_SHA3,
        "EOR + EOR foldable to EOR3 (SHA3)") == 0);

    // The consumer must read the temp at all.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 1, 4, 5, 6);
    assert(run_sha3_check(code, 8) == 0);

    // AND shares the encoding class but is a different op (as do
    // ORR/ORN/BSL/BIT/BIF); it never opens.
    vec_and(&code[0], 0, 1, 2);
    vec_eor(&code[4], 1, 0, 0, 3);
    assert(run_sha3_check(code, 8) == 0);

    // The consumer must be an EOR: a BIC consumer is not a
    // three-operand shape.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_bic(&code[4], 1, 0, 0, 3);
    assert(run_sha3_check(code, 8) == 0);

    // Strict adjacency.
    vec_eor(&code[0], 1, 0, 1, 2);
    write_le32(&code[4], 0xD503201Fu);      // nop
    vec_eor(&code[8], 1, 0, 0, 3);
    assert(run_sha3_check(code, 12) == 0);

    // A fresh destination leaves the temp live, so emission defers to
    // the vector-register liveness scan: an FP load of v0 is a whole-
    // register overwrite and commits it.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 1, 4, 0, 3);
    write_le32(&code[8], 0x3DC00000u);      // ldr q0, [x0]
    assert(run_sha3_check(code, 12) == 1);

    // ... and with nothing to kill the temp the scan never commits.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 1, 4, 0, 3);
    write_le32(&code[8], 0xD65F03C0u);      // ret
    assert(run_sha3_check(code, 12) == 0);

    // A run of XORs reports each adjacent pair: an EOR is both a
    // valid producer and a valid consumer, and applying either
    // rewrite alone is sound.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 1, 0, 0, 3);
    vec_eor(&code[8], 1, 0, 0, 4);
    assert(run_sha3_check(code, 12) == 2);

    // Side entry: a branch landing on the consumer skips the producer,
    // so the fused instruction would compute a different value there.
    write_le32(&code[0], 0x14000002u);      // b +8 -> the consumer
    vec_eor(&code[4], 1, 0, 1, 2);
    vec_eor(&code[8], 1, 0, 0, 3);
    write_le32(&code[12], 0xD65F03C0u);     // ret
    assert(run_sha3_check(code, 16) == 0);

    // The same window without the branch does fold.
    write_le32(&code[0], 0xD503201Fu);      // nop
    vec_eor(&code[4], 1, 0, 1, 2);
    vec_eor(&code[8], 1, 0, 0, 3);
    write_le32(&code[12], 0xD65F03C0u);     // ret
    assert(run_sha3_check(code, 16) == 1);

    // Without -m sha3 the check is silent on the same bytes.
    vec_eor(&code[0], 1, 0, 1, 2);
    vec_eor(&code[4], 1, 0, 0, 3);
    assert(run_driver_check(code, 8, 0) == 0);
}

// ADD/SUB (immediate), non-flag-setting: sf op 0 100010 sh imm12 Rn Rd.
static void addsub_imm(uint8_t out[4], unsigned sf, bool is_sub, unsigned rd,
                       unsigned rn, unsigned imm12, unsigned sh)
{
    write_le32(out, (is_sub ? 0x51000000u : 0x11000000u)
        | ((sf & 1u) << 31) | ((sh & 1u) << 22)
        | ((imm12 & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
}

static void test_add_sub_imm_chain(void)
{
    uint8_t code[16];
    // A trailing MOVZ of the producer's register commits a deferred
    // finding; where the consumer overwrites it instead, the kill is
    // structural and the pair emits on the spot.
    const uint32_t movz_x9 = 0xD2800029u;       // movz x9, #1

    // add x11, sp, #0x130 ; add x11, x11, #0x81 -> add x11, sp, #0x1b1.
    addsub_imm(&code[0], 1, false, 11, 31, 0x130, 0);
    addsub_imm(&code[4], 1, false, 11, 11, 0x81, 0);
    assert(run_chain_check(code, 8) == 1);

    // Kinds mix: sub then add renders whichever carries the sum.
    addsub_imm(&code[0], 1, true, 8, 29, 0x100, 0);
    addsub_imm(&code[4], 1, false, 8, 8, 0x30, 0);
    assert(run_chain_check(code, 8) == 1);

    // ... and add then sub, crossing back to a plain ADD.
    addsub_imm(&code[0], 1, false, 8, 9, 0x30, 0);
    addsub_imm(&code[4], 1, true, 8, 8, 0x10, 0);
    assert(run_chain_check(code, 8) == 1);

    // Cancelling adjustments leave a register copy.
    addsub_imm(&code[0], 1, false, 8, 9, 0x40, 0);
    addsub_imm(&code[4], 1, true, 8, 8, 0x40, 0);
    assert(run_chain_check(code, 8) == 1);

    // The W form folds the same way.
    addsub_imm(&code[0], 0, false, 8, 9, 4, 0);
    addsub_imm(&code[4], 0, false, 8, 8, 8, 0);
    assert(run_chain_check(code, 8) == 1);

    // A fresh destination leaves the producer's register live, so
    // emission defers until something provably kills it.
    addsub_imm(&code[0], 1, false, 9, 10, 4, 0);
    addsub_imm(&code[4], 1, false, 0, 9, 8, 0);
    write_le32(&code[8], movz_x9);
    assert(run_chain_check(code, 12) == 1);

    // ... and with the register still live afterward, nothing emits.
    addsub_imm(&code[0], 1, false, 9, 10, 4, 0);
    addsub_imm(&code[4], 1, false, 0, 9, 8, 0);
    write_le32(&code[8], 0xD65F03C0u);          // ret
    assert(run_chain_check(code, 12) == 0);

    // Encodability of the SUM is the gate. 4095 fits the plain field;
    // 4096 fits the shifted one; 4097 is neither.
    addsub_imm(&code[0], 1, false, 8, 9, 4000, 0);
    addsub_imm(&code[4], 1, false, 8, 8, 95, 0);
    assert(run_chain_check(code, 8) == 1);
    addsub_imm(&code[0], 1, false, 8, 9, 4000, 0);
    addsub_imm(&code[4], 1, false, 8, 8, 96, 0);
    assert(run_chain_check(code, 8) == 1);      // 4096 == 0x1000
    addsub_imm(&code[0], 1, false, 8, 9, 4000, 0);
    addsub_imm(&code[4], 1, false, 8, 8, 97, 0);
    assert(run_chain_check(code, 8) == 0);      // 4097 encodes neither way

    // The same three bounds on the negative side.
    addsub_imm(&code[0], 1, true, 8, 9, 4000, 0);
    addsub_imm(&code[4], 1, true, 8, 8, 95, 0);
    assert(run_chain_check(code, 8) == 1);
    addsub_imm(&code[0], 1, true, 8, 9, 4000, 0);
    addsub_imm(&code[4], 1, true, 8, 8, 97, 0);
    assert(run_chain_check(code, 8) == 0);

    // Two shifted adjustments whose sum is still a multiple of 4096.
    addsub_imm(&code[0], 1, false, 8, 9, 1, 1);
    addsub_imm(&code[4], 1, false, 8, 8, 1, 1);
    assert(run_chain_check(code, 8) == 1);

    // The compiler's own split of a wide constant is already minimal:
    // 0x1000 + 0x20 is neither an imm12 nor a multiple of 4096.
    addsub_imm(&code[0], 1, false, 8, 8, 1, 1);
    addsub_imm(&code[4], 1, false, 8, 8, 0x20, 0);
    assert(run_chain_check(code, 8) == 0);

    // Widths must agree: a W-form sum is zero-extended before an
    // X-form consumer reads it.
    addsub_imm(&code[0], 0, false, 8, 9, 4, 0);
    addsub_imm(&code[4], 1, false, 8, 8, 8, 0);
    assert(run_chain_check(code, 8) == 0);
    addsub_imm(&code[0], 1, false, 8, 9, 4, 0);
    addsub_imm(&code[4], 0, false, 8, 8, 8, 0);
    assert(run_chain_check(code, 8) == 0);

    // Flag-setting forms never participate: an ADDS producer's NZCV
    // write would be lost, and an ADDS consumer's flags depend on the
    // intermediate the fold erases.
    write_le32(&code[0], 0xB1001020u);          // adds x0, x1, #4
    addsub_imm(&code[4], 1, false, 0, 0, 8, 0);
    assert(run_chain_check(code, 8) == 0);
    addsub_imm(&code[0], 1, false, 0, 1, 4, 0);
    write_le32(&code[4], 0xB1002000u);          // adds x0, x0, #8
    assert(run_chain_check(code, 8) == 0);

    // A producer writing SP never opens: the stack pointer is never
    // dead, so the first adjustment cannot be deleted.
    addsub_imm(&code[0], 1, false, 31, 31, 0x10, 0);
    addsub_imm(&code[4], 1, false, 31, 31, 0x20, 0);
    assert(run_chain_check(code, 8) == 0);

    // The consumer must read the producer's destination.
    addsub_imm(&code[0], 1, false, 8, 9, 4, 0);
    addsub_imm(&code[4], 1, false, 0, 1, 8, 0);
    assert(run_chain_check(code, 8) == 0);

    // A gap is fine: the fold is about the two constants, not about
    // the two instructions being neighbours. The scan runs a window,
    // and the finding spans producer through consumer so the
    // side-entry gate covers what is between them.
    addsub_imm(&code[0], 1, false, 8, 9, 4, 0);
    write_le32(&code[4], 0xD503201Fu);          // nop
    addsub_imm(&code[8], 1, false, 8, 8, 8, 0);
    assert(run_chain_check(code, 12) == 1);

    // N) ... but not if the gap READS the intermediate: the producer
    //    has to stay for that use, so nothing is saved.
    addsub_imm(&code[0], 1, false, 8, 9, 4, 0);
    add_x(&code[4], 5, 8, 6);                   // reads x8
    addsub_imm(&code[8], 1, false, 8, 8, 8, 0);
    assert(run_chain_check(code, 12) == 0);

    // N) ... nor if the gap moves the producer's SOURCE. The rewrite
    //    reads x9 at the consumer's position instead of at the
    //    producer, so the folded constant would come off the wrong
    //    base.
    addsub_imm(&code[0], 1, false, 8, 9, 4, 0);
    movz_x(&code[4], 9, 7, 0);                  // clobbers x9
    addsub_imm(&code[8], 1, false, 8, 8, 8, 0);
    assert(run_chain_check(code, 12) == 0);

    // ... however the write is spelled: an atomic's destination, which
    // Capstone 5 gives no access flag (tools/rwfuzz found the fold
    // past one), and a load's writeback of its base.
    write_le32(&code[4], 0xF8220389u);          // ldadd x2, x9, [x28]
    assert(run_chain_check(code, 12) == 0);
    write_le32(&code[4], 0xF8408523u);          // ldr x3, [x9], #8
    assert(run_chain_check(code, 12) == 0);

    // N) ... nor across a control transfer, where a consumer in the
    //    next block is not ours to fold.
    addsub_imm(&code[0], 1, false, 8, 9, 4, 0);
    ret_(&code[4]);
    addsub_imm(&code[8], 1, false, 8, 8, 8, 0);
    assert(run_chain_check(code, 12) == 0);

    // A run of three adjustments reports each adjacent pair; applying
    // either rewrite alone is sound.
    addsub_imm(&code[0], 1, false, 8, 9, 4, 0);
    addsub_imm(&code[4], 1, false, 8, 8, 8, 0);
    addsub_imm(&code[8], 1, false, 8, 8, 16, 0);
    assert(run_chain_check(code, 12) == 2);

    // Side entry: a branch onto the consumer skips the first
    // adjustment, so the folded constant would be wrong on that path.
    write_le32(&code[0], 0x14000002u);          // b +8 -> the consumer
    addsub_imm(&code[4], 1, false, 8, 9, 4, 0);
    addsub_imm(&code[8], 1, false, 8, 8, 8, 0);
    write_le32(&code[12], 0xD65F03C0u);         // ret
    assert(run_chain_check(code, 16) == 0);

    // The same window without the branch does fold.
    write_le32(&code[0], 0xD503201Fu);          // nop
    addsub_imm(&code[4], 1, false, 8, 9, 4, 0);
    addsub_imm(&code[8], 1, false, 8, 8, 8, 0);
    write_le32(&code[12], 0xD65F03C0u);         // ret
    assert(run_chain_check(code, 16) == 1);
}

static void test_adr_fold(void)
{
    uint8_t code[12];

    // adr x8, #8 ; ldr x8, [x8] -> ldr x8, #0x8 (flag; the load
    // overwrites the address register -- structural kill).
    adr_(&code[0], 8, 8);
    ldr_x(&code[4], 8, 8, 0);
    assert(run_helper_check(code, 8) == 1);

    // W destination differs from the address: defers on x8.
    adr_(&code[0], 8, 8);
    ldr_w(&code[4], 9, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // ...and without the kill nothing is emitted.
    adr_(&code[0], 8, 8);
    ldr_w(&code[4], 9, 8, 0);
    assert(run_helper_check(code, 8) == 0);

    // LDRSW through the address.
    adr_(&code[0], 8, 8);
    write_le32(&code[4], 0xB9800000u | (8u << 5) | 8u);
    assert(run_helper_check(code, 8) == 1);

    // FP destination can never kill the address; defers.
    adr_(&code[0], 8, 8);
    ldr_d_fp(&code[4], 0, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Q form folds too.
    adr_(&code[0], 8, 8);
    ldr_q_fp(&code[4], 0, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Byte loads have no literal form.
    adr_(&code[0], 8, 8);
    ldrb_w_uimm0(&code[4], 9, 8);
    assert(run_reg_dead(code, 8, 8) == 0);

    // A non-zero load offset is not the plain address use.
    adr_(&code[0], 8, 8);
    ldr_x(&code[4], 8, 8, 1);
    assert(run_helper_check(code, 8) == 0);

    // An unaligned ADR target has no word-scaled literal spelling.
    adr_(&code[0], 8, 6);
    ldr_x(&code[4], 8, 8, 0);
    assert(run_helper_check(code, 8) == 0);

    // The literal anchors at the load's PC, 4 bytes after the ADR's:
    // a target at exactly -1MB falls off the imm19 low edge.
    adr_(&code[0], 8, -0x100000);
    ldr_x(&code[4], 8, 8, 0);
    assert(run_helper_check(code, 8) == 0);

    // adr x16, #12 ; br x16 -> b #0xc (IP0 is veneer scratch).
    adr_(&code[0], 16, 12);
    br_(&code[4], 16);
    assert(run_helper_check(code, 8) == 1);

    // x17 likewise.
    adr_(&code[0], 17, 12);
    br_(&code[4], 17);
    assert(run_helper_check(code, 8) == 1);

    // A general register may carry the address to the target; the
    // linear scan cannot follow the branch, so no fold.
    adr_(&code[0], 8, 12);
    br_(&code[4], 8);
    assert(run_helper_check(code, 8) == 0);

    // BLR is excluded: a callee legitimately receives registers.
    adr_(&code[0], 16, 12);
    write_le32(&code[4], 0xD63F0000u | (16u << 5));
    assert(run_helper_check(code, 8) == 0);

    // An intervening instruction expires the pending ADR.
    adr_(&code[0], 8, 8);
    movz_x(&code[4], 5, 1, 0);
    ldr_x(&code[8], 8, 8, 0);
    assert(run_helper_check(code, 12) == 0);
}

static void test_add_one_csel_fold(void)
{
    uint8_t code[12];

    // Else slot: add x3, x1, #1 ; csel x3, x2, x3, lt
    //   -> csinc x3, x2, x1, lt (flag; condition carries over).
    add_x_imm(&code[0], 3, 1, 1);
    csel_x(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 1);

    // Then slot: add x3, x1, #1 ; csel x3, x3, x2, lt
    //   -> csinc x3, x2, x1, ge (operands swap, condition inverts).
    add_x_imm(&code[0], 3, 1, 1);
    csel_x(&code[4], 3, 3, 2, 11);
    assert(run_helper_check(code, 8) == 1);

    // W-form, else slot.
    add_w_imm(&code[0], 3, 1, 1);
    csel_w(&code[4], 3, 2, 3, 8);
    assert(run_helper_check(code, 8) == 1);

    // In-place increment: deleting the ADD leaves x1 holding its
    // original value at the select.
    add_x_imm(&code[0], 1, 1, 1);
    csel_x(&code[4], 1, 2, 1, 11);
    assert(run_helper_check(code, 8) == 1);

    // Fresh destination defers; the appended kill lets it emit.
    add_x_imm(&code[0], 3, 1, 1);
    csel_x(&code[4], 5, 2, 3, 0);
    assert(run_reg_dead(code, 8, 3) == 1);

    // Fresh destination without a kill: nothing.
    add_x_imm(&code[0], 3, 1, 1);
    csel_x(&code[4], 5, 2, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Both CSEL operands read the increment: check_csel_self's shape
    // (the 1 finding here is csel_self's).
    add_x_imm(&code[0], 3, 1, 1);
    csel_x(&code[4], 5, 3, 3, 11);
    assert(run_reg_dead(code, 8, 3) == 1);

    // An increment other than #1 is not CSINC.
    add_x_imm(&code[0], 3, 1, 2);
    csel_x(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 0);

    // AL condition is excluded.
    add_x_imm(&code[0], 3, 1, 1);
    csel_x(&code[4], 3, 2, 3, 14);
    assert(run_helper_check(code, 8) == 0);

    // SP source (add x3, sp, #1) never opens: CSINC's slot is
    // ZR-flavoured.
    add_x_imm(&code[0], 3, 31, 1);
    csel_x(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 0);

    // Width mismatch (X-form ADD, W-form CSEL).
    add_x_imm(&code[0], 3, 1, 1);
    csel_w(&code[4], 3, 2, 3, 11);
    assert(run_helper_check(code, 8) == 0);
}

static void test_extend_add_sub_fold(void)
{
    uint8_t code[16];

    // -- Positives. --

    // sxtw x0, w1 ; add x0, x3, x0  -> add x0, x3, w1, sxtw (Rm slot).
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // Rn slot (ADD commutes): sxtw x0, w1 ; add x0, x0, x3.
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 0, 0, 3);
    assert(run_helper_check(code, 8) == 1);

    // SUB (Rm slot only): sxtw x0, w1 ; sub x0, x3, x0.
    sxtw_x(&code[0], 0, 1);
    sub_x(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // W-form sign extends: SXTB, SXTH.
    sxtb_w(&code[0], 0, 1);
    add_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);
    sxth_w(&code[0], 0, 1);
    add_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // W-form zero extends: UXTB, UXTH.
    uxtb_w(&code[0], 0, 1);
    add_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);
    uxth_w(&code[0], 0, 1);
    add_w(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // X-form sign extends: SXTB Xd, SXTH Xd.
    sxtb_x(&code[0], 0, 1);
    add_x(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);
    sxth_x(&code[0], 0, 1);
    add_x(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // Flag-setting consumer: sxtw x0, w1 ; adds x0, x3, x0 -> adds ...
    // sxtw (the extended-register ADDS exists and sets the same flags).
    sxtw_x(&code[0], 0, 1);
    encode_sr(&code[4], 0xAB000000u, 0, 3, 0);  // adds x0, x3, x0
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // Fresh destination with no later kill: the deleting grade stays
    // unproven, but the consumer-only downgrade survives the flush.
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 2, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // The same pair with a trailing kill emits the deferred finding:
    // -> add x2, x3, w1, sxtw.
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 2, 3, 0);
    assert(run_x0_dead(code, 8) == 1);

    // Fresh destination, but the extended value is read again before
    // dying: the deleting grade fails and the pair downgrades to the
    // consumer-only rewrite (the extend stays).
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 2, 3, 0);
    add_x(&code[8], 4, 0, 5);
    assert(run_x0_dead(code, 12) == 1);

    // Rd = 31 consumer is excluded even with a kill: the shifted-
    // register consumer's Rd = 31 is a discarded ZR write, but the
    // extended-register rewrite's Rd = 31 would be SP.
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 31, 3, 0);
    assert(run_x0_dead(code, 8) == 0);

    // Consumer does not read the extend dest.
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 2, 3, 4);
    assert(run_helper_check(code, 8) == 0);

    // SUB with the extend result in Rn (SUB does not commute).
    sxtw_x(&code[0], 0, 1);
    sub_x(&code[4], 0, 0, 3);
    assert(run_helper_check(code, 8) == 0);

    // Both consumer sources are the extend dest (add x0, x0, x0): not a
    // single extended-register form, must not fire.
    sxtw_x(&code[0], 0, 1);
    add_x(&code[4], 0, 0, 0);
    assert(run_helper_check(code, 8) == 0);

    // Width mismatch: W-form extend, X-form consumer.
    sxtb_w(&code[0], 0, 1);
    add_x(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // A consumer shift of up to 4 rides on the extended-register
    // operand: add x0, x3, x0, lsl #1 -> add x0, x3, w1, sxtw #1.
    sxtw_x(&code[0], 0, 1);
    add_x_lsl(&code[4], 0, 3, 0, 1);
    assert(run_helper_check(code, 8) == 1);

    // Shifted consumer with a fresh destination and the temp read
    // again: the consumer-only downgrade fires.
    sxtw_x(&code[0], 0, 1);
    add_x_lsl(&code[4], 2, 3, 0, 4);
    add_x(&code[8], 4, 0, 5);
    assert(run_x0_dead(code, 12) == 1);

    // A shift rides on Rm only: with the extend result in Rn and a
    // shifted Rm the pair cannot fold.
    sxtw_x(&code[0], 0, 1);
    add_x_lsl(&code[4], 2, 0, 3, 1);
    assert(run_helper_check(code, 8) == 0);

    // Shift amounts 5..31 neither fit the extended-register form nor
    // discard a SXTW's sign bits.
    sxtw_x(&code[0], 0, 1);
    add_x_lsl(&code[4], 0, 3, 0, 5);
    assert(run_helper_check(code, 8) == 0);

    // LSL #32 and above shifts every SXTW-produced bit out: the
    // consumer can read the raw source, deleting the extend when the
    // temp dies in place.
    sxtw_x(&code[0], 0, 1);
    add_x_lsl(&code[4], 0, 3, 0, 32);
    assert(run_helper_check(code, 8) == 1);

    // Same with a fresh destination and a live temp: the consumer-only
    // rewrite (extend stays).
    sxtw_x(&code[0], 0, 1);
    add_x_lsl(&code[4], 2, 3, 0, 40);
    add_x(&code[8], 4, 0, 5);
    assert(run_x0_dead(code, 12) == 1);

    // The W-zext-into-X relaxation also carries a shift: uxth w0, w1 ;
    // add x0, x3, x0, lsl #2 -> add x0, x3, w1, uxth #2.
    uxth_w(&code[0], 0, 1);
    add_x_lsl(&code[4], 0, 3, 0, 2);
    assert(run_helper_check(code, 8) == 1);

    // Extend dest = ZR (Rd=31) does not open: without the guard this
    // would fold `add xzr, x3, xzr` to `add xzr, x3, w1, sxtw`.
    sxtw_x(&code[0], 31, 1);
    add_x(&code[4], 31, 3, 31);
    assert(run_helper_check(code, 8) == 0);

    // Extend of ZR (Rn=31, = 0) is degenerate, not opened.
    sxtw_x(&code[0], 0, 31);
    add_x(&code[4], 0, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction expires the pending extend.
    sxtw_x(&code[0], 0, 1);
    movz_x(&code[4], 5, 1, 0);
    add_x(&code[8], 0, 3, 0);
    assert(run_helper_check(code, 12) == 0);

    // -- W-form zero-extend into an X-form consumer: the W write
    //    zeroed bits 63..32, exactly what the X-form extended-register
    //    UXTB/UXTH option computes. --

    // uxtb w0, w1 ; add x0, x2, x0 -> add x0, x2, w1, uxtb (flag).
    uxtb_w(&code[0], 0, 1);
    add_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // uxth w0, w1 ; sub x0, x2, x0 -> sub x0, x2, w1, uxth (flag).
    uxth_w(&code[0], 0, 1);
    sub_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // The W-form SIGN-extends do not get the relaxation: sxtb w0
    // zeroes X0's high half where the X-form sxtb option would
    // replicate the sign. (The W-W sxtb case folds; the W-X case is
    // the width-mismatch negative above.)
    sxth_w(&code[0], 0, 1);
    add_x(&code[4], 0, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Independent operand = register 31: the shifted-register
    // consumer read ZR, but Rn = 31 in the extended-register rewrite
    // means SP -- must not fold.
    uxtb_w(&code[0], 0, 1);
    add_w(&code[4], 0, 31, 0);
    assert(run_helper_check(code, 8) == 0);
}

// Encode LDR Xt, [Xn, #simm9]! (pre-indexed): same group as LDUR but
// bits 11..10 = 11. It writes back to the base, so it is not
// interchangeable with a plain base-plus-offset access.
static void ldr_x_preidx(uint8_t out[4], unsigned rt, unsigned rn, int imm9)
{
    uint32_t op = 0xF8400C00u
        | (((uint32_t)imm9 & 0x1FFu) << 12)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

// Encode ADD (immediate), X-form, with the sh bit set (imm12 << 12).
// Base 0x91000000 carries sf=1, op=0, S=0; OR 0x00400000 sets sh=1.
static void add_x_imm_sh(uint8_t out[4], unsigned rd, unsigned rn,
                         unsigned imm12)
{
    uint32_t op = 0x91400000u
        | ((imm12 & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rd & 0x1Fu);
    write_le32(out, op);
}

// Encode STR Wt, [Xn, #imm] (W-form, unsigned-offset). Base 0xB9000000.
static void str_w_uimm(uint8_t out[4], unsigned rt, unsigned rn,
                       unsigned imm)
{
    uint32_t op = 0xB9000000u
        | ((imm & 0xFFFu) << 10)
        | ((rn & 0x1Fu) << 5)
        | (rt & 0x1Fu);
    write_le32(out, op);
}

static void test_add_ldr_imm_offset(void)
{
    uint8_t code[16];

    // Canonical: add x3, x1, #16 ; ldr x3, [x3] -> ldr x3, [x1, #16].
    // (16 is a multiple of 8 and 16/8=2 fits in imm12.)
    add_x_imm(&code[0], 3, 1, 16);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // W-form LDR: add x3, x1, #16 ; ldr w3, [x3] -> ldr w3, [x1, #16].
    // (16 is a multiple of 4 and 16/4=4 fits in imm12.)
    add_x_imm(&code[0], 3, 1, 16);
    ldr_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // LDRB: any byte offset works (access size 1). #5 OK.
    add_x_imm(&code[0], 3, 1, 5);
    ldrb_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // LDRH: half-word load; #6 is a multiple of 2 and 6/2=3 fits.
    add_x_imm(&code[0], 3, 1, 6);
    ldrh_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // SP base: add x3, sp, #32 ; ldr x3, [x3] -> ldr x3, [sp, #32].
    // ADD-imm with Rn=31 is SP, matching LDR-uimm with Rn=31.
    add_x_imm(&code[0], 3, 31, 32);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // sh=1 form: add x3, x1, #0x1000 ; ldr x3, [x3]
    //                                -> ldr x3, [x1, #0x1000].
    // (0x1000 = 4096, multiple of 8, 4096/8 = 512 <= 4095.)
    add_x_imm_sh(&code[0], 3, 1, 1);  // imm12=1, sh=1 -> byte 0x1000
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // A sum off the access-size grid has no unsigned-offset
    // spelling, but imm9 is a plain byte count and does not care:
    // these fold to the unscaled form. They were negatives while the
    // check knew only the scaled spelling.
    // add x3, x1, #4 ; ldr x3, [x3] -> ldur x3, [x1, #4].
    add_x_imm(&code[0], 3, 1, 4);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // W access, #2 not a multiple of 4 -> ldur w3, [x1, #2].
    add_x_imm(&code[0], 3, 1, 2);
    ldr_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // H access, #1 not a multiple of 2 -> ldurh w3, [x1, #1].
    add_x_imm(&code[0], 3, 1, 1);
    ldrh_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // Negative: misaligned AND outside imm9. #0x104 is 260, not a
    // multiple of 8 and past the unscaled +255 limit, so neither
    // spelling encodes it.
    add_x_imm(&code[0], 3, 1, 0x104);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // -- Unscaled inputs. Which spelling the assembler chose for the
    //    access says nothing about whether the sum folds, and the
    //    output spelling is chosen from the sum alone. --

    // Unscaled in, scaled out: add x3, x1, #16 ; ldur x3, [x3, #-8]
    //   -> ldr x3, [x1, #8].
    add_x_imm(&code[0], 3, 1, 16);
    ldur_x(&code[4], 3, 3, -8);
    assert(run_helper_check(code, 8) == 1);

    // Unscaled in, unscaled out: the sum goes negative, which the
    // unsigned-offset form cannot express at all.
    // add x3, x1, #16 ; ldur x3, [x3, #-32] -> ldur x3, [x1, #-16].
    add_x_imm(&code[0], 3, 1, 16);
    ldur_x(&code[4], 3, 3, -32);
    assert(run_helper_check(code, 8) == 1);

    // The unscaled offset cancels the ADD exactly: -> ldr x3, [x1].
    add_x_imm(&code[0], 3, 1, 24);
    ldur_x(&code[4], 3, 3, -24);
    assert(run_helper_check(code, 8) == 1);

    // Unscaled store, deferred through the liveness scan because a
    // store leaves the address register alive: add x8, x1, #16 ;
    // stur x0, [x8, #-8] ; (x8 dies) -> str x0, [x1, #8].
    add_x_imm(&code[0], 8, 1, 16);
    stur_x(&code[4], 0, 8, -8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Negative: an unscaled input whose sum escapes both spellings.
    // 0x100 + 5 = 261 is past the unscaled +255 ceiling and is not a
    // multiple of 8, so no scaled form encodes it either.
    // (The -256 floor is unreachable from this producer: ADD-imm is
    // non-negative and imm9 bottoms out at -256, so the sum never
    // goes below it. The guard is kept because it states the
    // encoding's range rather than this caller's reach.)
    add_x_imm(&code[0], 3, 1, 0x100);
    ldur_x(&code[4], 3, 3, 5);
    assert(run_helper_check(code, 8) == 0);

    // Negative: pre-indexed LDR. Same encoding group as LDUR, but it
    // writes the sum back to the base, so deleting the ADD would drop
    // an observable update. (Rt must differ from Rn here: a writeback
    // load into its own base is CONSTRAINED UNPREDICTABLE and does not
    // disassemble.)
    add_x_imm(&code[0], 3, 1, 16);
    ldr_x_preidx(&code[4], 5, 3, 8);
    assert(run_helper_check(code, 8) == 0);

    // Negative: LDR base != ADD's Rd.
    add_x_imm(&code[0], 3, 1, 16);
    ldr_x_uimm0(&code[4], 3, 5);  // base x5 != x3
    DEAD_WRITES_UNCOUNTED(assert(run_helper_check(code, 8) == 0););

    // Negative: LDR's Rt != ADD's Rd (would leave x3 alive).
    add_x_imm(&code[0], 3, 1, 16);
    ldr_x_uimm0(&code[4], 7, 3);
    assert(run_helper_check(code, 8) == 0);

    // Positive: combined offset. add x3, x1, #16 ; ldr x3, [x3, #8]
    //   -> ldr x3, [x1, #24]. (16 + 1*8 = 24, multiple of 8, fits.)
    add_x_imm(&code[0], 3, 1, 16);
    ldr_x_uimm_with(&code[4], 3, 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // Negative: combined offset out of range. add x3, x1, #0x7FF0
    //   (sh=1 imm12=7) ; ldr x3, [x3, #0x10] (imm12=2, scaled to 0x10).
    //   Sum 0x8000 / 8 = 4096 > 4095 -- doesn't fit.
    add_x_imm_sh(&code[0], 3, 1, 0x7);  // 0x7000
    ldr_x_uimm_with(&code[4], 3, 3, 0x200);  // 0x200 * 8 = 0x1000; sum 0x8000
    assert(run_helper_check(code, 8) == 0);

    // Negative: SUB-imm instead of ADD-imm. The pending slot opens
    // only on ADD-immediate; a SUB producer would fold to a negative
    // unscaled offset, which the check could now express but does not
    // yet look for.
    sub_x_imm(&code[0], 3, 1, 16);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADDS-imm (S-variant; writes flags, not non-flag ADD).
    {
        uint32_t op = 0xB1000000u  // ADDS X-form imm
            | ((16u & 0xFFFu) << 10)
            | ((1u & 0x1Fu) << 5)
            | (3u & 0x1Fu);
        write_le32(&code[0], op);
    }
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: W-form ADD-imm (sf=0). LDR base must be 64-bit.
    add_w_imm(&code[0], 3, 1, 16);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // Negative: ADD writes SP (Rd=31). Excluded: SP update is
    // observable, fold would discard it.
    add_x_imm(&code[0], 31, 1, 16);
    ldr_x_uimm0(&code[4], 31, 31);
    assert(run_helper_check(code, 8) == 0);

    // Negative: intervening instruction breaks adjacency. The fold
    // itself is fine at a distance -- check_add_ldr_str_multi_fold
    // scans a window and reports exactly this site -- so the
    // assertion has to name the check, or it would count that one's
    // finding. Adjacency is the boundary between the two, not a
    // condition on the rewrite.
    add_x_imm(&code[0], 3, 1, 16);
    add_x(&code[4], 5, 5, 6);
    ldr_x_uimm0(&code[8], 3, 3);
    assert(run_named_check(code, 12,
        "ADD + LDR foldable to immediate-offset LDR") == 0);
    assert(run_helper_check(code, 12) == 1);

    // Negative: trailing ADD with no following LDR. Pending state
    // expires at flush; no finding emitted.
    add_x_imm(&code[0], 3, 1, 16);
    assert(run_helper_check(code, 4) == 0);

    // Aliasing positive: add x3, x3, #16 ; ldr x3, [x3]. ADD's
    // Rd == Rn. The fold ldr x3, [x3, #16] reads x3's pre-ADD value
    // as base, matching the original semantics (LDR overwrites x3).
    add_x_imm(&code[0], 3, 3, 16);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 1);

    // MOV-from-SP alias (imm == 0, Rn = SP): mov x8, sp ;
    // ldr x8, [x8] -> ldr x8, [sp]. The base copy folds exactly like
    // a nonzero stack offset; the LDR overwrites the copy.
    add_x_imm(&code[0], 8, 31, 0);
    ldr_x_uimm0(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // MOV-from-SP + offset load: mov x8, sp ; ldr x8, [x8, #16]
    // -> ldr x8, [sp, #16].
    add_x_imm(&code[0], 8, 31, 0);
    ldr_x_uimm_with(&code[4], 8, 8, 2);  // imm12=2 -> byte 16
    assert(run_helper_check(code, 8) == 1);

    // MOV-from-SP + W-form load (still overwrites the full X reg).
    add_x_imm(&code[0], 8, 31, 0);
    ldr_w_uimm0(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // Negative: MOV-from-SP feeding a load of another register
    // (Rt != Rd leaves the copy alive; outside this fold's
    // structural-deadness tier).
    add_x_imm(&code[0], 8, 31, 0);
    ldr_x_uimm0(&code[4], 0, 8);
    assert(run_helper_check(code, 8) == 0);

    // Negative: imm == 0 with a GPR source is check_add_sub_zero's
    // redundant ADD, not the MOV-from-SP alias; this check must not
    // open on it. (add_sub_zero's own finding is the 1 here.)
    add_x_imm(&code[0], 8, 9, 0);
    ldr_x_uimm0(&code[4], 8, 8);
    assert(run_helper_check(code, 8) == 1);

    // -- Boundary tests, per access size. The scaled guard is
    //    combined / (1 << size) <= 4095, so the largest valid combined
    //    byte offset is 4095 * (1 << size) and 4096 * (1 << size) is
    //    the smallest invalid one. Each pair is constructed so the
    //    sum is a multiple of the access size, and every over-limit
    //    sum here is far past the unscaled +255 ceiling too, so
    //    neither spelling rescues it. --

    // X-form (scale 8): at-limit 32760 = 0x7000 + 0x7F8*8 = 0x7FF8.
    add_x_imm_sh(&code[0], 3, 1, 0x7);          // 0x7000
    ldr_x_uimm_with(&code[4], 3, 3, 0x1FF);     // 0x1FF * 8 = 0xFF8
    assert(run_helper_check(code, 8) == 1);

    // X-form above limit: 32768 = 0x8000, (combined >> 3) = 0x1000.
    add_x_imm_sh(&code[0], 3, 1, 0x8);
    ldr_x_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // W-form (scale 4): at-limit 16380 = 0x3000 + 0x3FF*4 = 0x3FFC.
    add_x_imm_sh(&code[0], 3, 1, 0x3);          // 0x3000
    ldr_w_uimm_with(&code[4], 3, 3, 0x3FF);     // 0x3FF * 4 = 0xFFC
    assert(run_helper_check(code, 8) == 1);

    // W-form above limit: 16384 = 0x4000, (combined >> 2) = 0x1000.
    add_x_imm_sh(&code[0], 3, 1, 0x4);
    ldr_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // H-form (scale 2): at-limit 8190 = 0x1000 + 0x7FF*2 = 0x1FFE.
    add_x_imm_sh(&code[0], 3, 1, 0x1);          // 0x1000
    ldrh_w_uimm_with(&code[4], 3, 3, 0x7FF);    // 0x7FF * 2 = 0xFFE
    assert(run_helper_check(code, 8) == 1);

    // H-form above limit: 8192 = 0x2000, (combined >> 1) = 0x1000.
    add_x_imm_sh(&code[0], 3, 1, 0x2);
    ldrh_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // B-form (scale 1): at-limit 4095 = 0xFFF + 0 (sh=0 ADD).
    add_x_imm(&code[0], 3, 1, 0xFFF);
    ldrb_w_uimm_with(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // B-form above limit: 4096 = 0x1000, (combined >> 0) = 0x1000.
    add_x_imm_sh(&code[0], 3, 1, 0x1);
    ldrb_w_uimm0(&code[4], 3, 3);
    assert(run_helper_check(code, 8) == 0);

    // -- Sign-extending consumers fold the same way. --

    // add x3, x1, #8 ; ldrsw x3, [x3, #4] -> ldrsw x3, [x1, #0xc]
    // (8 is a multiple of 4 and 12/4 = 3 fits in imm12; flag).
    add_x_imm(&code[0], 3, 1, 8);
    ldrsw_x(&code[4], 3, 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // add x3, x1, #2 ; ldrsw x3, [x3] -- 2 is not a multiple of
    // LDRSW's 4-byte access size, so no scaled form encodes it, but
    // imm9 does: -> ldursw x3, [x1, #2].
    add_x_imm(&code[0], 3, 1, 2);
    ldrsw_x(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // Negative: the same shape pushed past imm9. 0x102 is 258, not a
    // multiple of 4 and past +255.
    add_x_imm(&code[0], 3, 1, 0x102);
    ldrsw_x(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 0);

    // add x3, x1, #16 ; ldrsh x3, [x3] -> ldrsh x3, [x1, #0x10]
    // (flag).
    add_x_imm(&code[0], 3, 1, 16);
    ldrsh_x(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Store consumers and fresh-destination loads: no Rt overwrite
    //    proves the address register dead, so emission defers through
    //    the forward register-liveness scan; run_reg_dead appends the
    //    kill that lets the deferred finding emit. --

    // add x8, x1, #16 ; str x0, [x8] ; (x8 dies)
    //   -> str x0, [x1, #0x10] (flag).
    add_x_imm(&code[0], 8, 1, 16);
    str_x_uimm(&code[4], 0, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Without the kill the address register is never proven dead;
    // no finding.
    add_x_imm(&code[0], 8, 1, 16);
    str_x_uimm(&code[4], 0, 8, 0);
    assert(run_helper_check(code, 8) == 0);

    // Stack spill through a temp: add x8, sp, #32 ; str x0, [x8] ;
    // (x8 dies) -> str x0, [sp, #0x20] (flag).
    add_x_imm(&code[0], 8, 31, 32);
    str_x_uimm(&code[4], 0, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // MOV-from-SP alias: mov x8, sp ; str x0, [x8] ; (x8 dies)
    //   -> str x0, [sp] (flag).
    add_x_imm(&code[0], 8, 31, 0);
    str_x_uimm(&code[4], 0, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // The store's own offset combines: add x8, x1, #16 ;
    // str x0, [x8, #8] ; (x8 dies) -> str x0, [x1, #0x18] (flag).
    add_x_imm(&code[0], 8, 1, 16);
    str_x_uimm(&code[4], 0, 8, 1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Zero store: str xzr, [x8] renders the Rt as xzr and folds.
    add_x_imm(&code[0], 8, 1, 16);
    str_x_uimm(&code[4], 31, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A misaligned sum has no scaled store spelling, but STUR takes
    // it: add x8, x1, #4 ; str x0, [x8] -> stur x0, [x1, #4].
    add_x_imm(&code[0], 8, 1, 4);
    str_x_uimm(&code[4], 0, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Negative: misaligned and past imm9, so neither store spelling
    // encodes it.
    add_x_imm(&code[0], 8, 1, 0x104);
    str_x_uimm(&code[4], 0, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Store data == the address register (str x8, [x8]): the rewrite
    // would read the deleted sum; never folds, kill or no kill.
    add_x_imm(&code[0], 8, 1, 16);
    str_x_uimm(&code[4], 8, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 0);

    // Fresh-destination load: add x8, x1, #16 ; ldr x0, [x8] ;
    // (x8 dies) -> ldr x0, [x1, #0x10] (flag). This is the earlier
    // "Rt != ADD's Rd" negative plus the kill.
    add_x_imm(&code[0], 8, 1, 16);
    ldr_x_uimm0(&code[4], 0, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // MOV-from-SP feeding a load of another register, with the kill:
    // mov x8, sp ; ldr x0, [x8] ; (x8 dies) -> ldr x0, [sp] (flag).
    add_x_imm(&code[0], 8, 31, 0);
    ldr_x_uimm0(&code[4], 0, 8);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A read of the address register before the kill keeps it live.
    add_x_imm(&code[0], 8, 1, 16);
    str_x_uimm(&code[4], 0, 8, 0);
    add_x(&code[8], 5, 8, 6);
    assert(run_reg_dead(code, 12, 8) == 0);

    // SIMD&FP consumers. The address arithmetic does not care which
    // register file the data lands in, and the pair arm has always
    // read both; this arm reached its consumer through integer-only
    // decoders until it was taught otherwise.

    // P) Scaled FP load. Its Rt is a V register, so it cannot
    //    overwrite the address register and the finding defers --
    //    run_reg_dead supplies the kill.
    add_x_imm(&code[0], 8, 1, 0x10);
    ldr_q_fp(&code[4], 0, 8, 0);            // -> ldr q0, [x1, #0x10]
    assert(run_reg_dead(code, 8, 8) == 1);

    // P) Scaled FP store.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 1);            // -> str q0, [x1, #0x20]
    assert(run_reg_dead(code, 8, 8) == 1);

    // P) A sub-word FP size: the transfer size comes from the
    //    decoder's lg2size, so the grid the sum must land on is 8 for
    //    a D register, not 16.
    add_x_imm(&code[0], 8, 1, 0x8);
    str_d_fp(&code[4], 3, 8, 2);            // -> str d3, [x1, #0x18]
    assert(run_reg_dead(code, 8, 8) == 1);

    // P) Unscaled FP in, scaled out. The ADD's immediate is off the
    //    16-byte grid, which is why the store had to be spelled STUR;
    //    the sum is back on it.
    add_x_imm(&code[0], 8, 31, 0x2a8);
    stur_q(&code[4], 0, 8, 0x68);           // -> str q0, [sp, #0x310]
    assert(run_reg_dead(code, 8, 8) == 1);

    // P) Unscaled FP in, unscaled out: the sum is off the grid too.
    add_x_imm(&code[0], 8, 1, 0x4);
    stur_q(&code[4], 0, 8, 0x10);           // -> stur q0, [x1, #0x14]
    assert(run_reg_dead(code, 8, 8) == 1);

    // N) Out of range for a Q access: 0xfff0 + 0x10 scaled by 16 is
    //    4096, one past imm12, and far past imm9.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0xFFF);
    assert(run_reg_dead(code, 8, 8) == 0);

    // N) An FP load whose Rt NUMBER equals the address register must
    //    not take the structural tier: q8 is in the other file and
    //    leaves x8 untouched, so nothing here proves the sum dead and
    //    the deferral finds no kill. (Claiming otherwise would report
    //    a fold that deletes a still-live ADD.)
    add_x_imm(&code[0], 8, 1, 0x10);
    ldr_q_fp(&code[4], 8, 8, 0);
    assert(run_helper_check(code, 8) == 0);

    // P) ... and the same pair with a real kill appended does fold,
    //     which is what makes the negative above about the register
    //     file and not about the offset.
    add_x_imm(&code[0], 8, 1, 0x10);
    ldr_q_fp(&code[4], 8, 8, 0);            // -> ldr q8, [x1, #0x10]
    assert(run_reg_dead(code, 8, 8) == 1);

    // P) An FP store whose Rt number equals the address register is
    //    not the read-the-deleted-sum case either, for the same
    //    reason -- it folds.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 8, 8, 0);            // -> str q8, [x1, #0x10]
    assert(run_reg_dead(code, 8, 8) == 1);

}

// The multi-use fold's positives all end with an overwrite of the
// base, so they run through run_reg_dead. Where a fragment is one
// check_add_ldr_imm_offset would also report -- a sole use directly
// after the ADD -- the assertion goes through run_named_* instead,
// since a bare count would answer for that check and the question
// here is whether THIS one stayed silent. Everywhere else a bare
// count is enough: at two or more uses the other check's deferral is
// discarded on the second read of the base, so only this one can
// speak.
static void test_add_ldr_str_multi_fold(void)
{
    const char *mf_name = "ADD foldable into every access it feeds";
    uint8_t code[32];

    // Canonical: an ADD whose two loads both rebase, the second one
    // killing the base.
    //   add x8, x0, #0x120
    //   ldr x1, [x8]          -> ldr x1, [x0, #0x120]
    //   ldr x8, [x8, #0x10]   -> ldr x8, [x0, #0x130]
    add_x_imm(&code[0], 8, 0, 0x120);
    ldr_x_uimm0(&code[4], 1, 8);
    ldr_x_uimm_with(&code[8], 8, 8, 2);
    assert(run_helper_check(code, 12) == 1);

    // Two stores: nothing overwrites the base on the spot, so the
    // finding waits for the appended kill.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_x_uimm(&code[4], 0, 8, 0);
    str_x_uimm(&code[8], 2, 8, 3);      // +0x18
    assert(run_reg_dead(code, 12, 8) == 1);

    // Rd == Rn: deleting the ADD leaves the source holding its old
    // value, which is exactly what the rebased accesses want. This is
    // the dominant real shape.
    add_x_imm(&code[0], 8, 8, 0x458);
    ldr_x_uimm0(&code[4], 1, 8);
    ldr_x_uimm_with(&code[8], 8, 8, 2);
    assert(run_helper_check(code, 12) == 1);

    // Mixed spellings: an unscaled use beside a scaled one. Which
    // spelling the assembler picked says nothing about the fold.
    add_x_imm(&code[0], 8, 0, 0x120);
    ldur_x(&code[4], 1, 8, -8);         // -> [x0, #0x118]
    ldr_x_uimm_with(&code[8], 8, 8, 1); // -> [x0, #0x128]
    assert(run_helper_check(code, 12) == 1);

    // A sum the unsigned-offset form cannot reach folds through the
    // unscaled one: 0x10 - 0x18 is negative.
    add_x_imm(&code[0], 8, 0, 0x10);
    ldur_x(&code[4], 1, 8, -0x18);      // -> [x0, #-0x8]
    ldr_x_uimm_with(&code[8], 8, 8, 1); // -> [x0, #0x18]
    assert(run_helper_check(code, 12) == 1);

    // SIMD&FP uses, unscaled: the stack-zeroing shape, an ADD
    // materializing a frame base that every store could have reached
    // from SP itself. The ADD's own immediate is off the 16-byte
    // grid, which is why the compiler had to spell these STUR --
    // rebasing puts every one of them back on it.
    add_x_imm(&code[0], 8, 31, 0x2a8);
    stur_q(&code[4], 0, 8, 0x68);       // -> [sp, #0x310]
    stur_q(&code[8], 0, 8, 0x78);       // -> [sp, #0x320]
    assert(run_reg_dead(code, 12, 8) == 1);

    // SIMD&FP uses, unsigned-offset. Non-adjacent on purpose:
    // consecutive stores would also be check_ldp_stp_coalesce's, and
    // these assertions count findings from the whole registry.
    add_x_imm(&code[0], 8, 31, 0x100);
    str_q_fp(&code[4], 0, 8, 1);        // -> [sp, #0x110]
    str_q_fp(&code[8], 1, 8, 3);        // -> [sp, #0x130]
    assert(run_reg_dead(code, 12, 8) == 1);

    // Pair uses. The pair forms have no unsigned-offset spelling, so
    // their range test is the signed imm7 one.
    add_x_imm(&code[0], 8, 31, 0x38);
    stp_x_soff(&code[4], 31, 31, 8, 0);   // -> [sp, #0x38]
    stp_x_soff(&code[8], 31, 31, 8, 2);   // -> [sp, #0x48]
    assert(run_reg_dead(code, 12, 8) == 1);

    // An integer pair load naming the base among its destinations
    // kills it on the spot: the no-writeback form reads the base once
    // before writing either destination.
    add_x_imm(&code[0], 8, 0, 0x40);
    ldr_x_uimm0(&code[4], 1, 8);          // -> [x0, #0x40]
    ldp_x_soff(&code[8], 8, 9, 8, 4);     // -> [x0, #0x60]
    assert(run_helper_check(code, 12) == 1);

    // A SOLE use, one instruction past the ADD. One use pays exactly
    // as well as many -- the ADD goes either way -- and the only
    // question is whose finding it is. check_add_ldr_imm_offset
    // clears its pending slot on anything that is not the consumer,
    // so it never sees this one and the report is ours. The
    // scheduler's habit of covering the address latency with an
    // unrelated instruction is what puts most real sites here.
    add_x_imm(&code[0], 8, 1, 0x10);
    movz_x(&code[4], 9, 7, 0);
    str_q_fp(&code[8], 0, 8, 0);            // -> str q0, [x1, #0x10]
    assert(run_reg_dead(code, 12, 8) == 1);

    // The same across a wider gap, on the shape that dominates the
    // corpus: a frame base whose one consumer is a pair store, with
    // the value it stores materialized in between.
    add_x_imm(&code[0], 8, 31, 0x1d0);
    movz_x(&code[4], 0, 7, 0);
    movz_x(&code[8], 1, 9, 0);
    stp_x_soff(&code[12], 0, 1, 8, 2);      // -> stp x0, x1, [sp, #0x1e0]
    assert(run_reg_dead(code, 16, 8) == 1);

    // Negative: a sole use ADJACENT to the ADD. That is
    // check_add_ldr_imm_offset's whole reach and its finding, so this
    // check stays silent and the site is never reported twice. The
    // bare count is 1 -- from that check -- which is what makes this
    // an ownership assertion rather than a claim the fold fails.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    assert(run_named_reg_dead(code, 8, 8, mf_name) == 0);
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Negative: a sole gapped use whose gap moves the ADD's source.
    // The rebased access would read x1 at its own offset, and x1 is
    // no longer what the ADD added to.
    add_x_imm(&code[0], 8, 1, 0x10);
    movz_x(&code[4], 1, 7, 0);
    str_q_fp(&code[8], 0, 8, 0);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Negative: a sole use the scan never reaches, because straight-
    // line code ends in the gap.
    add_x_imm(&code[0], 8, 1, 0x10);
    ret_(&code[4]);
    str_q_fp(&code[8], 0, 8, 0);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Negative: no uses at all. The base dies unread, which is
    // check_dead_add's business and not a fold.
    add_x_imm(&code[0], 8, 1, 0x10);
    movz_x(&code[4], 9, 7, 0);
    assert(run_named_reg_dead(code, 8, 8, mf_name) == 0);

    // Negative: two uses, but the second one's sum has no encoding --
    // 0xFFF0 + 0x10 scaled by 16 is 4096, one past imm12. The ADD has
    // to stay for it, so nothing is saved.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    str_q_fp(&code[8], 1, 8, 0xFFF);
    assert(run_reg_dead(code, 12, 8) == 0);

    // ... and the same site one unit lower, which does encode.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    str_q_fp(&code[8], 1, 8, 0xFFE);
    assert(run_reg_dead(code, 12, 8) == 1);

    // Negative: a pair use out of imm7 range. 0x400 + 0x1F8 scaled by
    // 8 is 127, past the signed 7-bit limit -- and unlike a single
    // access there is no unscaled spelling to fall back on.
    add_x_imm(&code[0], 8, 31, 0x400);
    stp_x_soff(&code[4], 31, 31, 8, 0);
    stp_x_soff(&code[8], 31, 31, 8, 63);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Negative: a use that is not a rebasable access. The ADD must
    // survive for it.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    str_q_fp(&code[8], 1, 8, 2);
    add_x_imm(&code[12], 9, 8, 1);
    assert(run_reg_dead(code, 16, 8) == 0);

    // Negative: a store OF the base reads the sum the fold deletes.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    str_x_uimm(&code[8], 8, 8, 3);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Negative: a pre-indexed access on the base. Same encoding group
    // as LDUR, but it writes the sum back, so deleting the ADD would
    // drop an observable update. (Rt != Rn: Rt == Rn is
    // UNPREDICTABLE and Capstone refuses it.)
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    ldr_x_preidx(&code[8], 5, 8, 8);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Negative: the ADD's SOURCE moves between the uses. Every
    // rebased access reads it at its own offset instead of at the
    // ADD, so the second store would land somewhere else entirely.
    add_x_imm(&code[0], 8, 0, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    movz_x(&code[8], 0, 5, 0);
    str_q_fp(&code[12], 1, 8, 1);
    assert(run_reg_dead(code, 16, 8) == 0);

    // ... and the other control: a source clobber AFTER the last use
    // costs nothing. Both stores read the source before it moved, so
    // both still rebase and the ADD still dies.
    add_x_imm(&code[0], 8, 0, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    str_q_fp(&code[8], 1, 8, 2);
    movz_x(&code[12], 0, 5, 0);
    assert(run_reg_dead(code, 16, 8) == 1);

    // Negative: the same, with SP as the source. arm64_gpr_num maps
    // SP to -1, so the register-liveness scan is blind to it and the
    // stack adjustment has to be caught from the encoding.
    add_x_imm(&code[0], 8, 31, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    sub_x_imm(&code[8], 31, 31, 0x20);
    str_q_fp(&code[12], 1, 8, 1);
    assert(run_reg_dead(code, 16, 8) == 0);

    // ... and the control that proves the SP case above is the stack
    // adjustment and not the gap: the same fragment with a
    // flag-setting compare in that slot folds.
    add_x_imm(&code[0], 8, 31, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    cmp_x_imm(&code[8], 0, 0x20);       // Rd 31 here is XZR, not SP
    str_q_fp(&code[12], 1, 8, 1);
    assert(run_reg_dead(code, 16, 8) == 1);

    // Negative: straight-line code ends before the base is proven
    // dead. Uses in a later block are not ours to see.
    add_x_imm(&code[0], 8, 1, 0x10);
    str_q_fp(&code[4], 0, 8, 0);
    str_q_fp(&code[8], 1, 8, 2);
    ret_(&code[12]);
    assert(run_helper_check(code, 16) == 0);
}


static void test_add_ldp_stp_imm_offset(void)
{
    uint8_t code[16];
    const char *ldp_name = "ADD + LDP foldable to immediate-offset LDP";
    const char *stp_name = "ADD + STP foldable to immediate-offset STP";

    // Structural kill: the pair load's destination list covers the
    // ADD's Rd, so the sum is provably dead at the consumer.
    // add x8, x26, #0xb8 ; ldp x8, x20, [x8, #-0xb8]
    //   -> ldp x8, x20, [x26]. The real-code shape, modulo which
    // destination aliases.
    add_x_imm(&code[0], 8, 26, 0xb8);
    ldp_x_soff(&code[4], 8, 20, 8, -0xb8 / 8);
    assert(run_named_check(code, 8, ldp_name) == 1);

    // Either destination proves it.
    add_x_imm(&code[0], 8, 26, 0xb8);
    ldp_x_soff(&code[4], 20, 8, 8, -0xb8 / 8);
    assert(run_named_check(code, 8, ldp_name) == 1);

    // The combined offset may be zero, positive, or negative; all
    // three are expressible because imm7 is signed.
    add_x_imm(&code[0], 8, 26, 16);
    ldp_x_soff(&code[4], 8, 20, 8, 2);       // 16 + 16 = +32
    assert(run_named_check(code, 8, ldp_name) == 1);
    add_x_imm(&code[0], 8, 26, 16);
    ldp_x_soff(&code[4], 8, 20, 8, -6);      // 16 - 48 = -32
    assert(run_named_check(code, 8, ldp_name) == 1);

    // Read-modify-write ADD (Rd == Rn) folds: the rewrite names the
    // pre-ADD value as base, which is what the original addressed.
    add_x_imm(&code[0], 8, 8, 8);
    ldp_x_soff(&code[4], 11, 12, 8, -1);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Range: the SCALED combined offset must fit signed 7 bits.
    // 63 * 8 = 504 folds; 512 does not.
    add_x_imm(&code[0], 8, 1, 504);
    ldp_x_soff(&code[4], 8, 20, 8, 0);
    assert(run_named_check(code, 8, ldp_name) == 1);
    add_x_imm(&code[0], 8, 1, 512);
    ldp_x_soff(&code[4], 8, 20, 8, 0);
    assert(run_named_check(code, 8, ldp_name) == 0);

    // The -64 floor is reachable only through the MOV-from-SP alias,
    // the one opener that admits a zero immediate:
    // mov x8, sp ; ldp x8, x20, [x8, #-512] -> ldp x8, x20, [sp, #-512].
    // The source imm7 already bottoms out at -64 and a positive ADD
    // immediate can only pull the total up, so the floor cannot be
    // undershot -- there is no rejection case to assert.
    add_x_imm(&code[0], 8, 31, 0);
    ldp_x_soff(&code[4], 8, 20, 8, -64);
    assert(run_named_check(code, 8, ldp_name) == 1);

    // Alignment is decided by the ADD alone (imm7 is pre-scaled):
    // #4 is not a multiple of the X pair's 8-byte transfer.
    add_x_imm(&code[0], 8, 1, 4);
    ldp_x_soff(&code[4], 8, 20, 8, 0);
    assert(run_named_check(code, 8, ldp_name) == 0);

    // ...but #4 IS aligned for a W pair (4-byte transfer).
    add_x_imm(&code[0], 8, 1, 4);
    ldp_w_soff(&code[4], 8, 20, 8, 0);
    assert(run_named_check(code, 8, ldp_name) == 1);

    // Q pairs scale by 16; LDPSW by 4 despite its X destinations.
    add_x_imm(&code[0], 8, 1, 32);
    ldp_q_soff(&code[4], 0, 1, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);
    add_x_imm(&code[0], 8, 1, 4);
    ldpsw_soff(&code[4], 8, 20, 8, 0);
    assert(run_named_check(code, 8, ldp_name) == 1);

    // Stores have no structural kill -- nothing overwrites the
    // address register -- so they defer until it provably dies.
    add_x_imm(&code[0], 8, 1, 16);
    stp_x_soff(&code[4], 3, 4, 8, 0);
    assert(run_named_check(code, 8, stp_name) == 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A pair store whose data register is the ADD's Rd never folds:
    // the rewritten store would read the deleted sum. Both slots.
    add_x_imm(&code[0], 8, 1, 16);
    stp_x_soff(&code[4], 8, 4, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 0);
    add_x_imm(&code[0], 8, 1, 16);
    stp_x_soff(&code[4], 3, 8, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 0);

    // A SIMD&FP pair store carrying the same register NUMBER is not
    // an alias -- q8 and x8 are different files -- so it still folds.
    add_x_imm(&code[0], 8, 1, 32);
    stp_q_soff(&code[4], 8, 9, 8, 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A fresh-destination pair load defers too (nothing kills the
    // address register in the window).
    add_x_imm(&code[0], 8, 1, 16);
    ldp_x_soff(&code[4], 3, 4, 8, 0);
    assert(run_named_check(code, 8, ldp_name) == 0);
    assert(run_reg_dead(code, 8, 8) == 1);

    // A read of the address register before the kill keeps it live.
    add_x_imm(&code[0], 8, 1, 16);
    ldp_x_soff(&code[4], 3, 4, 8, 0);
    add_x(&code[8], 5, 8, 6);
    assert(run_reg_dead(code, 12, 8) == 0);

    // Negative: the pair's base is not the ADD's destination.
    add_x_imm(&code[0], 8, 1, 16);
    ldp_x_soff(&code[4], 8, 20, 9, 0);
    assert(run_named_check(code, 8, ldp_name) == 0);

    // Negative: ADD writes SP. Folding would discard an observable
    // SP update, so the opener never fires (as for the singles).
    add_x_imm(&code[0], 31, 1, 16);
    ldp_x_soff(&code[4], 8, 20, 31, 0);
    assert(run_named_check(code, 8, ldp_name) == 0);

    // Positive: ADD *reads* SP -- the canonical stack shape.
    // add x8, sp, #0x30 ; stp x1, x2, [x8, #-0x10]
    //   -> stp x1, x2, [sp, #0x20].
    add_x_imm(&code[0], 8, 31, 0x30);
    stp_x_soff(&code[4], 1, 2, 8, -2);
    assert(run_reg_dead(code, 8, 8) == 1);

    // Negative: intervening instruction breaks adjacency.
    add_x_imm(&code[0], 8, 1, 16);
    add_x(&code[4], 5, 5, 6);
    ldp_x_soff(&code[8], 8, 20, 8, 0);
    assert(run_named_check(code, 12, ldp_name) == 0);

    // Negative: the writeback pair forms belong to the pre-/post-
    // index checks, not this one -- only MEM_OFFSET pairs are taken.
    add_x_imm(&code[0], 8, 1, 16);
    stp_x_pre(&code[4], 3, 4, 8, 0);
    assert(run_named_check(code, 8, stp_name) == 0);
}

static void test_add_stlr_fold(void)
{
    uint8_t code[16];

    // Canonical volatile-store shape: add x16, x1, #8 ;
    // stlr w0, [x16] -> stlur w0, [x1, #8]. The appended MOVZ
    // overwrite proves the address temp dead.
    add_x_imm(&code[0], 16, 1, 8);
    stlr_w(&code[4], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 1);

    // X-form data register.
    add_x_imm(&code[0], 16, 1, 8);
    stlr_x(&code[4], 2, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 1);

    // Byte and half-word forms -> STLURB/STLURH; the unscaled slot
    // has no alignment requirement, so odd offsets fold too.
    add_x_imm(&code[0], 16, 1, 3);
    stlrb_w(&code[4], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 1);
    add_x_imm(&code[0], 16, 1, 3);
    stlrh_w(&code[4], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 1);

    // Zero store: WZR data register.
    add_x_imm(&code[0], 16, 1, 8);
    stlr_w(&code[4], 31, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 1);

    // SP base and the MOV-from-SP alias.
    add_x_imm(&code[0], 16, 31, 16);
    stlr_w(&code[4], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 1);
    add_x_imm(&code[0], 16, 31, 0);
    stlr_w(&code[4], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 1);

    // Boundary: #255 is the top of the positive unscaled range;
    // #256 is out.
    add_x_imm(&code[0], 16, 1, 255);
    stlr_w(&code[4], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 1);
    add_x_imm(&code[0], 16, 1, 256);
    stlr_w(&code[4], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 0);

    // Negative: store base is not the ADD's Rd.
    add_x_imm(&code[0], 16, 1, 8);
    stlr_w(&code[4], 0, 17);
    DEAD_WRITES_UNCOUNTED(assert(run_lrcpc2_reg_dead(code, 8, 16) == 0););

    // Negative: the stored data register is the address temp -- the
    // folded store would read the deleted sum.
    add_x_imm(&code[0], 16, 1, 8);
    stlr_x(&code[4], 16, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 0);

    // Negative: a read of the address temp before the kill keeps it
    // live; the ADD cannot be deleted.
    add_x_imm(&code[0], 16, 1, 8);
    stlr_w(&code[4], 0, 16);
    add_x(&code[8], 5, 16, 6);
    assert(run_lrcpc2_reg_dead(code, 12, 16) == 0);

    // Negative: no deadness proof at all -- the deferred finding is
    // discarded at flush.
    add_x_imm(&code[0], 16, 1, 8);
    stlr_w(&code[4], 0, 16);
    assert(run_lrcpc2_check(code, 8) == 0);

    // Negative: not adjacent.
    add_x_imm(&code[0], 16, 1, 8);
    movz_x(&code[4], 9, 1, 0);
    stlr_w(&code[8], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 12, 16) == 0);

    // Negative: LDAR is deliberately not folded -- LDAPUR is
    // acquire-RCpc, and weakening LDAR's RCsc breaks the SC mappings
    // built on the STLR/LDAR pair.
    add_x_imm(&code[0], 16, 1, 8);
    ldar_w(&code[4], 0, 16);
    assert(run_lrcpc2_reg_dead(code, 8, 16) == 0);

    // Negative: silent without -m lrcpc2.
    add_x_imm(&code[0], 16, 1, 8);
    stlr_w(&code[4], 0, 16);
    assert(run_reg_dead(code, 8, 16) == 0);
}

// check_aut_ret: the split pointer-authentication epilogue,
// AUTIASP/AUTIBSP + RET -> RETAA/RETAB (gated on -m pauth).
static void test_aut_ret(void)
{
    uint8_t code[16];

    // autiasp ; ret -- the split A-key epilogue (-> retaa).
    autiasp_(&code[0]);
    ret_(&code[4]);
    assert(run_pauth_check(code, 8) == 1);

    // The B-key twin (-> retab).
    autibsp_(&code[0]);
    ret_(&code[4]);
    assert(run_pauth_check(code, 8) == 1);

    // Without -m pauth the same bytes are silent: the combined forms
    // are UNDEFINED before Armv8.3.
    assert(run_check(code, 8) == 0);

    // Back-to-back epilogues both fold.
    autiasp_(&code[0]);
    ret_(&code[4]);
    autibsp_(&code[8]);
    ret_(&code[12]);
    assert(run_pauth_check(code, 16) == 2);

    // RET x17 returns through another register; the combined forms
    // are x30-only.
    autiasp_(&code[0]);
    ret_rn(&code[4], 17);
    assert(run_pauth_check(code, 8) == 0);

    // The zero-modifier AUTIAZ has no combined return form.
    autiaz_(&code[0]);
    ret_(&code[4]);
    assert(run_pauth_check(code, 8) == 0);

    // PACIASP signs rather than authenticates; only the AUTs open.
    paciasp_(&code[0]);
    ret_(&code[4]);
    assert(run_pauth_check(code, 8) == 0);

    // Strict adjacency: an intervening instruction breaks the pair.
    autiasp_(&code[0]);
    add_x_imm(&code[4], 0, 0, 4);
    ret_(&code[8]);
    assert(run_pauth_check(code, 12) == 0);

    // Already folded: PACIBSP ... RETAB is the optimized form.
    pacibsp_(&code[0]);
    retab_(&code[4]);
    assert(run_pauth_check(code, 8) == 0);

    // An AUT at the end of the region has nothing to close it.
    autiasp_(&code[0]);
    assert(run_pauth_check(code, 4) == 0);
}

// The -a pac audit: unsigned LR spills and unauthenticated indirect
// branches (check_pac_lr_spill, check_pac_raw_indirect).
static void test_pac_audit(void)
{
    uint8_t code[80];

    // An unsigned prologue: STP of x29/x30 with no signing hint.
    stp_x_pre(&code[0], 29, 30, 31, -2);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 1);

    // Without -a pac the same bytes are silent.
    assert(run_check(code, 8) == 0);

    // PACIBSP right before the spill: signed, no finding.
    pacibsp_(&code[0]);
    stp_x_pre(&code[4], 29, 30, 31, -2);
    ret_(&code[8]);
    assert(run_pac_audit_check(code, 12) == 0);

    // The A-key hint vouches too.
    paciasp_(&code[0]);
    stp_x_pre(&code[4], 29, 30, 31, -2);
    ret_(&code[8]);
    assert(run_pac_audit_check(code, 12) == 0);

    // Interposed callee-saved pairs stay within the window.
    pacibsp_(&code[0]);
    stp_x_pre(&code[4], 20, 19, 31, -4);
    stp_x_soff(&code[8], 29, 30, 31, 2);
    ret_(&code[12]);
    assert(run_pac_audit_check(code, 16) == 0);

    // A control transfer between the signing and the spill resets
    // the window: prologues are straight-line.
    pacibsp_(&code[0]);
    cbz_w(&code[4], 0, 8);
    stp_x_pre(&code[8], 29, 30, 31, -2);
    ret_(&code[12]);
    assert(run_pac_audit_check(code, 16) == 1);

    // The STR spelling of the spill.
    str_x(&code[0], 30, 31, 2);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 1);

    // A non-SP base is not a prologue save (jmp_buf-style).
    stp_x_pre(&code[0], 29, 30, 19, -2);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 0);

    // No x30 in the pair: nothing to protect.
    stp_x_pre(&code[0], 29, 28, 31, -2);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 0);

    // Window boundaries: 15 fillers keep the signing recent, 16 age
    // it out.
    pacibsp_(&code[0]);
    for (unsigned i = 0; i < 15; i++) {
        nop_insn(&code[4 + 4 * i]);
    }
    stp_x_pre(&code[64], 29, 30, 31, -2);
    ret_(&code[68]);
    assert(run_pac_audit_check(code, 72) == 0);

    pacibsp_(&code[0]);
    for (unsigned i = 0; i < 16; i++) {
        nop_insn(&code[4 + 4 * i]);
    }
    stp_x_pre(&code[68], 29, 30, 31, -2);
    ret_(&code[72]);
    assert(run_pac_audit_check(code, 76) == 1);

    // A raw indirect call, and a raw indirect branch (even of x30).
    blr_(&code[0], 8);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 1);

    br_(&code[0], 9);
    assert(run_pac_audit_check(code, 4) == 1);

    // br x30 additionally draws the BR-x30-to-RET canonicalization.
    br_(&code[0], 30);
    assert(run_pac_audit_check(code, 4) == 2);

    // The authenticated variants differ in encoding and are not raw
    // BR/BLR findings -- they draw the zero-discriminator class
    // instead (one finding each; test_pac_zero_disc has the matrix).
    braaz_(&code[0], 16);
    blraaz_(&code[4], 8);
    ret_(&code[8]);
    assert(run_pac_audit_check(code, 12) == 2);

    // Both audit findings compose.
    stp_x_pre(&code[0], 29, 30, 31, -2);
    blr_(&code[4], 8);
    ret_(&code[8]);
    assert(run_pac_audit_check(code, 12) == 2);
}

// The raw-BR audit dismisses the clang jump-table idiom: adrp/add of a
// table base, an ldrsw of a signed offset indexed off it, an adr for
// the PC-relative base, an add combining them, then br. The target is
// a read-only-table dispatch, not a corruptible pointer.
static void test_pac_jump_table(void)
{
    uint8_t code[28];

    // The canonical idiom -- suppressed, no finding.
    adrp_x(&code[0], 17, 1);
    add_x_imm(&code[4], 17, 17, 0x100);
    ldrsw_reg_lsl2(&code[8], 16, 17, 16);   // ldrsw x16, [x17, x16, lsl #2]
    adr_(&code[12], 17, 0);
    add_x(&code[16], 16, 17, 16);           // add x16, x17, x16
    br_(&code[20], 16);
    assert(run_pac_audit_check(code, 24) == 0);

    // The final add's operands commute: add x16, x16, x17 also folds.
    adrp_x(&code[0], 17, 1);
    add_x_imm(&code[4], 17, 17, 0x100);
    ldrsw_reg_lsl2(&code[8], 16, 17, 16);
    adr_(&code[12], 17, 0);
    add_x(&code[16], 16, 16, 17);
    br_(&code[20], 16);
    assert(run_pac_audit_check(code, 24) == 0);

    // Negative: a bare BR with no preceding idiom stays flagged.
    br_(&code[0], 9);
    assert(run_pac_audit_check(code, 4) == 1);

    // Negative: a BLR after the full idiom is never a jump table --
    // a call has no benign class, so it is still flagged.
    adrp_x(&code[0], 17, 1);
    add_x_imm(&code[4], 17, 17, 0x100);
    ldrsw_reg_lsl2(&code[8], 16, 17, 16);
    adr_(&code[12], 17, 0);
    add_x(&code[16], 16, 17, 16);
    blr_(&code[20], 16);
    ret_(&code[24]);
    assert(run_pac_audit_check(code, 28) == 1);

    // Negative: the branch reads a register the idiom did not compute
    // (the target is x16; branching x17 is a different value).
    adrp_x(&code[0], 17, 1);
    add_x_imm(&code[4], 17, 17, 0x100);
    ldrsw_reg_lsl2(&code[8], 16, 17, 16);
    adr_(&code[12], 17, 0);
    add_x(&code[16], 16, 17, 16);
    br_(&code[20], 17);
    assert(run_pac_audit_check(code, 24) == 1);

    // Negative: a gap breaks the strict adjacency the idiom requires.
    adrp_x(&code[0], 17, 1);
    add_x_imm(&code[4], 17, 17, 0x100);
    ldrsw_reg_lsl2(&code[8], 16, 17, 16);
    adr_(&code[12], 17, 0);
    add_x(&code[16], 16, 17, 16);
    nop_insn(&code[20]);
    br_(&code[24], 16);
    assert(run_pac_audit_check(code, 28) == 1);

    // Negative: no ADRP anchoring the table base -- the sequence could
    // load its offset off an attacker-controlled register, so it is
    // not recognized and stays flagged.
    add_x_imm(&code[0], 17, 17, 0x100);
    ldrsw_reg_lsl2(&code[4], 16, 17, 16);
    adr_(&code[8], 17, 0);
    add_x(&code[12], 16, 17, 16);
    br_(&code[16], 16);
    assert(run_pac_audit_check(code, 20) == 1);

    // Negative: the ADD base register is not the ADRP's, so the table
    // base is unproven.
    adrp_x(&code[0], 17, 1);
    add_x_imm(&code[4], 17, 18, 0x100);     // add x17, x18, #.. (Rn != adrp)
    ldrsw_reg_lsl2(&code[8], 16, 17, 16);
    adr_(&code[12], 17, 0);
    add_x(&code[16], 16, 17, 16);
    br_(&code[20], 16);
    DEAD_WRITES_UNCOUNTED(assert(run_pac_audit_check(code, 24) == 1););
}

// The zero-discriminator rung of the PAC audit ladder: BRAAZ/BRABZ
// and BLRAAZ/BLRABZ authenticate against the constant-zero modifier,
// so any pointer signed with the same key and discriminator zero
// substitutes. The diversified BRAA/BLRAA/BLRAB forms carry a live
// modifier register and stay clean, as do RETAA/RETAB (SP-diversified
// by construction).
// The -a imm audit (check_imm_misfit_audit): a materialized constant
// that its consumer's immediate form cannot encode. Each class is
// checked by name so the sibling folds' own findings never count.
static const char *const kMisfitAddSub =
    "MOV + ADD/SUB/CMP: constant has no add/sub immediate form (imm audit)";
static const char *const kMisfitLogical =
    "MOV + AND/ORR/EOR/TST: constant is not a bitmask immediate (imm audit)";
static const char *const kMisfitCcmp =
    "MOV + CCMP/CCMN: constant is outside imm5 (imm audit)";
static const char *const kMisfitLdst =
    "MOV + register-offset LDR/STR: constant has no immediate-offset form "
    "(imm audit)";

static int run_imm_audit(const uint8_t *code, size_t code_size,
                         const char *name)
{
    return run_named_features_check(code, code_size, ARMLINT_AUDIT_IMM, name);
}

// Copy the first finding named `name` that the registry produces over
// code under `features` into *out; false when there is none. For
// asserting a finding's fields (the audit's tallied constant and
// width), which the counting runners discard.
static bool first_named_finding(const uint8_t *code, size_t code_size,
                                unsigned features, const char *name,
                                armlint_finding *out)
{
    cs_insn *insns = NULL;
    size_t count = cs_disasm(g_handle, code, code_size, 0, 0, &insns);
    if (count != code_size / 4) {
        if (insns != NULL) {
            cs_free(insns, count);
        }
        return false;
    }
    armlint_state *state = armlint_state_create();
    assert(state != NULL);
    armlint_state_set_features(state, features);
    bool found = false;
    for (size_t i = 0; i < count && !found; i++) {
        size_t offset = (size_t)insns[i].address;
        for (size_t k = 0; k < armlint_check_registry_count; k++) {
            armlint_finding f;
            if (armlint_check_registry[k](state, &insns[i], offset, &f)
                    && observed(&f)
                    && !armlint_finding_has_side_entry(state, &f)
                    && strcmp(f.name, name) == 0) {
                *out = f;
                found = true;
                break;
            }
        }
    }
    armlint_state_destroy(state);
    cs_free(insns, count);
    return found;
}

static void test_imm_audit(void)
{
    uint8_t code[16];

    // 16 MiB is one step past the largest add/sub immediate
    // (0xfff << 12): movz x16, #0x100, lsl #16 ; cmp x0, x16.
    movz_x(&code[0], 16, 0x100, 1);
    cmp_x_reg(&code[4], 0, 16);
    assert(run_imm_audit(code, 8, kMisfitAddSub) == 1);
    // Silent without the audit bit.
    assert(run_named_features_check(code, 8, 0, kMisfitAddSub) == 0);
    // 0xfff000 encodes (the fold's territory): no audit finding.
    movz_x(&code[0], 16, 0xf000, 0);
    movk_x(&code[4], 16, 0xff, 1);
    cmp_x_reg(&code[8], 0, 16);
    assert(run_imm_audit(code, 12, kMisfitAddSub) == 0);
    // A two-instruction chain (V8's hole sentinel, 0x2fffd):
    // movz w16, #0xfffd ; movk w16, #0x2, lsl #16 ; cmp w2, w16.
    movz_w(&code[0], 16, 0xfffd);
    movk_w(&code[4], 16, 0x2, 1);
    cmp_w_reg(&code[8], 2, 16);
    assert(run_imm_audit(code, 12, kMisfitAddSub) == 1);
    // A negative constant whose magnitude encodes folds sign-crossed
    // (cmn w2, #0x100), so it is not a misfit: movn w16, #0xff.
    movn_w(&code[0], 16, 0xff);
    cmp_w_reg(&code[4], 2, 16);
    assert(run_imm_audit(code, 8, kMisfitAddSub) == 0);
    // Adjacency: an intervening instruction closes the chain.
    movz_x(&code[0], 16, 0x100, 1);
    write_le32(&code[4], 0xD503201Fu);      // nop
    cmp_x_reg(&code[8], 0, 16);
    assert(run_imm_audit(code, 12, kMisfitAddSub) == 0);
    // The constant register as the other operand is excluded.
    movz_x(&code[0], 16, 0x100, 1);
    cmp_x_reg(&code[4], 16, 16);
    assert(run_imm_audit(code, 8, kMisfitAddSub) == 0);

    // Bitmask: 0xffffffa0 has a hole at bit 6.
    // movn w17, #0x5f ; tst w16, w17.
    movn_w(&code[0], 17, 0x5f);
    tst_w_reg(&code[4], 16, 17);
    assert(run_imm_audit(code, 8, kMisfitLogical) == 1);
    // Chain and consumer widths may differ: movz x11, #0x12 ; tst w9, w11.
    movz_x(&code[0], 11, 0x12, 0);
    tst_w_reg(&code[4], 9, 11);
    assert(run_imm_audit(code, 8, kMisfitLogical) == 1);
    // 0x7 is a bitmask immediate: no audit finding.
    movz_w(&code[0], 17, 0x7);
    tst_w_reg(&code[4], 16, 17);
    assert(run_imm_audit(code, 8, kMisfitLogical) == 0);
    // Zero is the MOV #0 fold's: movz w8, #0 ; and w9, w9, w8.
    movz_w(&code[0], 8, 0);
    encode_sr(&code[4], 0x0A000000u, 9, 9, 8);
    assert(run_imm_audit(code, 8, kMisfitLogical) == 0);

    // CCMP: imm5 stops at 31. movz w16, #0x2d ; ccmp w7, w16, #4, ne.
    movz_w(&code[0], 16, 0x2d);
    ccmp_reg(&code[4], 0, 1, 7, 16, 4, 1);
    assert(run_imm_audit(code, 8, kMisfitCcmp) == 1);
    movz_w(&code[0], 16, 0x11);
    ccmp_reg(&code[4], 0, 1, 7, 16, 4, 1);
    assert(run_imm_audit(code, 8, kMisfitCcmp) == 0);

    // Register-offset load: an index beyond the scaled imm12 range.
    // movz x1, #0x1, lsl #16 ; ldr x0, [x2, x1].
    movz_x(&code[0], 1, 0x1, 1);
    ldst_regoff(&code[4], 3, 1, 0, 2, 1, 3, 0);
    assert(run_imm_audit(code, 8, kMisfitLdst) == 1);
    movz_x(&code[0], 1, 0x100, 0);
    ldst_regoff(&code[4], 3, 1, 0, 2, 1, 3, 0);
    assert(run_imm_audit(code, 8, kMisfitLdst) == 0);

    // The load/store class tallies the byte offset and the access
    // size, not the index register's value: an element index under
    // LSL #3 is eight times as many bytes, and a byte load is judged
    // against its own range. movz x1, #0x2000 ; ldr x0, [x2, x1,
    // lsl #3] -> #0x10000 (64-bit access); movz x1, #0x10d9 ; ldrb
    // w0, [x2, x1] -> #0x10d9 (8-bit access).
    armlint_finding f;
    movz_x(&code[0], 1, 0x2000, 0);
    ldst_regoff(&code[4], 3, 1, 0, 2, 1, 3, 1);
    assert(first_named_finding(code, 8, ARMLINT_AUDIT_IMM, kMisfitLdst, &f));
    assert(f.misfit_value == 0x10000u && f.misfit_width == 64);
    movz_x(&code[0], 1, 0x10d9, 0);
    ldst_regoff(&code[4], 0, 1, 0, 2, 1, 3, 0);
    assert(first_named_finding(code, 8, ARMLINT_AUDIT_IMM, kMisfitLdst, &f));
    assert(f.misfit_value == 0x10d9u && f.misfit_width == 8);
}

// The -a const audit (check_const_audit): the misfit audit's twin for
// the constants that encode, reported with no liveness proof and
// rendered as the consumer's immediate form.
static const char *const kConstAddSub =
    "MOV + ADD/SUB/CMP: constant has an add/sub immediate form (const audit)";
static const char *const kConstLogical =
    "MOV + AND/ORR/EOR/TST: constant is a bitmask immediate (const audit)";
static const char *const kConstCcmp =
    "MOV + CCMP/CCMN: constant is within imm5 (const audit)";
static const char *const kConstLdst =
    "MOV + register-offset LDR/STR: constant has an immediate-offset form "
    "(const audit)";

static int run_const_audit(const uint8_t *code, size_t code_size,
                           const char *name)
{
    return run_named_features_check(code, code_size, ARMLINT_AUDIT_CONST,
                                    name);
}

// The audit's finding for `name` over code, asserting there is one.
static armlint_finding const_audit_finding(const uint8_t *code,
                                           size_t code_size,
                                           const char *name)
{
    armlint_finding f;
    bool found = first_named_finding(code, code_size, ARMLINT_AUDIT_CONST,
                                     name, &f);
    assert(found);
    assert(f.misfit_fit == 1);
    return f;
}

static void test_const_audit(void)
{
    uint8_t code[16];
    armlint_finding f;

    // The headline shape: a zero compared from a register.
    // movz w8, #0 ; cmp w6, w8 -> cmp w6, #0.
    movz_w(&code[0], 8, 0);
    cmp_w_reg(&code[4], 6, 8);
    assert(run_const_audit(code, 8, kConstAddSub) == 1);
    f = const_audit_finding(code, 8, kConstAddSub);
    assert(strcmp(f.detail, "-> cmp w6, #0x0") == 0);
    assert(f.misfit_value == 0 && f.misfit_width == 32);
    // Silent without the audit bit, and under -a imm alone.
    assert(run_named_features_check(code, 8, 0, kConstAddSub) == 0);
    assert(run_named_features_check(code, 8, ARMLINT_AUDIT_IMM,
                                    kConstAddSub) == 0);
    // A shifted immediate: 0x3cb000 = 0x3cb << 12, built by two
    // instructions.
    movz_w(&code[0], 8, 0xb000);
    movk_w(&code[4], 8, 0x3c, 1);
    cmp_w_reg(&code[8], 6, 8);
    assert(run_const_audit(code, 12, kConstAddSub) == 1);
    f = const_audit_finding(code, 12, kConstAddSub);
    assert(f.misfit_value == 0x3cb000u);
    assert(strcmp(f.detail, "-> cmp w6, #0x3cb000") == 0);
    // A negative constant whose magnitude encodes takes the
    // sign-crossed form: movn w8, #0 (-1) ; cmp w2, w8 -> cmn w2, #1.
    movn_w(&code[0], 8, 0);
    cmp_w_reg(&code[4], 2, 8);
    f = const_audit_finding(code, 8, kConstAddSub);
    assert(strcmp(f.detail, "-> cmn w2, #0x1") == 0);
    assert(f.misfit_value == 0xffffffffu);
    // A W chain feeding an X consumer: movz w8, #0xa ; cmp x6, x8.
    movz_w(&code[0], 8, 0xa);
    cmp_x_reg(&code[4], 6, 8);
    f = const_audit_finding(code, 8, kConstAddSub);
    assert(strcmp(f.detail, "-> cmp x6, #0xa") == 0);
    assert(f.misfit_width == 64);
    // A misfit is the other audit's: 16 MiB.
    movz_x(&code[0], 16, 0x100, 1);
    cmp_x_reg(&code[4], 0, 16);
    assert(run_const_audit(code, 8, kConstAddSub) == 0);
    assert(run_named_features_check(code, 8,
        ARMLINT_AUDIT_IMM | ARMLINT_AUDIT_CONST, kMisfitAddSub) == 1);
    // Adjacency: an intervening instruction closes the chain.
    movz_w(&code[0], 8, 0xa);
    write_le32(&code[4], 0xD503201Fu);      // nop
    cmp_w_reg(&code[8], 6, 8);
    assert(run_const_audit(code, 12, kConstAddSub) == 0);
    // The constant register as the other operand is excluded.
    movz_w(&code[0], 8, 0xa);
    cmp_w_reg(&code[4], 8, 8);
    assert(run_const_audit(code, 8, kConstAddSub) == 0);
    // A plain ADD: add w9, w10, w8 with w8 = 0xa; with w8 = 0 the
    // immediate form is a MOV.
    movz_w(&code[0], 8, 0xa);
    encode_sr(&code[4], 0x0B000000u, 9, 10, 8);
    f = const_audit_finding(code, 8, kConstAddSub);
    assert(strcmp(f.detail, "-> add w9, w10, #0xa") == 0);
    movz_w(&code[0], 8, 0);
    encode_sr(&code[4], 0x0B000000u, 9, 10, 8);
    f = const_audit_finding(code, 8, kConstAddSub);
    assert(strcmp(f.detail, "-> mov w9, w10") == 0);

    // Bitmask: 0x7 under TST; 0x7ff80000 (twelve contiguous bits, the
    // exponent-and-quiet-bit mask of a NaN test) under AND, built by
    // movz w16, #0x7ff8, lsl #16.
    movz_w(&code[0], 17, 0x7);
    tst_w_reg(&code[4], 16, 17);
    assert(run_const_audit(code, 8, kConstLogical) == 1);
    f = const_audit_finding(code, 8, kConstLogical);
    assert(strcmp(f.detail, "-> tst w16, #0x7") == 0);
    write_le32(&code[0], 0x52AFFF10u);
    encode_sr(&code[4], 0x0A000000u, 2, 3, 16);
    f = const_audit_finding(code, 8, kConstLogical);
    assert(strcmp(f.detail, "-> and w2, w3, #0x7ff80000") == 0);
    assert(f.misfit_value == 0x7ff80000u);
    // An inverting form takes the complemented mask:
    // movz w8, #0xff ; bic w9, w10, w8 -> and w9, w10, #0xffffff00.
    movz_w(&code[0], 8, 0xff);
    encode_sr(&code[4], 0x0A200000u, 9, 10, 8);
    f = const_audit_finding(code, 8, kConstLogical);
    assert(strcmp(f.detail, "-> and w9, w10, #0xffffff00") == 0);
    assert(f.misfit_value == 0xffffff00u);
    // Not a bitmask immediate is the other audit's: 0x12.
    movz_x(&code[0], 11, 0x12, 0);
    tst_w_reg(&code[4], 9, 11);
    assert(run_const_audit(code, 8, kConstLogical) == 0);
    // Zero and all-ones are identities, not immediates.
    movz_w(&code[0], 8, 0);
    encode_sr(&code[4], 0x0A000000u, 9, 9, 8);
    assert(run_const_audit(code, 8, kConstLogical) == 0);
    movn_w(&code[0], 8, 0);
    encode_sr(&code[4], 0x0A000000u, 9, 9, 8);
    assert(run_const_audit(code, 8, kConstLogical) == 0);

    // CCMP: 0x11 is within imm5, 0x2d is not, and -3 crosses to CCMN.
    movz_w(&code[0], 16, 0x11);
    ccmp_reg(&code[4], 0, 1, 7, 16, 4, 1);
    assert(run_const_audit(code, 8, kConstCcmp) == 1);
    f = const_audit_finding(code, 8, kConstCcmp);
    assert(strcmp(f.detail, "-> ccmp w7, #0x11, #0x4, ne") == 0);
    movz_w(&code[0], 16, 0x2d);
    ccmp_reg(&code[4], 0, 1, 7, 16, 4, 1);
    assert(run_const_audit(code, 8, kConstCcmp) == 0);
    movn_w(&code[0], 16, 2);
    ccmp_reg(&code[4], 0, 1, 7, 16, 4, 1);
    f = const_audit_finding(code, 8, kConstCcmp);
    assert(strcmp(f.detail, "-> ccmn w7, #0x3, #0x4, ne") == 0);

    // Register-offset load: an index the scaled imm12 takes, one only
    // the unscaled simm9 takes, and one beyond both.
    // movz x1, #0x100 ; ldr x0, [x2, x1] -> ldr x0, [x2, #0x100].
    movz_x(&code[0], 1, 0x100, 0);
    ldst_regoff(&code[4], 3, 1, 0, 2, 1, 3, 0);
    assert(run_const_audit(code, 8, kConstLdst) == 1);
    f = const_audit_finding(code, 8, kConstLdst);
    assert(strcmp(f.detail, "-> ldr x0, [x2, #0x100]") == 0);
    assert(f.misfit_value == 0x100u && f.misfit_width == 64);
    movz_x(&code[0], 1, 0x3, 0);
    ldst_regoff(&code[4], 3, 1, 0, 2, 1, 3, 0);
    f = const_audit_finding(code, 8, kConstLdst);
    assert(strcmp(f.detail, "-> ldur x0, [x2, #0x3]") == 0);
    movz_x(&code[0], 1, 0x1, 1);
    ldst_regoff(&code[4], 3, 1, 0, 2, 1, 3, 0);
    assert(run_const_audit(code, 8, kConstLdst) == 0);
    // An element index under LSL #3 is eight times as many bytes:
    // movz x1, #0x20 ; ldr x0, [x2, x1, lsl #3] -> ldr x0, [x2, #0x100].
    movz_x(&code[0], 1, 0x20, 0);
    ldst_regoff(&code[4], 3, 1, 0, 2, 1, 3, 1);
    f = const_audit_finding(code, 8, kConstLdst);
    assert(strcmp(f.detail, "-> ldr x0, [x2, #0x100]") == 0);
    assert(f.misfit_value == 0x100u);
}

// The -a correctness audit (check_unpredictable_overlap): memory
// accesses that are UNPREDICTABLE because two register fields name
// one register. Run through check_instructions, which is where the
// words Capstone refuses are classified and where the reach map is
// built.
typedef struct {
    unsigned count;
    armlint_finding last;
} unp_seen;

static void unp_cb(void *ctx, const armlint_finding *f, uint64_t vaddr,
                   const uint8_t *bytes)
{
    (void)vaddr;
    (void)bytes;
    unp_seen *seen = ctx;
    observed(f);
    if (strstr(f->name, "(UNPREDICTABLE)") != NULL) {
        seen->count++;
        seen->last = *f;
    }
}

static unsigned unp_scan(const uint8_t *code, size_t code_size,
                         unsigned features, const armlint_symbol *symbols,
                         size_t nsymbols, unp_seen *seen)
{
    memset(seen, 0, sizeof(*seen));
    check_instructions(g_handle, code, code_size, 0, false, NULL, features,
                       symbols, nsymbols, unp_cb, seen);
    return seen->count;
}

static void test_unpredictable_overlap(void)
{
    static const char *const kLoadWb =
        "load with writeback into its own base (UNPREDICTABLE)";
    static const char *const kStoreWb =
        "store with writeback of its own base (UNPREDICTABLE)";
    static const char *const kTwice =
        "load pair into one register twice (UNPREDICTABLE)";
    static const char *const kStatus =
        "store-exclusive status overlaps an operand (UNPREDICTABLE)";
    static const struct {
        uint32_t word;
        const char *const *name;
        const char *line;
        const char *detail;
    } hits[] = {
        { 0xf8408400u, &kLoadWb, "ldr x0, [x0], #8",
          "x0 is the written-back base and the register loaded" },
        { 0xf8408c21u, &kLoadWb, "ldr x1, [x1, #8]!",
          "x1 is the written-back base and the register loaded" },
        { 0x38401442u, &kLoadWb, "ldrb w2, [x2], #1",
          "x2 is the written-back base and the register loaded" },
        { 0x785fec63u, &kLoadWb, "ldrh w3, [x3, #-2]!",
          "x3 is the written-back base and the register loaded" },
        { 0x38c01484u, &kLoadWb, "ldrsb w4, [x4], #1",
          "x4 is the written-back base and the register loaded" },
        { 0x788024a5u, &kLoadWb, "ldrsh x5, [x5], #2",
          "x5 is the written-back base and the register loaded" },
        { 0xb89fcc63u, &kLoadWb, "ldrsw x3, [x3, #-4]!",
          "x3 is the written-back base and the register loaded" },
        { 0xb8410421u, &kLoadWb, "ldr w1, [x1], #0x10",
          "x1 is the written-back base and the register loaded" },
        { 0xf8201c00u, &kLoadWb, "ldraa x0, [x0, #8]!",
          "x0 is the written-back base and the register loaded" },
        { 0xf8e00c21u, &kLoadWb, "ldrab x1, [x1, #-0x1000]!",
          "x1 is the written-back base and the register loaded" },
        { 0xa8c10821u, &kLoadWb, "ldp x1, x2, [x1], #0x10",
          "x1 is the written-back base and a register loaded" },
        { 0xa8c10420u, &kLoadWb, "ldp x0, x1, [x1], #0x10",
          "x1 is the written-back base and a register loaded" },
        { 0x69ff0841u, &kLoadWb, "ldpsw x1, x2, [x2, #-8]!",
          "x2 is the written-back base and a register loaded" },
        { 0xf81f0c00u, &kStoreWb, "str x0, [x0, #-0x10]!",
          "x0 is the written-back base and the register stored" },
        { 0x38001421u, &kStoreWb, "strb w1, [x1], #1",
          "x1 is the written-back base and the register stored" },
        { 0xa9bf0821u, &kStoreWb, "stp x1, x2, [x1, #-0x10]!",
          "x1 is the written-back base and a register stored" },
        { 0x28810841u, &kStoreWb, "stp w1, w2, [x2], #8",
          "x2 is the written-back base and a register stored" },
        { 0xa9400020u, &kTwice, "ldp x0, x0, [x1]", "x0 is loaded twice" },
        { 0xa8c107e1u, &kTwice, "ldp x1, x1, [sp], #0x10",
          "x1 is loaded twice" },
        { 0x29410c63u, &kTwice, "ldp w3, w3, [x3, #8]",
          "w3 is loaded twice" },
        { 0xad400020u, &kTwice, "ldp q0, q0, [x1]", "q0 is loaded twice" },
        { 0x6d7f07e1u, &kTwice, "ldp d1, d1, [sp, #-0x10]",
          "d1 is loaded twice" },
        { 0x69400020u, &kTwice, "ldpsw x0, x0, [x1]", "x0 is loaded twice" },
        { 0xa84007e1u, &kTwice, "ldnp x1, x1, [sp]", "x1 is loaded twice" },
        { 0xc87f7c1fu, &kTwice, "ldxp xzr, xzr, [x0]",
          "xzr is loaded twice" },
        { 0x887f8822u, &kTwice, "ldaxp w2, w2, [x1]", "w2 is loaded twice" },
        { 0xc8007c20u, &kStatus, "stxr w0, x0, [x1]",
          "the status register w0 is also the value stored" },
        { 0xc8017c20u, &kStatus, "stxr w1, x0, [x1]",
          "the status register w1 is also the base" },
        { 0x8801fc22u, &kStatus, "stlxr w1, w2, [x1]",
          "the status register w1 is also the base" },
        { 0x08027c22u, &kStatus, "stxrb w2, w2, [x1]",
          "the status register w2 is also the value stored" },
        { 0xc8200820u, &kStatus, "stxp w0, x0, x2, [x1]",
          "the status register w0 is also the value stored" },
        { 0x88228820u, &kStatus, "stlxp w2, w0, w2, [x1]",
          "the status register w2 is also the value stored" },
    };
    uint8_t code[16];
    unp_seen seen;
    for (size_t i = 0; i < sizeof(hits) / sizeof(hits[0]); i++) {
        write_le32(&code[0], hits[i].word);
        if (unp_scan(code, 4, ARMLINT_AUDIT_CORRECTNESS, NULL, 0, &seen) != 1
                || strcmp(seen.last.name, *hits[i].name) != 0
                || strcmp(seen.last.lines[0], hits[i].line) != 0
                || strcmp(seen.last.detail, hits[i].detail) != 0) {
            fprintf(stderr, "0x%08x: %u finding(s), %s: %s (%s)\n",
                hits[i].word, seen.count,
                seen.count != 0 ? seen.last.name : "",
                seen.last.lines[0], seen.last.detail);
            abort();
        }
        assert(seen.last.start_offset == 0 && seen.last.insn_count == 1
            && seen.last.nedits == 0);
        // Silent without the audit bit.
        assert(unp_scan(code, 4, 0, NULL, 0, &seen) == 0);
    }

    static const uint32_t clean[] = {
        0xf8408420u,    // ldr x0, [x1], #8
        0xf84107ffu,    // ldr xzr, [sp], #16: register 31 two ways
        0xf9400000u,    // ldr x0, [x0]: no writeback
        0xfc408400u,    // ldr d0, [x0], #8: a vector transfer
        0xf8200400u,    // ldraa x0, [x0]: no writeback
        0xa9bf03e0u,    // stp x0, x0, [sp, #-16]!: a store pair may
        0xa9400400u,    // ldp x0, x1, [x0]: no writeback
        0xa8c17fe0u,    // ldp x0, xzr, [sp], #16
        0x6cc10400u,    // ldp d0, d1, [x0], #16: vectors, base x0
        0xc8007fe1u,    // stxr w0, x1, [sp]: status 0, base 31 is SP
        0xc8200441u,    // stxp w0, x1, x1, [x2]
        0xc85f7c00u,    // ldxr x0, [x0]
        0x08207c00u,    // casp w0, w1, w0, w1, [x0]
        0x68800000u,    // stgp x0, x0, [x0], #0: MTE, tags may overlap
    };
    for (size_t i = 0; i < sizeof(clean) / sizeof(clean[0]); i++) {
        write_le32(&code[0], clean[i]);
        if (unp_scan(code, 4, ARMLINT_AUDIT_CORRECTNESS, NULL, 0, &seen)
                != 0) {
            fprintf(stderr, "0x%08x: %s\n", clean[i], seen.last.lines[0]);
            abort();
        }
    }

    // The registry entry alone sees the forms Capstone decodes.
    write_le32(&code[0], 0xf81f0c00u);
    assert(run_named_features_check(code, 4, ARMLINT_AUDIT_CORRECTNESS,
                                    kStoreWb) == 1);
    assert(run_named_features_check(code, 4, 0, kStoreWb) == 0);

    // Reach. Nothing falls through a return, an unconditional branch
    // or a trap, so the word behind one is data until something says
    // otherwise.
    static const uint32_t enders[] = {
        0xd65f03c0u,    // ret
        0xd61f0200u,    // br x16
        0xd4200000u,    // brk #0
        0x00000000u,    // udf #0
    };
    for (size_t i = 0; i < sizeof(enders) / sizeof(enders[0]); i++) {
        write_le32(&code[0], enders[i]);
        write_le32(&code[4], 0xf8408400u);
        assert(unp_scan(code, 8, ARMLINT_AUDIT_CORRECTNESS, NULL, 0, &seen)
            == 0);
    }
    // A call returns, and a conditional branch falls through.
    static const uint32_t passers[] = {
        0xd63f0200u,    // blr x16
        0x94000010u,    // bl +0x40
        0xb4000040u,    // cbz x0, +8
        0xd503201fu,    // nop
    };
    for (size_t i = 0; i < sizeof(passers) / sizeof(passers[0]); i++) {
        write_le32(&code[0], passers[i]);
        write_le32(&code[4], 0xf8408400u);
        assert(unp_scan(code, 8, ARMLINT_AUDIT_CORRECTNESS, NULL, 0, &seen)
            == 1);
        assert(seen.last.start_offset == 4);
    }
    // b +8 skips one word and reaches the next.
    write_le32(&code[0], 0x14000002u);
    write_le32(&code[4], 0xf8408400u);
    write_le32(&code[8], 0xf8408400u);
    assert(unp_scan(code, 12, ARMLINT_AUDIT_CORRECTNESS, NULL, 0, &seen) == 1);
    assert(seen.last.start_offset == 8);
    // A branch nothing reaches reaches nothing: ret ; b +8 ; x ; x.
    write_le32(&code[0], 0xd65f03c0u);
    write_le32(&code[4], 0x14000002u);
    write_le32(&code[8], 0xf8408400u);
    write_le32(&code[12], 0xf8408400u);
    assert(unp_scan(code, 16, ARMLINT_AUDIT_CORRECTNESS, NULL, 0, &seen) == 0);
    // A backward branch: b +12 ; x ; ret ; b -8.
    write_le32(&code[0], 0x14000003u);
    write_le32(&code[4], 0xf8408400u);
    write_le32(&code[8], 0xd65f03c0u);
    write_le32(&code[12], 0x17fffffeu);
    assert(unp_scan(code, 16, ARMLINT_AUDIT_CORRECTNESS, NULL, 0, &seen) == 1);
    assert(seen.last.start_offset == 4);
    // A function symbol starts a path: ret ; x ; f: x.
    write_le32(&code[0], 0xd65f03c0u);
    write_le32(&code[4], 0xf8408400u);
    write_le32(&code[8], 0xf8408400u);
    const armlint_symbol sym = { 8, "f", 0 };
    assert(unp_scan(code, 12, ARMLINT_AUDIT_CORRECTNESS, &sym, 1, &seen) == 1);
    assert(seen.last.start_offset == 8);
}

// The -a correctness audit's second check
// (check_undefined_after_call): a read of what the last call left
// undefined.
static const char *const kUndFlags =
    "condition flags read after a call left them undefined";
static const char *const kUndReg =
    "scratch register read after an indirect call left it undefined "
    "(-m aapcs64)";
static const char *const kUndVec =
    "upper half of a callee-saved vector register read after an indirect "
    "call (-m aapcs64)";

static void und_cb(void *ctx, const armlint_finding *f, uint64_t vaddr,
                   const uint8_t *bytes)
{
    (void)vaddr;
    (void)bytes;
    unp_seen *seen = ctx;
    observed(f);
    if (strcmp(f->name, kUndFlags) == 0 || strcmp(f->name, kUndReg) == 0
            || strcmp(f->name, kUndVec) == 0) {
        seen->count++;
        seen->last = *f;
    }
}

static unsigned und_scan(const uint32_t *words, size_t n, unsigned features,
                         const armlint_symbol *symbols, size_t nsymbols,
                         unp_seen *seen)
{
    uint8_t code[64];
    assert(n * 4 <= sizeof(code));
    for (size_t i = 0; i < n; i++) {
        write_le32(&code[4 * i], words[i]);
    }
    memset(seen, 0, sizeof(*seen));
    check_instructions(g_handle, code, n * 4, 0, false, NULL, features,
                       symbols, nsymbols, und_cb, seen);
    return seen->count;
}

#define UND(features, ...) \
    und_scan((const uint32_t[]){ __VA_ARGS__ }, \
        sizeof((const uint32_t[]){ __VA_ARGS__ }) / sizeof(uint32_t), \
        features, NULL, 0, &seen)

static void test_undefined_after_call(void)
{
    enum {
        BLR_X8 = 0xd63f0100, BLR_X9 = 0xd63f0120, BL_FAR = 0x94000100,
        B_EQ = 0x54000040, RET = 0xd65f03c0, NOP = 0xd503201f,
        CMP_X0_0 = 0xf100001f, CMP_X0_X1 = 0xeb01001f,
    };
    const unsigned C = ARMLINT_AUDIT_CORRECTNESS;
    const unsigned P = ARMLINT_AUDIT_CORRECTNESS | ARMLINT_FEATURE_AAPCS64;
    unp_seen seen;

    // The flags, after either kind of call, read by anything that
    // acts on them.
    static const struct {
        uint32_t word;
        const char *line;
    } readers[] = {
        { 0x54000040u, "b.eq 0xc" },
        { 0x9a821020u, "csel x0, x1, x2, ne" },
        { 0x1a9fa7e0u, "cset w0, lt" },
        { 0xfa410000u, "ccmp x0, x1, #0, eq" },
        { 0x9a020020u, "adc x0, x1, x2" },
        { 0x1e62cc20u, "fcsel d0, d1, d2, gt" },
        { 0x1e614400u, "fccmp d0, d1, #0, mi" },
    };
    for (size_t i = 0; i < sizeof(readers) / sizeof(readers[0]); i++) {
        assert(UND(C, BLR_X8, readers[i].word) == 1);
        assert(strcmp(seen.last.name, kUndFlags) == 0);
        assert(seen.last.start_offset == 4 && seen.last.insn_count == 1);
        assert(strcmp(seen.last.detail,
            "nothing has set the flags since the call at 0x0") == 0);
        // The line is the decoder's, whose spelling of an immediate
        // differs between Capstone 5 and 6: the mnemonic is enough.
        assert(strncmp(seen.last.lines[0], readers[i].line,
                       strcspn(readers[i].line, " ")) == 0);
        assert(UND(C, BL_FAR, readers[i].word) == 1);
        assert(UND(0, BLR_X8, readers[i].word) == 0);
        // A setter in between defines them.
        assert(UND(C, BLR_X8, CMP_X0_0, readers[i].word) == 0);
    }
    // One finding per call, not one per reader.
    assert(UND(C, BLR_X8, 0x1a9fa7e0u, 0x1a9fa7e0u) == 1);
    // AL reads no flag, and MRS saves them rather than acting on them.
    assert(UND(C, BLR_X8, 0x9a82e020u) == 0);
    assert(UND(C, BLR_X8, 0xd53b4200u) == 0);
    // No call, no claim.
    assert(UND(C, NOP, B_EQ) == 0);
    // CBZ falls through with the flags as they were: the reader at 8.
    assert(UND(C, BLR_X8, 0xb4000060u, B_EQ, NOP, RET) == 1);
    assert(seen.last.start_offset == 8);
    // A join: cbz x0, +12 ; blr x8 ; nop ; b.eq. The other path may
    // have set them.
    assert(UND(C, 0xb4000060u, BLR_X8, NOP, B_EQ) == 0);
    // A function symbol is an entry: what follows a call that does
    // not return is another function.
    const armlint_symbol sym = { 4, "f", 0 };
    assert(und_scan((const uint32_t[]){ BLR_X8, B_EQ }, 2, C, &sym, 1,
                    &seen) == 0);
    // A return ends it.
    assert(UND(C, BLR_X8, RET, B_EQ) == 0);
    // A direct call to a straight-line fragment, as the outliner
    // makes: bl +12 ; b.eq ; ret ; cmp x0, x1 ; ret. Its flags are
    // the caller's.
    assert(UND(C, 0x94000003u, B_EQ, RET, CMP_X0_X1, RET) == 0);
    // The fragment may itself call: bl +12 ; b.eq ; ret ;
    // blr x8 ; cmp x0, x1 ; ret.
    assert(UND(C, 0x94000003u, B_EQ, RET, BLR_X8, CMP_X0_X1, RET) == 0);
    // A callee with a branch in it is a function.
    assert(UND(C, 0x94000003u, B_EQ, RET, 0xb4000040u, RET, RET) == 1);
    assert(seen.last.start_offset == 4);

    // Scratch registers: an indirect call under the standard only.
    assert(UND(P, BLR_X8, 0x91000520u) == 1);       // add x0, x9, #1
    assert(strcmp(seen.last.name, kUndReg) == 0);
    assert(strcmp(seen.last.detail,
        "nothing has written x9 since the call at 0x0") == 0);
    assert(strncmp(seen.last.lines[0], "add x0, x9, ", 12) == 0);
    assert(UND(C, BLR_X8, 0x91000520u) == 0);
    assert(UND(P, BL_FAR, 0x91000520u) == 0);
    assert(UND(P, BLR_X8, 0x9b022420u) == 1);       // madd x0, x1, x2, x9
    assert(UND(P, BLR_X8, 0x2a0903e0u) == 1);       // mov w0, w9
    assert(UND(P, BLR_X8, 0xf240013fu) == 1);       // tst x9, #1
    assert(UND(P, BLR_X8, 0xf8696820u) == 1);       // ldr x0, [x1, x9]
    assert(UND(P, BLR_X8, 0xf90003eau) == 1);       // str x10, [sp]
    assert(UND(P, BLR_X8, 0xb400004bu) == 1);       // cbz x11
    assert(UND(P, BLR_X8, BLR_X9) == 1);            // the next callee
    assert(UND(P, BLR_X8, 0xaa0803e0u) == 0);       // mov x0, x8
    // A write defines it: mov x9, #1 ; add x0, x9, #1.
    assert(UND(P, BLR_X8, 0xd2800029u, 0x91000520u) == 0);
    // Capstone 5 calls this destination a read and not a write:
    // adds w9, w29, #1 ; csinv w29, w9, wzr, lo.
    assert(UND(P, BLR_X8, 0x310007a9u, 0x5a9f313du) == 0);
    // Valgrind's preamble: ror x12, x12, #3 ; orr x10, x10, x10.
    assert(UND(P, BLR_X8, 0x93cc0d8cu, 0xaa0a014au) == 0);
    // A TLS descriptor call keeps the registers:
    // ldr x1, [x0, #8] ; add x0, x0, #8 ; blr x1 ; mov x2, x9.
    assert(UND(P, 0xf9400401u, 0x91002000u, 0xd63f0020u, 0xaa0903e2u) == 0);
    // But not the flags.
    assert(UND(P, 0xf9400401u, 0x91002000u, 0xd63f0020u, B_EQ) == 1);
    assert(strcmp(seen.last.name, kUndFlags) == 0);
    // So does Mach-O's thread-local getter, a call through the first
    // word of the descriptor: ldr x8, [x0] ; blr x8 ; add x0, x9, #1,
    // and with the descriptor elsewhere and the call scheduled later:
    // ldr x9, [x8] ; nop ; mov x0, x8 ; blr x9 ; mov x2, x9.
    assert(UND(P, 0xf9400008u, BLR_X8, 0x91000520u) == 0);
    assert(UND(P, 0xf9400109u, NOP, 0xaa0803e0u, BLR_X9, 0xaa0903e2u) == 0);
    // Without the descriptor in x0 it is not the getter:
    // ldr x9, [x8] ; blr x9 ; mov x2, x9.
    assert(UND(P, 0xf9400109u, BLR_X9, 0xaa0903e2u) == 1);
    // arm64e's call of an import through its signed GOT slot names
    // its callee: ldr x16, [x17] ; blraa x16, x17 ; mov x2, x9.
    assert(UND(P, 0xf9400230u, 0xd73f0a11u, 0xaa0903e2u) == 0);
    // Nor is a virtual call, whose first load is the vtable:
    // ldr x8, [x0] ; ldr x8, [x8, #8] ; blr x8 ; add x0, x9, #1.
    assert(UND(P, 0xf9400008u, 0xf9400508u, BLR_X8, 0x91000520u) == 1);
    // A load at any other offset is an ordinary pointer:
    // ldr x8, [x0, #8] ; blr x8 ; add x0, x9, #1.
    assert(UND(P, 0xf9400408u, BLR_X8, 0x91000520u) == 1);
    // An atomic reads Rs and writes Rt: ldadd x9, x20, [x8] reads x9,
    // ldadd x20, x9, [x8] does not.
    assert(UND(P, BLR_X8, 0xf8290114u) == 1);
    assert(UND(P, BLR_X8, 0xf8340109u) == 0);
    // A store reads its data, a load does not: str x9 / ldr x9.
    assert(UND(P, BLR_X8, 0xf90003e9u) == 1);
    assert(UND(P, BLR_X8, 0xf94003e9u, 0x91000520u) == 0);

    // The upper halves of v8..v15.
    assert(UND(P, BLR_X8, 0x3d8003e8u) == 1);       // str q8, [sp]
    assert(strcmp(seen.last.name, kUndVec) == 0);
    assert(strcmp(seen.last.detail, "nothing has written v8 since the call "
        "at 0x0, which keeps only d8") == 0);
    assert(UND(P, BLR_X8, 0x3c9f03e8u) == 1);       // stur q8, [sp, #-16]
    assert(UND(P, BLR_X8, 0xad012be9u) == 1);       // stp q9, q10
    assert(UND(P, BLR_X8, 0x4e218500u) == 1);       // add v0.16b, v8, v1
    assert(UND(P, BLR_X8, 0x4ea91d20u) == 1);       // mov v0.16b, v9.16b
    assert(UND(C, BLR_X8, 0x3d8003e8u) == 0);
    assert(UND(P, BL_FAR, 0x3d8003e8u) == 0);
    // The low half survives the call.
    assert(UND(P, BLR_X8, 0x1e604100u) == 0);       // fmov d0, d8
    assert(UND(P, BLR_X8, 0xfd0003e8u) == 0);       // str d8, [sp]
    assert(UND(P, BLR_X8, 0x1e612900u) == 0);       // fadd d0, d8, d1
    // Any mention of the register ends the claim, a narrow read too.
    assert(UND(P, BLR_X8, 0x1e604100u, 0x3d8003e8u) == 0);
    assert(UND(P, BLR_X8, 0x4f00e408u, 0x3d8003e8u) == 0);  // movi
    assert(UND(P, BLR_X8, 0x3dc003e8u, 0x3d8003e8u) == 0);  // ldr q8
    // v16..v31 and v0..v7 are not claimed.
    assert(UND(P, BLR_X8, 0x3d8003f0u) == 0);       // str q16, [sp]
    assert(UND(P, BLR_X8, 0x3d8003e0u) == 0);       // str q0, [sp]
}

static void test_pac_zero_disc(void)
{
    uint8_t code[16];

    // All four Z forms draw exactly one finding each.
    braaz_(&code[0], 16);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 1);

    blraaz_(&code[0], 8);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 1);

    brabz_(&code[0], 0);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 1);

    blrabz_(&code[0], 1);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 1);

    // Without the audit the same bytes are silent.
    braaz_(&code[0], 16);
    blraaz_(&code[4], 8);
    ret_(&code[8]);
    assert(run_check(code, 12) == 0);

    // The register-diversified forms are the upgrade target, not a
    // finding -- including BRAA with Xm = SP, which is diversified by
    // SP, not zero (op4 = 31 there names SP, unlike the Z encoding).
    braa_(&code[0], 16, 17);
    blraa_(&code[4], 2, 3);
    blrab_(&code[8], 4, 5);
    ret_(&code[12]);
    assert(run_pac_audit_check(code, 16) == 0);

    braa_(&code[0], 16, 31);
    ret_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 0);

    // Signed returns are a different class entirely.
    retaa_(&code[0]);
    retab_(&code[4]);
    assert(run_pac_audit_check(code, 8) == 0);

    // The ladder composes: a raw BR draws the unauthenticated
    // finding, the BRAAZ next to it the zero-discriminator one.
    br_(&code[0], 9);
    braaz_(&code[4], 9);
    ret_(&code[8]);
    assert(run_pac_audit_check(code, 12) == 2);
}

// check_br_x30: an indirect branch through the link register is a
// spelled-out RET.
static void test_br_x30(void)
{
    uint8_t code[4];

    // br x30 -- the identical transfer with the wrong predictor
    // hint (-> ret).
    br_(&code[0], 30);
    assert(run_check(code, 4) == 1);

    // An ordinary indirect branch is not a return.
    br_(&code[0], 17);
    assert(run_check(code, 4) == 0);

    // A call through x30 is not a return.
    blr_(&code[0], 30);
    assert(run_check(code, 4) == 0);

    // RET is already canonical.
    ret_(&code[0]);
    assert(run_check(code, 4) == 0);

    // The authenticated variant differs in encoding.
    braaz_(&code[0], 30);
    assert(run_check(code, 4) == 0);

    // Under -a pac the same word is also an unauthenticated
    // indirect: the canonicalization and the audit compose.
    br_(&code[0], 30);
    assert(run_pac_audit_check(code, 4) == 2);
}

// check_branch_to_next: a direct branch to PC + 4 is a no-op --
// both outcomes fall through.
static void test_branch_to_next(void)
{
    uint8_t code[12];

    // b +4 lands exactly where fallthrough goes.
    b_(&code[0], 4);
    ret_(&code[4]);
    assert(run_check(code, 8) == 1);

    // The conditional forms write nothing, so the condition's value
    // is irrelevant.
    b_cond(&code[0], 0, 4);
    ret_(&code[4]);
    assert(run_check(code, 8) == 1);

    bc_cond(&code[0], 0, 4);
    ret_(&code[4]);
    assert(run_check(code, 8) == 1);

    cbz_w(&code[0], 3, 4);
    ret_(&code[4]);
    assert(run_check(code, 8) == 1);

    tbz_w(&code[0], 5, 3, 4);
    ret_(&code[4]);
    assert(run_check(code, 8) == 1);

    // BL writes x30 even over a zero-length span (the get-the-PC
    // idiom).
    bl_(&code[0], 4);
    ret_(&code[4]);
    assert(run_check(code, 8) == 0);

    // A branch that skips an instruction is real control flow.
    b_(&code[0], 8);
    nop_insn(&code[4]);
    ret_(&code[8]);
    assert(run_check(code, 12) == 0);

    // Branch-to-self is a spin loop, not a no-op.
    b_(&code[0], 0);
    ret_(&code[4]);
    assert(run_check(code, 8) == 0);
}

// check_lse_rmw: the exclusive-monitor retry loop folds to a single
// LSE atomic (-m lse) once the computed value and the status
// register are proven dead.
static void test_lse_rmw(void)
{
    uint8_t code[28];

    // The canonical fetch-add: ldxr x8, [x0] ; add x9, x8, x1 ;
    // stxr w10, x9, [x0] ; cbnz w10, -12 -- then both scratches die
    // (-> ldadd x1, x8, [x0]).
    ldxr_(&code[0], 3, 0, 8, 0);
    add_x(&code[4], 9, 8, 1);
    stxr_(&code[8], 3, 0, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_x(&code[16], 9, 0, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // Without -m lse the same bytes are silent: LSE atomics are
    // undefined before Armv8.1.
    assert(run_check(code, 24) == 0);

    // Acquire + release exclusives carry over as the AL suffix.
    ldxr_(&code[0], 3, 1, 8, 0);
    add_x(&code[4], 9, 8, 1);
    stxr_(&code[8], 3, 1, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_x(&code[16], 9, 0, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // W form with the commutative operands swapped.
    ldxr_(&code[0], 2, 0, 8, 0);
    add_w(&code[4], 9, 1, 8);
    stxr_(&code[8], 2, 0, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_w(&code[16], 9, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // Byte-sized exclusives fold to the B-suffixed atomic.
    ldxr_(&code[0], 0, 0, 8, 0);
    add_w(&code[4], 9, 8, 1);
    stxr_(&code[8], 0, 0, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_w(&code[16], 9, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // ORR -> LDSET, EOR -> LDEOR, BIC -> LDCLR directly; AND and SUB
    // through the scratch pre-op; ADD #imm through the scratch MOV.
    orr_x(&code[4], 9, 8, 1);
    ldxr_(&code[0], 3, 0, 8, 0);
    stxr_(&code[8], 3, 0, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_x(&code[16], 9, 0, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    eor_x(&code[4], 9, 8, 1);
    assert(run_lse_check(code, 24) == 1);

    bic_x(&code[4], 9, 8, 1);
    assert(run_lse_check(code, 24) == 1);

    and_x(&code[4], 9, 8, 1);
    assert(run_lse_check(code, 24) == 1);

    sub_x(&code[4], 9, 8, 1);
    assert(run_lse_check(code, 24) == 1);

    add_x_imm(&code[4], 9, 8, 1);
    assert(run_lse_check(code, 24) == 1);

    // In-place computation (Rnew == Rold) works for the direct ops...
    ldxr_(&code[0], 3, 0, 8, 0);
    add_x(&code[4], 8, 8, 1);
    stxr_(&code[8], 3, 0, 10, 8, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_x(&code[16], 8, 0, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // ...but not for the scratch-using immediate form: the scratch
    // would collide with the atomic's own destination.
    add_x_imm(&code[4], 8, 8, 1);
    assert(run_lse_check(code, 24) == 0);

    // The swap shape: no middle op, a loop-invariant stored value
    // (-> swp x1, x8, [x0]).
    ldxr_(&code[0], 3, 0, 8, 0);
    stxr_(&code[4], 3, 0, 10, 1, 0);
    cbz_cbnz(&code[8], 0, 1, 10, -2);
    movz_w(&code[12], 10, 0);
    assert(run_lse_check(code, 16) == 1);

    // Go's spellings: the X-form CBNZ reads the zero-extended
    // status, and an X-form op between W exclusives stores the same
    // low bits (its wider destination is in the death set anyway).
    ldxr_(&code[0], 2, 1, 2, 0);
    add_x(&code[4], 2, 2, 1);
    stxr_(&code[8], 2, 1, 27, 2, 0);
    cbz_cbnz(&code[12], 1, 1, 27, -3);
    movz_x(&code[16], 2, 0, 0);
    movz_x(&code[20], 27, 0, 0);
    assert(run_lse_check(code, 24) == 1);

    // The converse -- a W op feeding X-size exclusives -- truncates
    // and never matches.
    ldxr_(&code[0], 3, 0, 8, 0);
    add_w(&code[4], 9, 8, 1);
    stxr_(&code[8], 3, 0, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_x(&code[16], 9, 0, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // Negatives, all on the fetch-add skeleton:
    // CBZ retries on success -- the wrong sense.
    ldxr_(&code[0], 3, 0, 8, 0);
    add_x(&code[4], 9, 8, 1);
    stxr_(&code[8], 3, 0, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 0, 10, -3);
    movz_x(&code[16], 9, 0, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // The back edge must target the exclusive load exactly.
    cbz_cbnz(&code[12], 0, 1, 10, -4);
    assert(run_lse_check(code, 24) == 0);

    // The branch must test the store-exclusive's status register.
    cbz_cbnz(&code[12], 0, 1, 11, -3);
    assert(run_lse_check(code, 24) == 0);

    // Load and store must name the same address register.
    ldxr_(&code[0], 3, 0, 8, 0);
    add_x(&code[4], 9, 8, 1);
    stxr_(&code[8], 3, 0, 10, 9, 2);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_x(&code[16], 9, 0, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // The op must read the loaded value.
    ldxr_(&code[0], 3, 0, 8, 0);
    add_x(&code[4], 9, 2, 1);
    stxr_(&code[8], 3, 0, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    movz_x(&code[16], 9, 0, 0);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // Reversed SUB (m - old) has no LSE spelling.
    sub_x(&code[4], 9, 1, 8);
    assert(run_lse_check(code, 24) == 0);

    // A status register aliasing the operand would clobber the next
    // iteration.
    ldxr_(&code[0], 3, 0, 8, 0);
    add_x(&code[4], 9, 8, 1);
    stxr_(&code[8], 3, 0, 1, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 1, -3);
    movz_x(&code[16], 9, 0, 0);
    movz_x(&code[20], 1, 0, 0);
    assert(run_lse_check(code, 24) == 0);

    // A read of the computed value after the loop keeps it live: the
    // atomic does not produce it.
    ldxr_(&code[0], 3, 0, 8, 0);
    add_x(&code[4], 9, 8, 1);
    stxr_(&code[8], 3, 0, 10, 9, 0);
    cbz_cbnz(&code[12], 0, 1, 10, -3);
    add_x(&code[16], 5, 9, 1);
    assert(run_lse_check(code, 20) == 0);

    // A read of the status register does too.
    add_x(&code[16], 5, 10, 1);
    assert(run_lse_check(code, 20) == 0);

    // No death proof before the end of the region: conservative.
    assert(run_lse_check(code, 16) == 0);

    // A control transfer before the proof discards.
    ret_(&code[16]);
    assert(run_lse_check(code, 20) == 0);
}

static void test_lse_cas(void)
{
    uint8_t code[28];

    // The canonical converging CAS loop: ldxr x8, [x0] ; cmp x8, x1 ;
    // b.ne loop-end ; stxr w10, x2, [x0] ; cbnz w10, loop -- then the
    // status dies (-> mov x8, x1 ; cas x8, x2, [x0] ; cmp x8, x1).
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // Without -m lse the same bytes are silent.
    assert(run_check(code, 24) == 0);

    // gc's exact spelling: acquire+release W exclusives, the status
    // register reusing the loaded register (REGTMP serves as both),
    // the X-form CBNZ, and a WZR comparand (zero-expected CAS)
    // (-> mov w27, wzr ; casal w27, w2, [x0] ; cmp w27, wzr).
    ldxr_(&code[0], 2, 1, 27, 0);
    subs_w(&code[4], 31, 27, 31);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 2, 1, 27, 2, 0);
    cbz_cbnz(&code[16], 1, 1, 27, -4);
    movz_x(&code[20], 27, 0, 0);
    assert(run_lse_check(code, 24) == 1);

    // A reversed compare (cmp x1, x8) still matches; the suggested
    // trailing CMP mirrors the operand order to keep N/C/V faithful.
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 1, 8);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // Acquire-only exclusives carry over as CASA.
    ldxr_(&code[0], 3, 1, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // Storing WZR (CAS-to-zero) is a real gc shape.
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 31, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 1);

    // Negatives, each a small mutation of the canonical loop:
    // B.EQ exits on match -- store-if-different is not a CAS.
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 0, 12);
    stxr_(&code[12], 3, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // The early exit must land exactly at loop-end: further is a
    // diverging exit (LLVM's CLREX tail) whose path the death scan
    // never sees...
    b_cond(&code[8], 1, 16);
    assert(run_lse_check(code, 24) == 0);

    // ...and shorter re-enters the loop.
    b_cond(&code[8], 1, 8);
    assert(run_lse_check(code, 24) == 0);

    // An X-width CMP over W exclusives lets the comparand's high
    // bits veto a store CAS would perform.
    ldxr_(&code[0], 2, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 2, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // Byte/half loops compare zero-extended through a 32-bit CMP
    // that CASB/CASH cannot express.
    ldxr_(&code[0], 0, 0, 8, 0);
    subs_w(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 0, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // The CMP must involve the loaded value...
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 5, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // ...and comparing it against itself is degenerate.
    subs_x(&code[4], 31, 8, 8);
    assert(run_lse_check(code, 24) == 0);

    // Load and store must name the same address register...
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 2, 3);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // ...and the same size.
    stxr_(&code[12], 2, 0, 10, 2, 0);
    assert(run_lse_check(code, 24) == 0);

    // A status register aliasing the comparand would break the retry
    // path's compare.
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 1, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 1, -4);
    movz_w(&code[20], 1, 0);
    assert(run_lse_check(code, 24) == 0);

    // Storing the just-loaded value back is not a CAS.
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 8, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // The back edge must target the exclusive load exactly...
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -3);
    movz_w(&code[20], 10, 0);
    assert(run_lse_check(code, 24) == 0);

    // ...and must test the status register.
    cbz_cbnz(&code[16], 0, 1, 11, -4);
    assert(run_lse_check(code, 24) == 0);

    // A read of the status register after the loop keeps it live:
    // the rewrite does not produce it.
    ldxr_(&code[0], 3, 0, 8, 0);
    subs_x(&code[4], 31, 8, 1);
    b_cond(&code[8], 1, 12);
    stxr_(&code[12], 3, 0, 10, 2, 0);
    cbz_cbnz(&code[16], 0, 1, 10, -4);
    add_x(&code[20], 5, 10, 1);
    assert(run_lse_check(code, 24) == 0);

    // No death proof before end-of-region: conservative.
    assert(run_lse_check(code, 20) == 0);

    // A control transfer before the proof discards -- gc's
    // out-of-line atomic.Cas bodies end CSET ; RET with the scratch
    // never rewritten, and Go's register ABI forbids assuming
    // caller-saved death at RET.
    ret_(&code[20]);
    assert(run_lse_check(code, 24) == 0);
}

// Run instruction words through the writeback folds, counting the
// findings named `name` and copying the first one's detail: the
// sign-extending loads fold under the LDR names, and their rendering
// (mnemonic and destination width) is what those cases check.
static int run_wb_words(const uint32_t *words, size_t n, const char *name,
                        char *detail)
{
    uint8_t code[16];
    assert(n * 4u <= sizeof(code));
    for (size_t i = 0; i < n; i++) {
        write_le32(&code[4u * i], words[i]);
    }
    detail[0] = '\0';
    return run_named_buffer_check(code, n * 4u, name, detail,
                                  ARMLINT_FINDING_DETAIL_LEN);
}

static void test_ldr_str_add_post_indexed(void)
{
    uint8_t code[12];

    // -- Positives: LDR/STR + ADD self-update -> post-indexed. --

    // Canonical X-form load: ldr x3, [x1] ; add x1, x1, #16
    //   -> ldr x3, [x1], #16.
    ldr_x_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 1);

    // W-form load.
    ldr_w_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 1);

    // Byte and halfword loads: post-index allows any byte offset.
    ldrb_w_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 1, 1, 5);
    assert(run_helper_check(code, 8) == 1);
    ldrh_w_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 1, 1, 6);
    assert(run_helper_check(code, 8) == 1);

    // X-form store: str x3, [x1] ; add x1, x1, #16
    //   -> str x3, [x1], #16.
    str_x_uimm(&code[0], 3, 1, 0);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 1);

    // W-form store, plus byte / halfword stores.
    str_w_uimm(&code[0], 3, 1, 0);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 1);
    strb_w_uimm(&code[0], 3, 1, 0);
    add_x_imm(&code[4], 1, 1, 5);
    assert(run_helper_check(code, 8) == 1);
    strh_w_uimm(&code[0], 3, 1, 0);
    add_x_imm(&code[4], 1, 1, 6);
    assert(run_helper_check(code, 8) == 1);

    // SP base on load: ldr x3, [sp] ; add sp, sp, #16
    //   -> ldr x3, [sp], #16. Canonical stack-pop pattern.
    ldr_x_uimm0(&code[0], 3, 31);
    add_x_imm(&code[4], 31, 31, 16);
    assert(run_helper_check(code, 8) == 1);

    // SP base on store, Rt == 31 (XZR): str xzr, [sp] ; add sp, sp, #8
    //   -> str xzr, [sp], #8. Rt and Rn both encode 31 but mean
    //   different registers (XZR vs SP), so the writeback is fine.
    str_x_uimm(&code[0], 31, 31, 0);
    add_x_imm(&code[4], 31, 31, 8);
    assert(run_helper_check(code, 8) == 1);

    // Boundary: imm = 1 (minimum accepted, since imm = 0 is the
    // redundant-ADD case handled elsewhere).
    ldr_x_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 1, 1, 1);
    assert(run_helper_check(code, 8) == 1);

    // Boundary: imm = 255 (top of accepted positive 9-bit range).
    ldr_x_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 1, 1, 255);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // Boundary: imm = 256 (just over the 9-bit signed positive range).
    ldr_x_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 1, 1, 256);
    assert(run_helper_check(code, 8) == 0);

    // sh=1 ADD: imm = 4096 -- well outside the 9-bit range.
    ldr_x_uimm0(&code[0], 3, 1);
    add_x_imm_sh(&code[4], 1, 1, 1);  // 1 << 12 = 4096
    assert(run_helper_check(code, 8) == 0);

    // Rt == Rn writeback (UNPREDICTABLE), Rn != 31.
    ldr_x_uimm0(&code[0], 1, 1);    // ldr x1, [x1]
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 0);

    // ADD not a self-update (Rd != Rn): the post-index encoding
    // can only update its own base register, so this can't fold.
    ldr_x_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 1, 2, 16);   // add x1, x2, #16
    assert(run_helper_check(code, 8) == 0);

    // ADD updates an unrelated register: post-index would update
    // x1, not x5. No fold.
    ldr_x_uimm0(&code[0], 3, 1);
    add_x_imm(&code[4], 5, 5, 16);
    assert(run_helper_check(code, 8) == 0);

    // SUB-imm self-update (negative direction): folds to a negative
    // post-index writeback. ldr x3, [x1] ; sub x1, x1, #16
    //   -> ldr x3, [x1], #-16.
    ldr_x_uimm0(&code[0], 3, 1);
    sub_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 1);

    // SUB boundary: imm = 256 maps to writeback -256 (the signed-9-bit
    // minimum), so it is accepted (the positive side stops at 255).
    ldr_x_uimm0(&code[0], 3, 1);
    sub_x_imm(&code[4], 1, 1, 256);
    assert(run_helper_check(code, 8) == 1);

    // SUB store + SP base: str xzr, [sp] ; sub sp, sp, #8
    //   -> str xzr, [sp], #-8.
    str_x_uimm(&code[0], 31, 31, 0);
    sub_x_imm(&code[4], 31, 31, 8);
    assert(run_helper_check(code, 8) == 1);

    // SUB boundary: imm = 257 is below the signed-9-bit minimum (-256).
    ldr_x_uimm0(&code[0], 3, 1);
    sub_x_imm(&code[4], 1, 1, 257);
    assert(run_helper_check(code, 8) == 0);

    // SUB but not a self-update (Rd != Rn): cannot fold.
    ldr_x_uimm0(&code[0], 3, 1);
    sub_x_imm(&code[4], 1, 2, 16);
    assert(run_helper_check(code, 8) == 0);

    // ADDS (flag-setting; post-index has no flag-setting form).
    // ADDS X-form base is ADD-imm base (0x91000000) | S-bit (0x20000000)
    // = 0xB1000000.
    ldr_x_uimm0(&code[0], 3, 1);
    {
        uint32_t adds = 0xB1000000u | (16u << 10) | (1u << 5) | 1u;
        write_le32(&code[4], adds);
    }
    assert(run_helper_check(code, 8) == 0);

    // LDR has a non-zero offset: ldr x3, [x1, #8] ; add x1, x1, #16.
    // Folding to post-index would change the load address (would load
    // from x1 instead of x1+8).
    ldr_x_uimm_with(&code[0], 3, 1, 1);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction expires the pending state.
    ldr_x_uimm0(&code[0], 3, 1);
    movz_x(&code[4], 9, 5, 0);
    add_x_imm(&code[8], 1, 1, 16);
    assert(run_helper_check(code, 12) == 0);

    // -- SIMD&FP accesses: every FP size has a post-indexed form. --

    // ldr d2, [x9] ; add x9, x9, #8 -> ldr d2, [x9], #8 (flag).
    ldr_d_fp(&code[0], 2, 9, 0);
    add_x_imm(&code[4], 9, 9, 8);
    assert(run_helper_check(code, 8) == 1);

    // str q0, [x0] ; add x0, x0, #16 -> str q0, [x0], #16 (flag).
    str_q_fp(&code[0], 0, 0, 0);
    add_x_imm(&code[4], 0, 0, 16);
    assert(run_helper_check(code, 8) == 1);

    // ldr b1, [x0] ; add x0, x0, #1 -- the B size folds too (flag).
    ldr_b_fp(&code[0], 1, 0, 0);
    add_x_imm(&code[4], 0, 0, 1);
    assert(run_helper_check(code, 8) == 1);

    // ldr d3, [x3] ; add x3, x3, #8 -- an FP Rt numerically equal to
    // the base is not a writeback alias (different register files);
    // flag.
    ldr_d_fp(&code[0], 3, 3, 0);
    add_x_imm(&code[4], 3, 3, 8);
    assert(run_helper_check(code, 8) == 1);

    // ldr s0, [x9] ; sub x9, x9, #16 -> ldr s0, [x9], #-16 (flag).
    ldr_s_fp(&code[0], 0, 9, 0);
    sub_x_imm(&code[4], 9, 9, 16);
    assert(run_helper_check(code, 8) == 1);

    // -- Pairs: LDP/STP/LDPSW and the SIMD&FP pair forms fold the
    // same way, with the writeback in the scaled 7-bit slot. --

    // Canonical frame epilogue: ldp x29, x30, [sp] ; add sp, sp, #32
    //   -> ldp x29, x30, [sp], #32.
    ldp_x_soff(&code[0], 29, 30, 31, 0);
    add_x_imm(&code[4], 31, 31, 32);
    assert(run_helper_check(code, 8) == 1);

    // X pair off a GPR base.
    ldp_x_soff(&code[0], 3, 4, 1, 0);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 1);

    // W pair: the 4-byte scale accepts #12.
    ldp_w_soff(&code[0], 3, 4, 1, 0);
    add_x_imm(&code[4], 1, 1, 12);
    assert(run_helper_check(code, 8) == 1);

    // LDPSW pair.
    ldpsw_soff(&code[0], 3, 4, 1, 0);
    add_x_imm(&code[4], 1, 1, 8);
    assert(run_helper_check(code, 8) == 1);

    // Q pair (16-byte scale).
    ldp_q_soff(&code[0], 0, 1, 2, 0);
    add_x_imm(&code[4], 2, 2, 64);
    assert(run_helper_check(code, 8) == 1);

    // D-pair store with a negative bump.
    stp_d_soff(&code[0], 1, 2, 9, 0);
    sub_x_imm(&code[4], 9, 9, 16);
    assert(run_helper_check(code, 8) == 1);

    // STP of the same register twice -- the common 16-byte zero
    // store -- is well-defined and folds; Rt = Rt2 = 31 with an SP
    // base is XZR twice, distinct from the base.
    stp_x_soff(&code[0], 31, 31, 31, 0);
    add_x_imm(&code[4], 31, 31, 16);
    assert(run_helper_check(code, 8) == 1);

    // Boundary: the ADD side tops out at 63 scaled units (504 for X
    // pairs)...
    ldp_x_soff(&code[0], 3, 4, 1, 0);
    add_x_imm(&code[4], 1, 1, 504);
    assert(run_helper_check(code, 8) == 1);

    // ...and 512 (quotient 64) is out of the ADD side's range.
    ldp_x_soff(&code[0], 3, 4, 1, 0);
    add_x_imm(&code[4], 1, 1, 512);
    assert(run_helper_check(code, 8) == 0);

    // The SUB side reaches quotient 64: writeback -512 is the scaled
    // 7-bit minimum.
    ldp_x_soff(&code[0], 3, 4, 1, 0);
    sub_x_imm(&code[4], 1, 1, 512);
    assert(run_helper_check(code, 8) == 1);

    // SUB quotient 65 is out of range.
    ldp_x_soff(&code[0], 3, 4, 1, 0);
    sub_x_imm(&code[4], 1, 1, 520);
    assert(run_helper_check(code, 8) == 0);

    // Bump not a multiple of the X-pair access size.
    ldp_x_soff(&code[0], 3, 4, 1, 0);
    add_x_imm(&code[4], 1, 1, 12);
    assert(run_helper_check(code, 8) == 0);

    // An LDP destination aliasing the base makes the writeback
    // UNPREDICTABLE -- first or second data register alike.
    ldp_x_soff(&code[0], 1, 4, 1, 0);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 0);
    ldp_x_soff(&code[0], 4, 1, 1, 0);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 0);

    // LDP with Rt == Rt2 is CONSTRAINED UNPREDICTABLE even without
    // writeback; the opener rejects it. Capstone 5 refuses to decode
    // the encoding at all, so the harness reports a decode error (-1)
    // rather than 0 findings; Capstone 6 decodes it and the opener's
    // own Rt == Rt2 guard rejects the fold -- either way, no fold.
    ldp_x_soff(&code[0], 3, 3, 1, 0);
    add_x_imm(&code[4], 1, 1, 16);
    {
        int r = run_helper_check(code, 8);
        assert(r == -1 || r == 0);
    }

    // A non-zero pair offset cannot combine with a post-index update.
    ldp_x_soff(&code[0], 3, 4, 1, 1);
    add_x_imm(&code[4], 1, 1, 16);
    assert(run_helper_check(code, 8) == 0);

    // -- Sign-extending loads: LDRSB/LDRSH (Wt or Xt) and LDRSW have
    // post-indexed forms too, and render with their own mnemonic and
    // destination width. The LDRSW pop is irregexp's, 18,266 times in
    // SpiderMonkey's JetStream 3 dump. --
    char d[ARMLINT_FINDING_DETAIL_LEN];
    const char *post_add = "LDR + ADD foldable to post-indexed LDR";
    const char *post_sub = "LDR + SUB foldable to post-indexed LDR";
    const uint32_t ldrsw_pop[] = {
        0xB9800062u,    // ldrsw x2, [x3]
        0x91001063u,    // add   x3, x3, #4
    };
    assert(run_wb_words(ldrsw_pop, 2, post_add, d) == 1);
    assert(strcmp(d, "-> ldrsw x2, [x3], #0x4") == 0);
    const uint32_t ldrsb_w[] = {
        0x39C00062u,    // ldrsb w2, [x3]
        0x91000463u,    // add   x3, x3, #1
    };
    assert(run_wb_words(ldrsb_w, 2, post_add, d) == 1);
    assert(strcmp(d, "-> ldrsb w2, [x3], #0x1") == 0);
    const uint32_t ldrsh_x[] = {
        0x79800062u,    // ldrsh x2, [x3]
        0xD1000863u,    // sub   x3, x3, #2
    };
    assert(run_wb_words(ldrsh_x, 2, post_sub, d) == 1);
    assert(strcmp(d, "-> ldrsh x2, [x3], #-0x2") == 0);
    // A load into its own base is an UNPREDICTABLE writeback whether
    // or not it sign-extends.
    const uint32_t ldrsw_self[] = {
        0xB9800063u,    // ldrsw x3, [x3]
        0x91001063u,    // add   x3, x3, #4
    };
    assert(run_wb_words(ldrsw_self, 2, post_add, d) == 0);
    // PRFM takes LDRSW's opc at size 11, but it loads nothing and has
    // no post-indexed form.
    const uint32_t prfm_bump[] = {
        0xF9800060u,    // prfm pldl1keep, [x3]
        0x91002063u,    // add  x3, x3, #8
    };
    assert(run_wb_words(prfm_bump, 2, post_add, d) == 0);
}

static void test_add_ldr_str_pre_indexed(void)
{
    uint8_t code[16];

    // -- Positives: ADD self-update + LDR/STR -> pre-indexed. --

    // Canonical X-form load: add x1, x1, #16 ; ldr x3, [x1]
    //   -> ldr x3, [x1, #16]!. Rt != Rn here so the related
    //   check_add_ldr_imm_offset (immediate-offset, no writeback)
    //   does NOT also fire.
    add_x_imm(&code[0], 1, 1, 16);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // W-form load.
    add_x_imm(&code[0], 1, 1, 16);
    ldr_w_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // Byte and halfword loads.
    add_x_imm(&code[0], 1, 1, 5);
    ldrb_w_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 1);
    add_x_imm(&code[0], 1, 1, 6);
    ldrh_w_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // X-form store.
    add_x_imm(&code[0], 1, 1, 16);
    str_x_uimm(&code[4], 3, 1, 0);
    assert(run_helper_check(code, 8) == 1);

    // W/B/H stores.
    add_x_imm(&code[0], 1, 1, 16);
    str_w_uimm(&code[4], 3, 1, 0);
    assert(run_helper_check(code, 8) == 1);
    add_x_imm(&code[0], 1, 1, 5);
    strb_w_uimm(&code[4], 3, 1, 0);
    assert(run_helper_check(code, 8) == 1);
    add_x_imm(&code[0], 1, 1, 6);
    strh_w_uimm(&code[4], 3, 1, 0);
    assert(run_helper_check(code, 8) == 1);

    // SP base load: add sp, sp, #16 ; ldr x3, [sp]
    //   -> ldr x3, [sp, #16]!.
    add_x_imm(&code[0], 31, 31, 16);
    ldr_x_uimm0(&code[4], 3, 31);
    assert(run_helper_check(code, 8) == 1);

    // SP base + Rt == 31 (XZR): add sp, sp, #8 ; str xzr, [sp]
    //   -> str xzr, [sp, #8]!. Rn means SP, Rt means XZR; distinct
    //   registers, so the writeback is well-defined.
    add_x_imm(&code[0], 31, 31, 8);
    str_x_uimm(&code[4], 31, 31, 0);
    assert(run_helper_check(code, 8) == 1);

    // Boundary: imm = 1.
    add_x_imm(&code[0], 1, 1, 1);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // Boundary: imm = 255.
    add_x_imm(&code[0], 1, 1, 255);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // -- Negatives. --

    // Boundary: imm = 256 (just over the 9-bit signed positive
    // range).
    add_x_imm(&code[0], 1, 1, 256);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 0);

    // sh=1 ADD (imm >= 4096).
    add_x_imm_sh(&code[0], 1, 1, 1);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 0);

    // Rt == Rn writeback UNPREDICTABLE (Rn != 31). NOTE: this pair
    // is exactly check_add_ldr_imm_offset's target, so it folds to
    // `ldr x1, [x1, #16]` (immediate-offset, no writeback) and the
    // expected total is 1 finding (from that check), not 0.
    add_x_imm(&code[0], 1, 1, 16);
    ldr_x_uimm0(&code[4], 1, 1);
    assert(run_helper_check(code, 8) == 1);

    // ADD not a self-update.
    add_x_imm(&code[0], 1, 2, 16);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 0);

    // ADD updates a different register than the LDR base.
    add_x_imm(&code[0], 5, 5, 16);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 0);

    // SUB-imm self-update (negative direction): folds to a negative
    // pre-index writeback. sub x1, x1, #16 ; ldr x3, [x1]
    //   -> ldr x3, [x1, #-16]!.
    sub_x_imm(&code[0], 1, 1, 16);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // SUB boundary: imm = 256 -> writeback -256 (accepted).
    sub_x_imm(&code[0], 1, 1, 256);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 1);

    // SUB boundary: imm = 257 is below the signed-9-bit minimum.
    sub_x_imm(&code[0], 1, 1, 257);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 0);

    // SUB self-update + Rt == Rn (Rn != 31): writeback is
    // UNPREDICTABLE, so no pre-index fold. Unlike the ADD case above,
    // there is NO immediate-offset fallback -- check_add_ldr_imm_offset
    // is ADD-only and a SUB cannot fold to an unsigned offset -- so the
    // expected total is 0, not 1.
    sub_x_imm(&code[0], 1, 1, 16);
    ldr_x_uimm0(&code[4], 1, 1);
    assert(run_helper_check(code, 8) == 0);

    // ADDS (flag-setting; pre-index has no flag-setting form).
    {
        uint32_t adds = 0xB1000000u | (16u << 10) | (1u << 5) | 1u;
        write_le32(&code[0], adds);
        ldr_x_uimm0(&code[4], 3, 1);
    }
    assert(run_helper_check(code, 8) == 0);

    // LDR has non-zero offset.
    add_x_imm(&code[0], 1, 1, 16);
    ldr_x_uimm_with(&code[4], 3, 1, 1);
    assert(run_helper_check(code, 8) == 0);

    // Intervening instruction expires the pending state.
    add_x_imm(&code[0], 1, 1, 16);
    movz_x(&code[4], 9, 5, 0);
    ldr_x_uimm0(&code[8], 3, 1);
    assert(run_helper_check(code, 12) == 0);

    // -- SIMD&FP accesses: every FP size has a pre-indexed form. --

    // add x9, x9, #16 ; ldr q0, [x9] -> ldr q0, [x9, #16]! (flag).
    add_x_imm(&code[0], 9, 9, 16);
    ldr_q_fp(&code[4], 0, 9, 0);
    assert(run_helper_check(code, 8) == 1);

    // add x3, x3, #8 ; str d3, [x3] -- an FP Rt numerically equal to
    // the base is not a writeback alias (different register files);
    // flag.
    add_x_imm(&code[0], 3, 3, 8);
    str_d_fp(&code[4], 3, 3, 0);
    assert(run_helper_check(code, 8) == 1);

    // sub x9, x9, #4 ; ldr h2, [x9] -> ldr h2, [x9, #-4]! (flag).
    sub_x_imm(&code[0], 9, 9, 4);
    ldr_h_fp(&code[4], 2, 9, 0);
    assert(run_helper_check(code, 8) == 1);

    // -- Pairs. --

    // The canonical frame prologue: sub sp, sp, #32 ;
    // stp x29, x30, [sp] -> stp x29, x30, [sp, #-32]!.
    sub_x_imm(&code[0], 31, 31, 32);
    stp_x_soff(&code[4], 29, 30, 31, 0);
    assert(run_helper_check(code, 8) == 1);

    // Positive bump + X-pair load.
    add_x_imm(&code[0], 1, 1, 16);
    ldp_x_soff(&code[4], 3, 4, 1, 0);
    assert(run_helper_check(code, 8) == 1);

    // W pair: the 4-byte scale accepts #12.
    add_x_imm(&code[0], 1, 1, 12);
    ldp_w_soff(&code[4], 3, 4, 1, 0);
    assert(run_helper_check(code, 8) == 1);

    // LDPSW.
    add_x_imm(&code[0], 1, 1, 4);
    ldpsw_soff(&code[4], 3, 4, 1, 0);
    assert(run_helper_check(code, 8) == 1);

    // Q pair at the deepest SUB reach: 1024 = 64 * 16.
    sub_x_imm(&code[0], 31, 31, 1024);
    stp_q_soff(&code[4], 0, 1, 31, 0);
    assert(run_helper_check(code, 8) == 1);

    // The ADD side tops out one slot earlier: 1008 = 63 * 16...
    add_x_imm(&code[0], 2, 2, 1008);
    ldp_q_soff(&code[4], 0, 1, 2, 0);
    assert(run_helper_check(code, 8) == 1);

    // ...and 1024 is out of range for ADD.
    add_x_imm(&code[0], 2, 2, 1024);
    ldp_q_soff(&code[4], 0, 1, 2, 0);
    assert(run_helper_check(code, 8) == 0);

    // Beyond the singles' 9-bit byte range but fine scaled:
    // 304 / 8 = 38.
    add_x_imm(&code[0], 1, 1, 304);
    ldp_x_soff(&code[4], 3, 4, 1, 0);
    assert(run_helper_check(code, 8) == 1);

    // The widened opener must not leak into singles: the same #304
    // with a single LDR is still outside the 9-bit slot.
    add_x_imm(&code[0], 1, 1, 304);
    ldr_x_uimm0(&code[4], 3, 1);
    assert(run_helper_check(code, 8) == 0);

    // Not a multiple of the X-pair access size.
    add_x_imm(&code[0], 1, 1, 12);
    ldp_x_soff(&code[4], 3, 4, 1, 0);
    assert(run_helper_check(code, 8) == 0);

    // A pair destination aliasing the base rejects the PRE-INDEXED
    // rewrite -- either data register -- because the writeback would
    // land in a register the load also writes. The immediate-offset
    // pair fold has no writeback and claims the window instead, so
    // assert by name rather than by count here.
    add_x_imm(&code[0], 1, 1, 16);
    ldp_x_soff(&code[4], 1, 4, 1, 0);
    assert(run_named_check(code, 8,
        "ADD + LDP foldable to pre-indexed LDP") == 0);
    assert(run_named_check(code, 8,
        "ADD + LDP foldable to immediate-offset LDP") == 1);
    add_x_imm(&code[0], 1, 1, 16);
    ldp_x_soff(&code[4], 4, 1, 1, 0);
    assert(run_named_check(code, 8,
        "ADD + LDP foldable to pre-indexed LDP") == 0);
    assert(run_named_check(code, 8,
        "ADD + LDP foldable to immediate-offset LDP") == 1);

    // LDP with Rt == Rt2: CONSTRAINED UNPREDICTABLE on its own; the
    // closer rejects it. Capstone 5 refuses to decode the encoding,
    // so the harness reports a decode error (-1) rather than 0
    // findings; Capstone 6 decodes it and the in-check guard rejects
    // the fold -- either way, no fold.
    add_x_imm(&code[0], 1, 1, 16);
    ldp_x_soff(&code[4], 3, 3, 1, 0);
    {
        int r = run_helper_check(code, 8);
        assert(r == -1 || r == 0);
    }

    // Store pair with a repeated source folds (the zero-fill shape).
    sub_x_imm(&code[0], 31, 31, 16);
    stp_x_soff(&code[4], 31, 31, 31, 0);
    assert(run_helper_check(code, 8) == 1);

    // Non-zero pair offset: no pre-index expression preserves both
    // the access address and the final base.
    add_x_imm(&code[0], 1, 1, 16);
    ldp_x_soff(&code[4], 3, 4, 1, 1);
    assert(run_helper_check(code, 8) == 0);

    // -- ADRP+ADD relocation pairs: the ADD's immediate is a linker
    //    field (R_AARCH64_ADD_ABS_LO12_NC), so no toolchain can move
    //    it into a pre-index slot; the pattern never opens. --

    // adrp x27, 1 ; add x27, x27, #0x60 ; ldp x3, x4, [x27]
    adrp_x(&code[0], 27, 1);
    add_x_imm(&code[4], 27, 27, 0x60);
    ldp_x_soff(&code[8], 3, 4, 27, 0);
    assert(run_helper_check(code, 12) == 0);

    // STP and single-STR closes are suppressed the same way.
    adrp_x(&code[0], 27, 1);
    add_x_imm(&code[4], 27, 27, 0x30);
    stp_x_soff(&code[8], 3, 4, 27, 0);
    assert(run_helper_check(code, 12) == 0);

    adrp_x(&code[0], 27, 1);
    add_x_imm(&code[4], 27, 27, 8);
    str_x_uimm(&code[8], 3, 27, 0);
    assert(run_helper_check(code, 12) == 0);

    // ADRP writing a DIFFERENT register does not protect the ADD.
    adrp_x(&code[0], 8, 1);
    add_x_imm(&code[4], 27, 27, 0x60);
    ldp_x_soff(&code[8], 3, 4, 27, 0);
    assert(run_helper_check(code, 12) == 1);

    // Strict adjacency: an intervening instruction ends the
    // protection.
    adrp_x(&code[0], 27, 1);
    movz_x(&code[4], 9, 5, 0);
    add_x_imm(&code[8], 27, 27, 0x60);
    ldp_x_soff(&code[12], 3, 4, 27, 0);
    assert(run_helper_check(code, 16) == 1);

    // SUB after ADRP still flags: relocation pairs only use ADD.
    adrp_x(&code[0], 27, 1);
    sub_x_imm(&code[4], 27, 27, 16);
    ldr_x_uimm0(&code[8], 3, 27);
    assert(run_helper_check(code, 12) == 1);

    // -- Sign-extending loads have pre-indexed forms as well. --
    char d[ARMLINT_FINDING_DETAIL_LEN];
    const char *pre_add = "ADD + LDR foldable to pre-indexed LDR";
    const char *pre_sub = "SUB + LDR foldable to pre-indexed LDR";
    const uint32_t add_ldrsw[] = {
        0x91001063u,    // add   x3, x3, #4
        0xB9800062u,    // ldrsw x2, [x3]
    };
    assert(run_wb_words(add_ldrsw, 2, pre_add, d) == 1);
    assert(strcmp(d, "-> ldrsw x2, [x3, #0x4]!") == 0);
    const uint32_t sub_ldrsb[] = {
        0xD1000463u,    // sub   x3, x3, #1
        0x39C00062u,    // ldrsb w2, [x3]
    };
    assert(run_wb_words(sub_ldrsb, 2, pre_sub, d) == 1);
    assert(strcmp(d, "-> ldrsb w2, [x3, #-0x1]!") == 0);
    const uint32_t add_ldrsh_w[] = {
        0x91000863u,    // add   x3, x3, #2
        0x79C00062u,    // ldrsh w2, [x3]
    };
    assert(run_wb_words(add_ldrsh_w, 2, pre_add, d) == 1);
    assert(strcmp(d, "-> ldrsh w2, [x3, #0x2]!") == 0);
    const uint32_t add_prfm[] = {
        0x91002063u,    // add  x3, x3, #8
        0xF9800060u,    // prfm pldl1keep, [x3]
    };
    assert(run_wb_words(add_prfm, 2, pre_add, d) == 0);
}

// Cross-validate classify_liveness (armlint's hand-rolled NZCV
// flag-liveness classifier) against Capstone's register-access model for
// a single 32-bit word. Capstone's implicit-NZCV model is unreliable in
// BOTH directions: it MISSES readers (BC.cond, MRS NZCV, CFINV/XAFLAG/
// AXFLAG, RMIF, SETF8/16) and writers (half-precision FCMP), and it
// OVER-reports the compare/test-and-branch instructions (CBZ/CBNZ/TBZ/
// TBNZ) as reading NZCV. It is thus only a partial oracle; using its read
// set one-directionally still yields two soundness properties robust to
// that noise:
//
//   A) If Capstone reports a read, classify must stop the scan without
//      declaring the flags dead: LIV_READ (a genuine reader) or
//      LIV_TERM_UNSAFE (a conditional branch Capstone over-reports, whose
//      taken target the scan does not follow). Never OVERWRITE or UNKNOWN
//      -- either would let a later overwrite prove the flags dead while
//      this instruction (or its branch target) still observes them.
//   B) If classify declares the flags dead here -- LIV_OVERWRITE or the
//      safe terminator LIV_TERM_SAFE -- Capstone must not report a read.
//
// Neither property consults Capstone's (unreliable) write set. Words
// Capstone cannot decode are skipped (they never reach the scan).
// Returns 1 if a property is violated (and prints the offender), else 0.
// The handle (and the insn cs_malloc'd from it) is a parameter so the
// sweep workers below can pass private ones: Capstone handles are not
// safe for concurrent use.
static int liveness_check_word(csh handle, cs_insn *insn, uint32_t word)
{
    const uint8_t *code = (const uint8_t *)&word;   // host is little-endian
    size_t size = sizeof(word);
    uint64_t addr = 0;
    if (!cs_disasm_iter(handle, &code, &size, &addr, insn)) {
        return 0;
    }
    bool reads = false, writes = false;
    cs_regs regs_read, regs_write;
    // Zeroed because cs_regs_access leaves both counts untouched when
    // it returns an error, and only the NZCV loops below sit inside the
    // CS_ERR_OK guard -- the register-side loop reads nread outside it.
    uint8_t nread = 0, nwrite = 0;
    if (cs_regs_access(handle, insn, regs_read, &nread,
                       regs_write, &nwrite) == CS_ERR_OK) {
        for (uint8_t i = 0; i < nread; i++) {
            if (regs_read[i] == ARM64_REG_NZCV) {
                reads = true;
            }
        }
        for (uint8_t i = 0; i < nwrite; i++) {
            if (regs_write[i] == ARM64_REG_NZCV) {
                writes = true;
            }
        }
    }
    liveness_t liv = classify_liveness(word);
    // A: a Capstone-reported read must stop the scan (LIV_READ, or
    //    LIV_TERM_UNSAFE for the over-reported CBZ/TBZ) -- never declare
    //    the flags dead.
    bool a_ok = !reads || liv == LIV_READ || liv == LIV_TERM_UNSAFE;
    // B: an armlint "flags dead here" (LIV_OVERWRITE or the safe
    //    terminator LIV_TERM_SAFE) must not be a Capstone-known reader.
    bool b_ok = !(liv == LIV_OVERWRITE || liv == LIV_TERM_SAFE) || !reads;
    bool bad = !a_ok || !b_ok;
    if (bad) {
        fprintf(stderr, "liveness cross-check failed: %08x  %s %s  "
                "capstone[read=%d write=%d] classify=%d\n",
                word, insn->mnemonic, insn->op_str,
                (int)reads, (int)writes, (int)liv);
    }

    // The register-side twin, over the same decode and the same
    // register lists. Only GPRs 0..30 are watched by any scan, and only
    // the registers this instruction actually names can matter, so the
    // per-word cost is a short loop rather than 31 classifications.
    //
    //   R) If Capstone reports a read of Rn, classify_reg_liveness must
    //      stop the scan: LIV_READ, or LIV_TERM_UNSAFE for a control
    //      transfer whose taken edge the scan does not follow. Neither
    //      LIV_OVERWRITE nor LIV_UNKNOWN is acceptable -- OVERWRITE
    //      proves the register dead at an instruction that reads it, and
    //      UNKNOWN walks the scan past the read so a LATER overwrite
    //      proves it dead instead. The second is the subtler half and
    //      the one that matches how real defects here present: an
    //      instruction Capstone reports no access for at all.
    //
    // Capstone's write set is deliberately not consulted, exactly as on
    // the NZCV side: it over-reports (5.x puts x16 in PACIA1716's
    // writes, 6 puts x1 in CAS's), and a missed kill is a false
    // negative rather than a wrong finding.
    // Four documented Capstone 5 over-reports, the register-side
    // analogue of the CBZ/TBZ noise above. In each the instruction's
    // DESTINATION shows up in the read set although the architecture
    // says it is written and not read, so armlint is the correct party
    // and the oracle is skipped for that one register rather than the
    // classifier being made conservative. The exhaustive sweep found
    // all four; between them they account for every violation left in
    // the 2^32 space once the real defect was fixed.
    //
    //   * The bitfield class. Capstone 5 marks the whole class R+W,
    //     which is right for BFM (BFI/BFXIL merge into Rd) and wrong
    //     for SBFM/UBFM and their shift and extend aliases, which
    //     fully overwrite it. BFM is deliberately NOT skipped -- it is
    //     a genuine read and keeps its teeth.
    //   * PACGA, which computes a fresh code into Rd from Rn and Rm and
    //     returns it with the low half zeroed.
    //   * SYSL, whose Xt receives the system instruction's result.
    //     5.x flags the operand RW, which lands Xt in the read set.
    //   * The 32-bit ADDS (immediate), `adds w1, w0, #1`: 5.x flags Wd
    //     read-only and leaves it out of the write set too (the X form
    //     and SUBS are right). classify_reg_liveness, built on those
    //     flags, inherits a missed kill; the word classifier decodes
    //     the overwrite, which is what the sweep found.
    //
    // All four are 5.x-only, so the exemption compiles away under 6
    // and the oracle runs there with no register-side indulgences:
    // 6 splits the bitfield operands and flags PACGA correctly since
    // Alpha10, and reports SYSL's Xt as the pure write it is since
    // upstream aa91e738 (through Alpha10 it was a flagged read), which
    // 6.0.0-Alpha11, the CI pin, includes; Alpha11 flags ADDS right as
    // well. A regression in any of the four now fails the sweep loudly
    // instead of being silently excused.
    // Scope: the SVE and SME vector spaces are excluded. armlint models
    // neither, and Capstone 5 -- the version it ships against -- cannot
    // decode most of them, so its driver skips those words as data and
    // flushes state. Capstone 6 does decode them, and under 6 this
    // property reports ~20M violations across the SME outer-product,
    // gather/scatter and ZA-tile families: real disagreements, but
    // about instructions no armlint check can currently reach. The
    // SCALAR members of those spaces are NOT excluded and are modelled
    // for real (SVE INCB/DECB and CLASTA/CLASTB read the GPR they
    // write, handled in insn_reg_access), because Capstone 5 does
    // decode those and they turn up in hand-written crypto. Widening
    // this to the vector space is v6-migration work; see TODO.md.
    if ((word & 0xFE000000u) == 0x04000000u          // SVE
            || (word & 0xFF000000u) == 0x25000000u   // SVE predicate
            || (word & 0xFE000000u) == 0xC0000000u   // SME data
            || (word & 0xFE000000u) == 0xE0000000u   // SME memory
            || (word & 0xBF204000u) == 0x19200000u) {// LSE128/FEAT_THE
        return bad ? 1 : 0;
    }

#if CS_API_MAJOR < 6
    unsigned rd = word & 0x1Fu;
    bool over_reports_dest =
        ((word & 0x1F800000u) == 0x13000000u
            && ((word >> 29) & 0x3u) != 1u)         // SBFM/UBFM, not BFM
        || (word & 0xFFE0FC00u) == 0x9AC03000u      // PACGA
        || (word & 0xFFF80000u) == 0xD5280000u      // SYSL
        || (word & 0xFF800000u) == 0x31000000u;     // ADDS Wd, #imm
#endif
    // Capstone 6 derives one implicit read from insn->alias_id: the RET
    // alias contributes x30. Through 6.0.0-Alpha10 map_set_alias_id
    // returned early WITHOUT clearing alias_id when the instruction is
    // not an alias, and this sweep decodes into a single reused cs_insn
    // -- so every non-alias following a `ret` inherited a phantom x30
    // read. That fired 2^24 times on PRFM (literal), the one opcode
    // chunk that is wholly decodable AND wholly non-alias, so nothing
    // inside it ever reset the field. Upstream cd4bb2a3 fixed it; the
    // CI pin, 6.0.0-Alpha11, includes the fix.
    //
    // The read set is usable as an oracle only while that holds, so
    // assert it rather than working around it. Excusing the phantom
    // would silently narrow the oracle -- x30 would stop being checked
    // on every non-alias -- and would keep a Capstone regression
    // looking like an armlint defect. A non-alias carrying ALIAS_RET is
    // the broken state exactly, so this cannot fire against a correct
    // Capstone, and against a broken one it names the cause at the
    // first word instead of after millions of phantom violations.
#if CS_API_MAJOR >= 6
    if (!insn->is_alias && insn->alias_id == AARCH64_INS_ALIAS_RET) {
        fprintf(stderr, "capstone regression: alias_id left at "
                "ALIAS_RET on non-alias %08x  %s %s -- it must be "
                "cleared per instruction (upstream cd4bb2a3)\n",
                word, insn->mnemonic, insn->op_str);
        assert(0);
    }
#endif
    for (uint8_t i = 0; i < nread; i++) {
        int reg = arm64_gpr_num(regs_read[i]);
        if (reg < 0) {
            continue;
        }
#if CS_API_MAJOR < 6
        if (over_reports_dest && reg == (int)rd) {
            continue;
        }
#endif
        liveness_t rl = classify_reg_liveness(insn, reg);
        if (rl != LIV_READ && rl != LIV_TERM_UNSAFE) {
            fprintf(stderr, "reg liveness cross-check failed: %08x  %s %s  "
                    "capstone reads x%d, classify_reg_liveness=%d\n",
                    word, insn->mnemonic, insn->op_str, reg, (int)rl);
            bad = true;
        }
        liveness_t wl = classify_word_reg_liveness(word, (unsigned)reg);
        if (wl != LIV_READ) {
            fprintf(stderr, "word reg liveness cross-check failed: %08x  "
                    "%s %s  capstone reads x%d, "
                    "classify_word_reg_liveness=%d\n",
                    word, insn->mnemonic, insn->op_str, reg, (int)wl);
            bad = true;
        }
    }
    // W) The word-level classifier's kills, held to Capstone's write
    //    set: unlike classify_reg_liveness, which takes Capstone's own
    //    operands, it has no other check that a register it calls
    //    overwritten is written at all. Only the Rd/Rt and Rt2 fields
    //    can carry one of its kills.
    unsigned fields[2] = { word & 0x1Fu, (word >> 10) & 0x1Fu };
    for (unsigned f = 0; f < 2; f++) {
        unsigned reg = fields[f];
        if (reg == 31u || (f == 1u && reg == fields[0])
                || classify_word_reg_liveness(word, reg) != LIV_OVERWRITE) {
            continue;
        }
#if CS_API_MAJOR < 6
        if (over_reports_dest && reg == rd) {
            continue;
        }
#endif
        bool written = false;
        for (uint8_t i = 0; i < nwrite; i++) {
            if (arm64_gpr_num(regs_write[i]) == (int)reg) {
                written = true;
            }
        }
        if (!written) {
            fprintf(stderr, "word reg liveness cross-check failed: %08x  "
                    "%s %s  classify_word_reg_liveness kills x%u, "
                    "capstone writes no such register\n",
                    word, insn->mnemonic, insn->op_str, reg);
            bad = true;
        }
    }
    return bad ? 1 : 0;
}

// Worker context for the exhaustive sweep. Each worker owns a private
// Capstone handle (handles carry mutable per-handle state -- the error
// slot at minimum -- and are not safe for concurrent use); everything
// else is shared and atomic.
typedef struct {
    csh handle;
    atomic_uint_fast64_t *next;     // chunk-claim cursor, in words
    atomic_uint_fast64_t *done;     // words completed across all workers
    atomic_ulong *violations;
} sweep_worker_t;

// One sweep worker: claim contiguous 2^24-word chunks from the shared
// cursor until it runs past the 2^32 space. Dynamic claiming keeps
// every core busy whatever the worker count or core asymmetry
// (performance vs efficiency cores); a chunk is 1/256 of the space, so
// the end-of-sweep straggler tail is short. The done-counter advances
// in whole chunks, so exactly one worker carries it across each 1/16
// boundary and prints that progress line -- with one worker the output
// is identical to the historical sequential sweep's.
static void *sweep_worker(void *arg)
{
    const uint64_t chunk = (uint64_t)1 << 24;
    const uint64_t step = (uint64_t)1 << 28;    // 16 progress lines
    sweep_worker_t *self = arg;
#ifdef __APPLE__
    // Apple's vfprintf consults localeconv_l() on every conversion, and
    // that takes an unfair lock in the locale object. With every worker
    // sharing the global locale, Capstone's per-operand snprintf turns
    // the lock into a process-wide convoy (measured 5x wall clock at 14
    // workers); a private per-worker locale keeps it uncontended.
    // glibc's printf has no such shared per-call lock.
    locale_t loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    assert(loc != (locale_t)0);
    uselocale(loc);
#endif
    cs_insn *insn = cs_malloc(self->handle);
    assert(insn != NULL);
    for (;;) {
        uint64_t begin = atomic_fetch_add(self->next, chunk);
        if (begin > 0xFFFFFFFFu) {
            break;
        }
        unsigned long bad = 0;
        for (uint64_t w = begin; w < begin + chunk; w++) {
            bad += (unsigned long)liveness_check_word(self->handle, insn,
                                                      (uint32_t)w);
        }
        if (bad > 0) {
            atomic_fetch_add(self->violations, bad);
        }
        uint64_t done = atomic_fetch_add(self->done, chunk) + chunk;
        if ((done - chunk) / step != done / step) {
            fprintf(stderr, "  liveness sweep %2.0f%%  (%lu violations)\n",
                    100.0 * (double)done / 4294967296.0,
                    atomic_load(self->violations));
        }
    }
    cs_free(insn, 1);
#ifdef __APPLE__
    uselocale(LC_GLOBAL_LOCALE);
    freelocale(loc);
#endif
    return NULL;
}

// Sweep worker-thread count: ARMLINT_LIVENESS_SWEEP_THREADS, default 1
// (unset or empty). CI passes the runner's core count. The variable is
// only ever set deliberately, so a malformed value fails loudly here
// rather than silently serializing a multi-minute job.
static unsigned long sweep_worker_count(void)
{
    const char *env = getenv("ARMLINT_LIVENESS_SWEEP_THREADS");
    if (env == NULL || *env == '\0') {
        return 1;
    }
    char *end = NULL;
    unsigned long n = strtoul(env, &end, 10);
    assert(end != env && *end == '\0');
    assert(n >= 1 && n <= 1024);
    return n;
}

// Verify classify_liveness against Capstone. The curated table below
// pins one representative of every NZCV family (readers, writers,
// terminators, and neutral instructions), including the blind spots
// Capstone under-models -- those assert their classification directly,
// since Capstone cannot corroborate them (this is the regression guard
// for the readers that must never be dropped, e.g. MRS NZCV / BC.cond).
// Setting ARMLINT_LIVENESS_SWEEP additionally sweeps the entire
// 2^32 encoding space (minutes) to catch any family neither the table nor
// the current masks anticipate; ARMLINT_LIVENESS_SWEEP_THREADS splits
// the sweep across that many worker threads (default 1 -- CI passes
// the runner's core count).
static void test_liveness_matches_capstone(void)
{
    static const struct { uint32_t word; liveness_t want; const char *name; }
    cases[] = {
        // Readers Capstone models (property A has teeth here):
        { 0x54000000u, LIV_READ, "b.eq" },
        { 0x9A820020u, LIV_READ, "csel" },
        { 0x9A820420u, LIV_READ, "csinc" },
        { 0xDA820020u, LIV_READ, "csinv" },
        { 0xDA820420u, LIV_READ, "csneg" },
        { 0xFA410000u, LIV_READ, "ccmp" },
        { 0xBA410800u, LIV_READ, "ccmn" },
        { 0x9A020020u, LIV_READ, "adc" },
        { 0xBA020020u, LIV_READ, "adcs" },
        { 0xDA020020u, LIV_READ, "sbc" },
        { 0xFA020020u, LIV_READ, "sbcs" },
        { 0x1E220C20u, LIV_READ, "fcsel" },
        { 0x1E210400u, LIV_READ, "fccmp" },
        { 0x1E210410u, LIV_READ, "fccmpe" },
        // Readers Capstone does NOT model -- armlint must still catch them
        // (this is the bug-#3 class: dropping them would be unsound):
        { 0x54000010u, LIV_READ, "bc.eq" },
        { 0xD53B4200u, LIV_READ, "mrs x,nzcv" },
        { 0xD500401Fu, LIV_READ, "cfinv" },
        { 0xD500403Fu, LIV_READ, "xaflag" },
        { 0xD500405Fu, LIV_READ, "axflag" },
        // CRm is architecturally unused by the flag ops and LLVM-derived
        // decoders (Capstone 6) accept any value, so nonzero CRm must
        // classify as the same read.
        { 0xD500413Fu, LIV_READ, "xaflag CRm!=0" },
        { 0xD500445Fu, LIV_READ, "axflag CRm!=0" },
        { 0xBA000400u, LIV_READ, "rmif" },
        { 0x3A00080Du, LIV_READ, "setf8" },
        { 0x3A00480Du, LIV_READ, "setf16" },
        // Pure NZCV writers:
        { 0xAB020020u, LIV_OVERWRITE, "adds" },
        { 0xF1000420u, LIV_OVERWRITE, "subs" },
        { 0xF2400020u, LIV_OVERWRITE, "ands" },
        { 0xEA220020u, LIV_OVERWRITE, "bics" },
        { 0xEB01001Fu, LIV_OVERWRITE, "cmp" },
        { 0xAB01001Fu, LIV_OVERWRITE, "cmn" },
        { 0xEA01001Fu, LIV_OVERWRITE, "tst" },
        { 0x1E212000u, LIV_OVERWRITE, "fcmp" },
        { 0x1E212010u, LIV_OVERWRITE, "fcmpe" },
        // FJCVTZS (FEAT_JSCVT) writes NZCV: Z for an exact conversion,
        // all four clear otherwise. Capstone 5 models no flag write for
        // it, so only the direct assertion has teeth.
        { 0x1E7E0000u, LIV_OVERWRITE, "fjcvtzs" },
        // The other flag writers Capstone 5 models no write for: the
        // MTE pointer difference and the SVE predicate producers.
        { 0xBAC30041u, LIV_OVERWRITE, "subps" },
        { 0x2483B041u, LIV_OVERWRITE, "cmpeq (sve)" },
        { 0x25A30C41u, LIV_OVERWRITE, "whilelo (sve)" },
        { 0x2550C020u, LIV_OVERWRITE, "ptest" },
        { 0x25424041u, LIV_OVERWRITE, "ands (sve predicate)" },
        { 0x25024041u, LIV_UNKNOWN, "and (sve predicate)" },
        // FEAT_MOPS memcpy/memset triples pass algorithm state through
        // the flags: the prologue overwrites NZCV, the main/epilogue
        // stages read it back. Capstone 5 decodes the well-formed forms
        // but models no NZCV access for them, so only the direct
        // classification assertion has teeth there; Capstone 6 reports
        // the flag access and corroborates.
        { 0x19400422u, LIV_READ, "cpyfm" },
        { 0x19800422u, LIV_READ, "cpyfe" },
        { 0x1D400422u, LIV_READ, "cpym" },
        { 0x19C04422u, LIV_READ, "setm" },
        { 0x19C08422u, LIV_READ, "sete" },
        { 0x1DC04422u, LIV_READ, "setgm" },
        { 0x19000422u, LIV_OVERWRITE, "cpyfp" },
        { 0x1D000422u, LIV_OVERWRITE, "cpyp" },
        { 0x19C00422u, LIV_OVERWRITE, "setp" },
        { 0x1DC00422u, LIV_OVERWRITE, "setgp" },
        { 0x19DF0422u, LIV_OVERWRITE, "setp xzr-source" },
        // Overlapped registers are CONSTRAINED UNPREDICTABLE: a
        // prologue that may be UNDEFINED or a NOP must not prove the
        // flags dead, while a main stage that may still execute must
        // keep counting as a read.
        { 0x19000420u, LIV_UNKNOWN, "cpyfp d==s (CU)" },
        { 0x19400420u, LIV_READ, "cpyfm d==s (CU)" },
        // Neutral (no NZCV effect):
        { 0xAA0103E0u, LIV_UNKNOWN, "mov" },
        { 0x8B020020u, LIV_UNKNOWN, "add" },
        { 0xF9400020u, LIV_UNKNOWN, "ldr" },
        { 0xD503201Fu, LIV_UNKNOWN, "nop" },
        // MSR NZCV,Xt overwrites the flags but armlint does not yet model
        // it as an overwrite -- a conservative false negative, not a bug.
        { 0xD51B4200u, LIV_UNKNOWN, "msr nzcv,x" },
        // Conditional branches -- unsafe terminators (their taken edge is
        // not followed). Capstone over-reports these as NZCV reads, which
        // property A tolerates because LIV_TERM_UNSAFE also stops the scan.
        { 0x34000000u, LIV_TERM_UNSAFE, "cbz" },
        { 0x35000000u, LIV_TERM_UNSAFE, "cbnz" },
        { 0x36000000u, LIV_TERM_UNSAFE, "tbz" },
        { 0x37000000u, LIV_TERM_UNSAFE, "tbnz" },
        { 0x14000000u, LIV_TERM_UNSAFE, "b" },
        // Safe terminators -- prior NZCV is unobservable past them.
        { 0x94000000u, LIV_TERM_SAFE, "bl" },
        { 0xD65F03C0u, LIV_TERM_SAFE, "ret" },
    };

    cs_insn *insn = cs_malloc(g_handle);
    assert(insn != NULL);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (classify_liveness(cases[i].word) != cases[i].want) {
            fprintf(stderr, "classify_liveness(%08x) [%s] = %d, want %d\n",
                    cases[i].word, cases[i].name,
                    (int)classify_liveness(cases[i].word), (int)cases[i].want);
            assert(0);
        }
        assert(liveness_check_word(g_handle, insn, cases[i].word) == 0);
    }

    if (getenv("ARMLINT_LIVENESS_SWEEP") != NULL) {
        unsigned long nworkers = sweep_worker_count();
        atomic_uint_fast64_t next = 0;
        atomic_uint_fast64_t done = 0;
        atomic_ulong violations = 0;
        sweep_worker_t *workers = calloc(nworkers, sizeof(*workers));
        pthread_t *threads = calloc(nworkers, sizeof(*threads));
        assert(workers != NULL && threads != NULL);
        for (unsigned long t = 0; t < nworkers; t++) {
            workers[t] = (sweep_worker_t){ .next = &next, .done = &done,
                                           .violations = &violations };
            // Mirror g_handle's configuration; all handles are opened
            // before any worker starts, so cs_open never runs
            // concurrently with decoding.
            assert(cs_open(CS_ARCH_ARM64, CS_MODE_ARM,
                           &workers[t].handle) == CS_ERR_OK);
            assert(cs_option(workers[t].handle, CS_OPT_DETAIL,
                             CS_OPT_ON) == CS_ERR_OK);
        }
        for (unsigned long t = 0; t < nworkers; t++) {
            assert(pthread_create(&threads[t], NULL, sweep_worker,
                                  &workers[t]) == 0);
        }
        for (unsigned long t = 0; t < nworkers; t++) {
            assert(pthread_join(threads[t], NULL) == 0);
            assert(cs_close(&workers[t].handle) == CS_ERR_OK);
        }
        // Every chunk was claimed and completed exactly once.
        assert(atomic_load(&done) == 4294967296ull);
        assert(atomic_load(&violations) == 0);
        free(threads);
        free(workers);
    }

    cs_free(insn, 1);
}

// The register-side twin of test_liveness_matches_capstone. The
// curated table pins one representative of every way an instruction can
// affect a watched GPR, and leads with the three places Capstone 5's
// operand access flags are wrong -- each of which shipped as a
// false-positive class before the sweep beside this test existed.
//
// Every case is asserted twice: directly, against the classification
// armlint must produce, and through liveness_check_word, which re-derives
// the answer from Capstone's own register lists. The first has teeth
// where Capstone is the broken party; the second is what the exhaustive
// sweep generalizes to the whole encoding space.
static void test_reg_liveness_matches_capstone(void)
{
    static const struct {
        uint32_t word; int reg; liveness_t want; const char *name;
    } cases[] = {
        // Capstone 5 marks the first operand of a compare CS_AC_WRITE:
        // it drops the XZR destination and slot 0 gets the write flag by
        // convention. Believing it deletes a producer the compare reads.
        { 0xF100051Fu, 8, LIV_READ, "cmp x8, #1" },
        { 0xEB09011Fu, 8, LIV_READ, "cmp x8, x9" },
        { 0xEB09011Fu, 9, LIV_READ, "cmp x8, x9 (Rm)" },
        { 0xEA09011Fu, 8, LIV_READ, "tst x8, x9" },
        { 0xB100051Fu, 8, LIV_READ, "cmn x8, #1" },
        // ... but an S-variant with a real destination still kills.
        { 0xF1000440u, 0, LIV_OVERWRITE, "subs x0, x2, #1" },
        // Pointer authentication transforms Rd in place. Capstone marks
        // the operand R+W correctly; insn_reads_gpr_dest is what would
        // otherwise discard the read.
        { 0xDAC10020u, 0, LIV_READ, "pacia x0, x1" },
        { 0xDAC147F1u, 17, LIV_READ, "xpacd x17" },
        { 0xDAC11E30u, 16, LIV_READ, "autdb x16, x17" },
        // PACGA is the control: 2-source group, Rd genuinely written.
        { 0x9AC23020u, 0, LIV_OVERWRITE, "pacga x0, x1, x2" },
        // ... but its Rm is flagless under Capstone 5 and genuinely
        // read; insn_reg_access recovers it from the encoding.
        { 0x9AC23020u, 2, LIV_READ, "pacga x0, x1, x2 (Rm)" },
        // PACIA1716 transforms x17 using x16; Capstone 5 lists x16 in
        // the implicit WRITES, where it is only ever read.
        { 0xD503211Fu, 16, LIV_READ, "pacia1716 (x16)" },
        { 0xD503211Fu, 17, LIV_READ, "pacia1716 (x17)" },
        // A SIMD register post-index: Rm is the increment, read only.
        // Capstone 5 marks it R+W on the single-structure forms.
        { 0x0D800020u, 0, LIV_READ, "st1 {v0.b}[0], [x1], x0" },
        { 0x4C807020u, 0, LIV_READ, "st1 {v0.16b}, [x1], x0" },
        { 0x0D9F0020u, 31, LIV_UNKNOWN, "st1 ... , [x1], #1 (no Rm)" },
        // Atomics: Capstone 5 reports no access flags at all, so
        // insn_reg_access recovers the registers from the encoding.
        { 0xF8200022u, 0, LIV_READ, "ldadd x0, x2, [x1]" },
        { 0xC8A07C22u, 0, LIV_READ, "cas x0, x2, [x1]" },
        // FEAT_LRCPC2 store-releases: Capstone 5 leaves the stored Rt
        // flagless too. The LDAPUR load half carries real flags and
        // stays a kill.
        { 0xD9008020u, 0, LIV_READ, "stlur x0, [x1, #8]" },
        { 0x1900802Au, 10, LIV_READ, "stlurb w10, [x1, #8]" },
        { 0xD9408020u, 0, LIV_OVERWRITE, "ldapur x0, [x1, #8]" },
        // Genuine read-modify-writes armlint has always known about.
        { 0xF2800028u, 8, LIV_READ, "movk x8, #1" },
        { 0xB37F0528u, 8, LIV_READ, "bfi x8, x9, #1, #2" },
        // Plain kills and plain reads.
        { 0xAA0103E0u, 0, LIV_OVERWRITE, "mov x0, x1" },
        { 0xAA0103E0u, 1, LIV_READ, "mov x0, x1 (source)" },
        { 0xD2800021u, 1, LIV_OVERWRITE, "movz x1, #1" },
        { 0xD37DF189u, 9, LIV_OVERWRITE, "lsl x9, x12, #3" },
        { 0xF9400020u, 0, LIV_OVERWRITE, "ldr x0, [x1]" },
        { 0xF9400020u, 1, LIV_READ, "ldr x0, [x1] (base)" },
        { 0xF9000020u, 0, LIV_READ, "str x0, [x1]" },
        // Terminators stop the scan whatever the register.
        { 0xD65F03C0u, 30, LIV_TERM_UNSAFE, "ret" },
        { 0x14000000u, 0, LIV_TERM_UNSAFE, "b" },
        { 0x34000000u, 0, LIV_TERM_UNSAFE, "cbz x0" },
        // Untouched registers keep the scan going.
        { 0xD503201Fu, 5, LIV_UNKNOWN, "nop" },
        { 0xAA0103E0u, 7, LIV_UNKNOWN, "mov x0, x1 (unrelated)" },
    };

    cs_insn *insn = cs_malloc(g_handle);
    assert(insn != NULL);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const uint8_t *code = (const uint8_t *)&cases[i].word;
        size_t size = sizeof(cases[i].word);
        uint64_t addr = 0;
        cs_insn *one = insn;
        if (!cs_disasm_iter(g_handle, &code, &size, &addr, one)) {
            fprintf(stderr, "reg liveness case %s (%08x) does not decode\n",
                    cases[i].name, cases[i].word);
            assert(0);
        }
        liveness_t got = classify_reg_liveness(one, cases[i].reg);
        if (got != cases[i].want) {
            fprintf(stderr, "classify_reg_liveness(%08x [%s], x%d) = %d, "
                    "want %d\n", cases[i].word, cases[i].name,
                    cases[i].reg, (int)got, (int)cases[i].want);
            assert(0);
        }
        assert(liveness_check_word(g_handle, insn, cases[i].word) == 0);
    }

    cs_free(insn, 1);
}

// classify_word_reg_liveness, the undecoded twin the branch-target
// scans use. Each case is asserted directly and through
// liveness_check_word, which holds the word classifier to Capstone's
// read and write sets; the exhaustive sweep generalizes the second.
static void test_word_reg_liveness_matches_capstone(void)
{
    static const struct {
        uint32_t word; unsigned reg; liveness_t want; const char *name;
    } cases[] = {
        // Loads kill their destinations, pairs both, and read their
        // bases and indices, written-back bases included.
        { 0xF9400788u, 8, LIV_OVERWRITE, "ldr x8, [x28, #8]" },
        { 0xF9400788u, 28, LIV_READ, "ldr x8, [x28, #8] (base)" },
        { 0xF9400108u, 8, LIV_READ, "ldr x8, [x8]" },
        { 0xA9402428u, 9, LIV_OVERWRITE, "ldp x8, x9, [x1] (Rt2)" },
        { 0xF8408428u, 1, LIV_READ, "ldr x8, [x1], #8 (base)" },
        { 0xB8687820u, 8, LIV_READ, "ldr w0, [x1, x8, lsl #2] (index)" },
        { 0xB9800028u, 8, LIV_OVERWRITE, "ldrsw x8, [x1]" },
        { 0x385FF028u, 8, LIV_OVERWRITE, "ldurb w8, [x1, #-1]" },
        // Literal loads read no GPR: PC-relative.
        { 0x58000008u, 8, LIV_OVERWRITE, "ldr x8, #0" },
        { 0x18000008u, 8, LIV_OVERWRITE, "ldr w8, #0" },
        { 0x98000008u, 8, LIV_OVERWRITE, "ldrsw x8, #0" },
        { 0x58000008u, 9, LIV_UNKNOWN, "ldr x8, #0 (other)" },
        // Stores read what they store.
        { 0xF9000028u, 8, LIV_READ, "str x8, [x1]" },
        { 0xA9BF27E8u, 9, LIV_READ, "stp x8, x9, [sp, #-16]! (Rt2)" },
        // The Rt field of a prefetch or a SIMD&FP transfer names no GPR.
        { 0xF9800020u, 0, LIV_UNKNOWN, "prfm pldl1keep, [x1]" },
        { 0x3DC00020u, 0, LIV_UNKNOWN, "ldr q0, [x1]" },
        { 0x3DC00020u, 1, LIV_READ, "ldr q0, [x1] (base)" },
        { 0x6D400440u, 1, LIV_UNKNOWN, "ldp d0, d1, [x2]" },
        { 0xD8000000u, 0, LIV_UNKNOWN, "prfm pldl1keep, #0" },
        { 0x5C000000u, 0, LIV_UNKNOWN, "ldr d0, #0" },
        // Data processing, as value numbering decodes it.
        { 0xF2800028u, 8, LIV_READ, "movk x8, #1" },
        { 0x91000528u, 8, LIV_OVERWRITE, "add x8, x9, #1" },
        { 0x9B0A2D28u, 11, LIV_READ, "madd x8, x9, x10, x11 (Ra)" },
        { 0xD503201Fu, 8, LIV_UNKNOWN, "nop" },
        // Unmodelled ends the scan, a write among them.
        { 0x14000000u, 8, LIV_READ, "b ." },
        { 0xC8DFFC28u, 8, LIV_READ, "ldar x8, [x1]" },
        { 0xF8200028u, 8, LIV_READ, "ldadd x0, x8, [x1]" },
    };

    cs_insn *insn = cs_malloc(g_handle);
    assert(insn != NULL);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        liveness_t got = classify_word_reg_liveness(cases[i].word,
                                                    cases[i].reg);
        if (got != cases[i].want) {
            fprintf(stderr, "classify_word_reg_liveness(%08x [%s], x%u) = "
                    "%d, want %d\n", cases[i].word, cases[i].name,
                    cases[i].reg, (int)got, (int)cases[i].want);
            assert(0);
        }
        assert(liveness_check_word(g_handle, insn, cases[i].word) == 0);
    }

    cs_free(insn, 1);
}

// FEAT_MOPS interaction with the NZCV dead-flag scan, end to end: a
// main stage consumes the flags its prologue wrote, so it must stop
// the scan like any reader, while a well-formed prologue rewrites all
// of NZCV and proves earlier flags dead like any overwrite. Both
// Capstone 5 and 6 decode the well-formed MOPS forms (only the NZCV
// access metadata differs between them), and classify_liveness works
// on the raw word regardless, so the expectations here are
// version-independent.
static void test_mops_flag_liveness(void)
{
    uint8_t code[16];

    // cmp x1, #0 ; cset x0, lt ; cpyfm [x2]!, [x0]!, x1! ; cmp x9, #0
    // -- the main stage reads NZCV, so no fold.
    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 11);
    write_le32(&code[8], 0x19400422u);
    cmp_x_imm(&code[12], 9, 0);
    assert(run_helper_check(code, 16) == 0);

    // cmp x1, #0 ; cset x0, lt ; setp [x2]!, x1!, x0 -- the prologue
    // overwrites NZCV, proving the compare's flags dead.
    cmp_x_imm(&code[0], 1, 0);
    cset_(&code[4], 1, 0, 11);
    write_le32(&code[8], 0x19C00422u);
    assert(run_helper_check(code, 12) == 1);
}

// The central emission gate (armlint_finding_has_side_entry): a
// finding whose window contains a direct-branch target after its
// first instruction is dropped by every registry consumer, covering
// the checks that have no close-side gate of their own. Exercised on
// three shapes: the deferred MOV #0 + use (the shared-return idiom --
// other predecessors reach the use with a live register), adjacent-LDR
// coalescing (the second load is a loop entry), and the post-indexed
// fold (the self-update is the loop-continue target). A branch onto
// the window's FIRST instruction runs the whole pattern and must not
// suppress; the bufferless harness has no map and keeps the old
// behavior.
static void test_central_side_entry_gate(void)
{
    uint8_t code[16];

    // mov x3, #0 ; mov x0, x3 (the use) ; mov x3, #1 (kill: the
    // deferred fold emits here) ; cbz w0 back onto the use.
    movz_x(&code[0], 3, 0, 0);
    mov_x(&code[4], 0, 3);
    movz_x(&code[8], 3, 1, 0);
    cbz_w(&code[12], 0, -8);
    assert(run_buffer_check(code, 16) == 0);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_check(code, 16) == 1););
    // Branch onto the MOV #0 itself: still flagged. (The CBZ is then
    // always taken -- the loop sets w0 to zero each time round -- and
    // check_branch_decided says so.)
    cbz_w(&code[12], 0, -12);
    DECIDED_BRANCHES_UNCOUNTED(assert(run_buffer_check(code, 16) == 1););

    // ldr x1, [x9] ; ldr x2, [x9, #8] ; cbz w0 onto the second load.
    ldr_x_uimm0(&code[0], 1, 9);
    ldr_x_uimm_with(&code[4], 2, 9, 1);
    cbz_w(&code[8], 0, -4);
    assert(run_buffer_check(code, 12) == 0);
    assert(run_check(code, 12) == 1);
    // Branch onto the first load: still flagged.
    cbz_w(&code[8], 0, -8);
    assert(run_buffer_check(code, 12) == 1);

    // ldr x1, [x9] ; add x9, x9, #8 ; cbz w0 onto the self-update.
    ldr_x_uimm0(&code[0], 1, 9);
    add_x_imm(&code[4], 9, 9, 8);
    cbz_w(&code[8], 0, -4);
    assert(run_buffer_check(code, 12) == 0);
    assert(run_check(code, 12) == 1);
    // Branch onto the load: still flagged.
    cbz_w(&code[8], 0, -8);
    assert(run_buffer_check(code, 12) == 1);
}

// A direct branch landing on the memory op of a would-be fold marks a
// side entry: paths through the branch skip the ADD, so neither the
// unsigned-offset nor the pre-indexed rewrite is sound. The gate keys
// off the branch-target map that armlint_state_set_buffer builds, so
// it needs the buffer-aware harness; the plain harness has no map and
// keeps the old behavior. A branch onto the ADD itself is harmless --
// that entry runs the whole pair -- and must not suppress the fold.
static void test_branch_target_side_entry(void)
{
    uint8_t code[12];

    // Unsigned-offset shape: add x3, x1, #16 ; ldr x3, [x3] with a
    // conditional branch back onto the LDR (the list-walk re-entry).
    add_x_imm(&code[0], 3, 1, 16);
    ldr_x_uimm0(&code[4], 3, 3);
    b_cond(&code[8], 1 /* NE */, -4);
    assert(run_buffer_check(code, 12) == 0);
    // No buffer -> no branch-target map -> flagged as before.
    assert(run_check(code, 12) == 1);

    // Branch onto the ADD instead: still flagged.
    b_cond(&code[8], 1 /* NE */, -8);
    assert(run_buffer_check(code, 12) == 1);

    // Pre-indexed shape: add x3, x3, #1 ; ldrb w8, [x3] with the
    // rotated-loop back edge onto the LDRB. (The deferred
    // unsigned-offset fold is discarded either way: the branch ends
    // its liveness scan.)
    add_x_imm(&code[0], 3, 3, 1);
    ldrb_w_uimm0(&code[4], 8, 3);
    b_cond(&code[8], 0 /* EQ */, -4);
    assert(run_buffer_check(code, 12) == 0);
    assert(run_check(code, 12) == 1);

    // Branch onto the ADD instead: still flagged.
    b_cond(&code[8], 0 /* EQ */, -8);
    assert(run_buffer_check(code, 12) == 1);
}

static void test_census(void)
{
    armlint_census *census = armlint_census_create();
    assert(census != NULL);

    uint8_t code[7 * 4];
    add_w(&code[0], 0, 0, 1);          // add w0, w0, w1 (Armv8.0 baseline)
    write_le32(&code[4], 0xB8210002);  // ldadd w1, w2, [x0] (LSE, 8.1)
    write_le32(&code[8], 0x4E829420);  // sdot v0.4s, v1.16b, v2.16b (8.4)
    write_le32(&code[12], 0xD503233F); // paciasp (hint space)
    write_le32(&code[16], 0xD503245F); // bti c (hint space)
    write_le32(&code[20], 0x4E284820); // aese v0.16b, v1.16b (optional)
    write_le32(&code[24], 0xFFFFFFFF); // permanently undefined
    armlint_census_scan(census, g_handle, code, sizeof(code), 0x1000,
        0, NULL, 0);

    assert(armlint_census_instructions(census) == 6);
    assert(armlint_census_skipped(census) == 1);
    assert(armlint_census_feature_count(census, "LSE") == 1);
    assert(armlint_census_feature_count(census, "DotProd") == 1);
    assert(armlint_census_feature_count(census, "AES+PMULL") == 1);
    assert(armlint_census_feature_count(census, "BTI") == 1);
    assert(armlint_census_feature_count(census, "PAC") == 1);
    // The hint-space PACIASP must not leak into the real Armv8.3 PAuth
    // tally, and neither hint may raise the mandatory-from ladder past
    // DotProd's 8.4.
    assert(armlint_census_feature_count(census, "PAuth") == 0);
    assert(armlint_census_highest_mandatory(census) == 84);

    // Tallies accumulate across scans, as the driver's section loop
    // relies on.
    write_le32(&code[0], 0xB8210002);
    armlint_census_scan(census, g_handle, code, 4, 0x2000, 0, NULL, 0);
    assert(armlint_census_instructions(census) == 7);
    assert(armlint_census_feature_count(census, "LSE") == 2);

    armlint_census_destroy(census);

    // An outline-atomics helper: adrp x16, <have_lse> ; ldrb w16,
    // [x16] ; cbz w16, <LL/SC> ; ldadd w1, w2, [x0] ; ret. Its LSE is
    // tallied apart and raises nothing; the same words testing another
    // register than the ADRP formed (ldrb w17 ; cbz w17) are not the
    // dispatch, and count as plain LSE.
    static const uint32_t helper[] = {
        0x90000010u, 0x39400210u, 0x34000050u, 0xB8210002u, 0xD65F03C0u,
        0x90000010u, 0x39400211u, 0x34000051u, 0xB8210002u, 0xD65F03C0u,
    };
    uint8_t hcode[sizeof(helper)];
    for (size_t i = 0; i < sizeof(helper) / sizeof(helper[0]); i++) {
        write_le32(&hcode[i * 4], helper[i]);
    }
    census = armlint_census_create();
    assert(census != NULL);
    armlint_census_scan(census, g_handle, hcode, 20, 0x1000, 0, NULL, 0);
    assert(armlint_census_lse_dispatched(census) == 1);
    assert(armlint_census_feature_count(census, "LSE") == 0);
    assert(armlint_census_highest_mandatory(census) == 80);
    armlint_census_scan(census, g_handle, hcode + 20, 20, 0x2000, 0, NULL, 0);
    assert(armlint_census_lse_dispatched(census) == 1);
    assert(armlint_census_feature_count(census, "LSE") == 1);
    assert(armlint_census_highest_mandatory(census) == 81);
    armlint_census_destroy(census);
    assert(armlint_census_lse_dispatched(NULL) == 0);

    // Go's inline test: adrp x27 ; ldrb w2, [x27, #0x10] ; tbz w2, #0,
    // .Lllsc ; mov x2, #-1 ; ldaddal w2, w3, [x1] ; ret, and at .Lllsc
    // the LL/SC loop. Its LSE is dispatched; with the branch aimed at
    // the RET instead (no exclusive load), or testing another register
    // than the LDRB loaded, it is plain LSE.
    static const uint32_t go[] = {
        0x9000001Bu, 0x39404362u, 0x36000082u, 0x92800002u, 0xB8E20023u,
        0xD65F03C0u, 0x92800002u, 0x885FFC23u, 0x0B020063u, 0x881BFC23u,
        0x35FFFFBBu, 0xD65F03C0u,
    };
    uint8_t gcode[sizeof(go)];
    for (size_t i = 0; i < sizeof(go) / sizeof(go[0]); i++) {
        write_le32(&gcode[i * 4], go[i]);
    }
    census = armlint_census_create();
    assert(census != NULL);
    armlint_census_scan(census, g_handle, gcode, sizeof(gcode), 0x1000, 0,
                        NULL, 0);
    assert(armlint_census_lse_dispatched(census) == 1);
    assert(armlint_census_feature_count(census, "LSE") == 0);
    assert(armlint_census_highest_mandatory(census) == 80);
    write_le32(&gcode[8], 0x36000062u);     // tbz w2, #0, <the RET>
    armlint_census_scan(census, g_handle, gcode, sizeof(gcode), 0x1000, 0,
                        NULL, 0);
    assert(armlint_census_lse_dispatched(census) == 1);
    assert(armlint_census_feature_count(census, "LSE") == 1);
    write_le32(&gcode[8], 0x36000083u);     // tbz w3, #0, .Lllsc
    armlint_census_scan(census, g_handle, gcode, sizeof(gcode), 0x1000, 0,
                        NULL, 0);
    assert(armlint_census_feature_count(census, "LSE") == 2);
    armlint_census_destroy(census);

    // NULL is accepted everywhere.
    armlint_census_scan(NULL, g_handle, code, 4, 0, 0, NULL, 0);
    assert(armlint_census_instructions(NULL) == 0);
    assert(armlint_census_skipped(NULL) == 0);
    assert(armlint_census_feature_count(NULL, "LSE") == 0);
    assert(armlint_census_highest_mandatory(NULL) == 80);
    armlint_census_destroy(NULL);
}

// Per-function pac-ret coverage: boundaries delimit functions, and a
// function counts as signed when any word in its span is
// PACIASP/PACIBSP or the register-form PACIA/PACIB x30, sp.
static void test_census_coverage(void)
{
    uint8_t code[36];
    // _a: paciasp ; nop ; ret          -- signed
    // _b: nop ; ret                    -- leaf, unsigned
    // (fn start, no name): pacib x30, sp ; ret  -- signed
    // _d: ret                          -- unsigned
    paciasp_(&code[0]);
    nop_insn(&code[4]);
    ret_(&code[8]);
    nop_insn(&code[12]);
    ret_(&code[16]);
    write_le32(&code[20], 0xDAC107FEu);     // pacib x30, sp
    ret_(&code[24]);
    ret_(&code[28]);
    const armlint_symbol syms[] = {
        { 0x1000, "_a" },
        { 0x100c, "_b" },
        { 0x1014, NULL },
        { 0x101c, "_d" },
    };

    armlint_census *census = armlint_census_create();
    assert(census != NULL);
    armlint_census_scan(census, g_handle, code, 32, 0x1000, 0, syms, 4);
    assert(armlint_census_functions(census) == 4);
    assert(armlint_census_functions_signed(census) == 2);

    // A boundary-less scan accumulates instructions but no functions.
    armlint_census_scan(census, g_handle, code, 32, 0x1000, 0, NULL, 0);
    assert(armlint_census_functions(census) == 4);
    assert(armlint_census_functions_signed(census) == 2);

    // Boundaries outside the scanned range contribute nothing; one
    // inside opens a function that runs to the range's end (0x2008
    // falls before the scan, 0x2020 after it).
    const armlint_symbol outside[] = {
        { 0x2008, "_before" },
        { 0x2010, "_in" },
        { 0x2020, "_after" },
    };
    paciasp_(&code[0]);
    ret_(&code[4]);
    armlint_census_scan(census, g_handle, code, 8, 0x2010, 0, outside, 3);
    assert(armlint_census_functions(census) == 5);
    assert(armlint_census_functions_signed(census) == 3);

    // NULL census is accepted, and the accessors are NULL-safe.
    armlint_census_scan(NULL, g_handle, code, 8, 0x2010, 0, outside, 3);
    assert(armlint_census_functions(NULL) == 0);
    assert(armlint_census_functions_signed(NULL) == 0);

    armlint_census_destroy(census);
}

// The rest of the per-function fingerprint: frame records, calls, the
// stack protector's failure calls with the test that guards each, and
// shadow-call-stack pushes.
static void test_census_hardening(void)
{
    enum { BASE = 0x1000, FAIL = 0x9000 };
    uint8_t code[24 * 4];
    size_t n = 0;
#define W(op) write_le32(&code[4 * n++], (op))
#define AT() (BASE + 4 * (int32_t)n)
    // _a: GCC's set-up and test, its B.NE reaching the failure call
    // through a spill.
    W(0xD503233Fu);             // 0x1000 paciasp
    W(0xA9BF7BFDu);             //        stp x29, x30, [sp, #-16]!
    W(0x910003FDu);             //        mov x29, sp
    W(0xEB020021u);             //        subs x1, x1, x2
    W(0xD2800002u);             //        mov x2, #0
    b_cond(&code[4 * n], 1, 16); n++;   // b.ne .Lfail
    W(0xA8C17BFDu);             //        ldp x29, x30, [sp], #16
    W(0xD50323BFu);             //        autiasp
    ret_(&code[4 * n]); n++;
    W(0xF90007F3u);             // .Lfail: str x19, [sp, #8]
    bl_(&code[4 * n], FAIL - AT()); n++;
    // _b @0x102c: a shadow-stack push, and clang's test, with a B.EQ
    // over the failure call.
    W(0xF800865Eu);             // 0x102c str x30, [x18], #8
    W(0xEB09011Fu);             //        cmp x8, x9
    b_cond(&code[4 * n], 0, 8); n++;    // b.eq .Lok
    bl_(&code[4 * n], FAIL - AT()); n++;
    ret_(&code[4 * n]); n++;    // .Lok
    // _c @0x1040: a leaf, no frame record.
    ret_(&code[4 * n]); n++;
    // _d @0x1044: Go's frame record, and an ordinary call.
    W(0xA9BF7BFDu);             // 0x1044 stp x29, x30, [sp, #-16]!
    W(0xD10023FDu);             //        sub x29, sp, #8
    bl_(&code[4 * n], 0x2000 - AT()); n++;
    ret_(&code[4 * n]); n++;
    // _e @0x1054: an object's call, which its relocation binds.
    W(0x94000000u);             // 0x1054 bl . (a relocation site)
    ret_(&code[4 * n]); n++;
    nop_insn(&code[4 * n]); n++;
#undef W
#undef AT
    assert(n * 4 == sizeof(code));
    const armlint_symbol syms[] = {
        { 0x1000, "_a", 0 }, { 0x102c, "_b", 0 }, { 0x1040, "_c", 0 },
        { 0x1044, "_d", 0 }, { 0x1054, "_e", 0 },
    };
    const uint64_t targets[] = { FAIL };
    const uint64_t sites[] = { 0x1054 };

    armlint_census *census = armlint_census_create();
    assert(census != NULL);
    armlint_census_stack_chk(census, targets, 1, sites, 1);
    armlint_census_scan(census, g_handle, code, sizeof(code), BASE, 0,
                        syms, 5);
    armlint_census_hardening h;
    armlint_census_hardening_get(census, &h);
    assert(armlint_census_functions(census) == 5);
    assert(armlint_census_functions_signed(census) == 1);
    assert(h.frame == 2);               // _a's MOV, _d's SUB
    assert(h.calling == 4);             // all but the leaf _c
    assert(h.calling_frame == 2);
    assert(h.canary == 3);              // _a and _b by target, _e by site
    assert(h.canary_gcc == 1);
    assert(h.canary_clang == 1);        // _e has no test before it
    assert(h.shadow_stack == 1);
    armlint_census_destroy(census);

    // Unnamed, the routine is never called, and the target alone (no
    // site) does not reach the object's placeholder call.
    census = armlint_census_create();
    assert(census != NULL);
    armlint_census_scan(census, g_handle, code, sizeof(code), BASE, 0,
                        syms, 5);
    armlint_census_hardening_get(census, &h);
    assert(h.canary == 0 && h.frame == 2 && h.shadow_stack == 1);
    armlint_census_stack_chk(census, targets, 1, NULL, 0);
    armlint_census_scan(census, g_handle, code, sizeof(code), BASE, 0,
                        syms, 5);
    armlint_census_hardening_get(census, &h);
    assert(h.canary == 2 && h.canary_gcc == 1 && h.canary_clang == 1);
    armlint_census_destroy(census);

    // The test's words must sit right before the branch: with the
    // MOV #0 clearing another register than the SUBS compared, _a's
    // test is GCC's no longer.
    write_le32(&code[16], 0xD2800003u);     // mov x3, #0
    census = armlint_census_create();
    assert(census != NULL);
    armlint_census_stack_chk(census, targets, 1, sites, 1);
    armlint_census_scan(census, g_handle, code, sizeof(code), BASE, 0,
                        syms, 5);
    armlint_census_hardening_get(census, &h);
    assert(h.canary == 3 && h.canary_gcc == 0 && h.canary_clang == 1);
    armlint_census_destroy(census);

    // Sparse FDE starts silence the per-function lines of the print but
    // not the counts.
    census = armlint_census_create();
    assert(census != NULL);
    armlint_census_fde_coverage(census, 1, 100);
    armlint_census_scan(census, g_handle, code, sizeof(code), BASE, 0,
                        syms, 5);
    armlint_census_hardening_get(census, &h);
    assert(armlint_census_functions(census) == 5 && h.frame == 2);
    armlint_census_destroy(census);

    // NULL-safe.
    armlint_census_fde_coverage(NULL, 1, 100);
    armlint_census_stack_chk(NULL, targets, 1, NULL, 0);
    armlint_census_hardening_get(NULL, &h);
    assert(h.frame == 0 && h.canary == 0);
}

static void test_bti_landing(void)
{
    // bti c, bti j, bti jc, a plain bti (no targets: a NOP-like
    // placeholder that admits nothing), paciasp, pacibsp, and an
    // ordinary instruction, each as the little-endian word.
    static const uint8_t code[] = {
        0x5f, 0x24, 0x03, 0xd5,     // bti c
        0x9f, 0x24, 0x03, 0xd5,     // bti j
        0xdf, 0x24, 0x03, 0xd5,     // bti jc
        0x1f, 0x24, 0x03, 0xd5,     // bti (no targets)
        0x3f, 0x23, 0x03, 0xd5,     // paciasp
        0x7f, 0x23, 0x03, 0xd5,     // pacibsp
        0xc0, 0x03, 0x5f, 0xd6,     // ret
        0x1f, 0x20, 0x03, 0xd5,     // nop
        0x5f, 0x24,                 // a truncated bti c
    };
    assert(armlint_bti_landing(code, sizeof(code), 0) == ARMLINT_BTI_CALL);
    assert(armlint_bti_landing(code, sizeof(code), 4) == ARMLINT_BTI_JUMP);
    assert(armlint_bti_landing(code, sizeof(code), 8)
        == (ARMLINT_BTI_CALL | ARMLINT_BTI_JUMP));
    assert(armlint_bti_landing(code, sizeof(code), 12) == 0);
    assert(armlint_bti_landing(code, sizeof(code), 16) == ARMLINT_BTI_CALL);
    assert(armlint_bti_landing(code, sizeof(code), 20) == ARMLINT_BTI_CALL);
    assert(armlint_bti_landing(code, sizeof(code), 24) == 0);
    assert(armlint_bti_landing(code, sizeof(code), 28) == 0);
    // Past the last whole word, at the end, and beyond it.
    assert(armlint_bti_landing(code, sizeof(code), 32) == 0);
    assert(armlint_bti_landing(code, sizeof(code), sizeof(code)) == 0);
    assert(armlint_bti_landing(code, sizeof(code), sizeof(code) + 8) == 0);
    assert(armlint_bti_landing(NULL, 0, 0) == 0);
}

static void test_symbol_annotation(void)
{
    char buf[ARMLINT_SYMBOL_ANNOTATION_LEN];
    const armlint_symbol syms[] = {
        { 0x1000, "_alpha" },
        { 0x1040, NULL },       // bare function start (stripped binary)
        { 0x2000, "_omega" },
    };
    const size_t n = sizeof(syms) / sizeof(syms[0]);

    // Interior of a named function, exactly at it, and interior of the
    // nameless anchor between the named ones.
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), syms, n,
        0x1018), "<_alpha+0x18>") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), syms, n,
        0x1000), "<_alpha>") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), syms, n,
        0x1048), "<0x1040+0x8>") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), syms, n,
        0x1040), "<0x1040>") == 0);

    // The last anchor extends to the end of the address space; the
    // per-section tables the callers build bound the reach in
    // practice.
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), syms, n,
        0x2000), "<_omega>") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), syms, n,
        0x5432), "<_omega+0x3432>") == 0);

    // Below the first anchor (code before a section's first symbol)
    // and the empty table both render nothing.
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), syms, n,
        0xfff), "") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), NULL, 0,
        0x1000), "") == 0);

    // A sized anchor (ELF st_size) reaches only to its end: inside it
    // the annotation is as usual, at or past the end nothing prints
    // rather than a huge offset from an unrelated export. An unsized
    // anchor after it takes over as before.
    const armlint_symbol sized[] = {
        { 0x3000, "_export", 0x10 },
        { 0x3100, "_after", 0 },
    };
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), sized, 2,
        0x3008), "<_export+0x8>") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), sized, 2,
        0x300c), "<_export+0xc>") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), sized, 2,
        0x3010), "") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), sized, 2,
        0x30f0), "") == 0);
    assert(strcmp(armlint_symbol_annotation(buf, sizeof(buf), sized, 2,
        0x3200), "<_after+0x100>") == 0);

    // A pathological mangled name is truncated but the annotation
    // stays well formed: the delta and '>' survive.
    char longname[200];
    memset(longname, 'q', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    const armlint_symbol big[] = { { 0x100, longname } };
    const char *ann = armlint_symbol_annotation(buf, sizeof(buf), big, 1,
        0x108);
    assert(strncmp(ann, "<qqqq", 5) == 0);
    assert(strlen(ann) == 1 + 120 + 5);     // '<' + capped name + "+0x8>"
    assert(strcmp(ann + strlen(ann) - 5, "+0x8>") == 0);
}

// A fresh duplicate-code tally over one range.
static armlint_dedup *dedup_of(const uint8_t *code, size_t len,
                               uint64_t base, unsigned features,
                               const armlint_symbol *syms, size_t nsyms)
{
    armlint_dedup *d = armlint_dedup_create();
    assert(d != NULL);
    assert(armlint_dedup_scan(d, code, len, base, features, syms, nsyms));
    return d;
}

static void test_dedup(void)
{
    static uint8_t code[0x3010];

    // A call keys by where it lands: _f1 and _f2 call 0x9000 from
    // different addresses (different imm26), _f3 calls 0xa000 and is a
    // copy only up to its callee. The NOP and zero padding after each
    // is trimmed.
    memset(code, 0, sizeof(code));
    write_le32(&code[0x00], 0x94002000u);   // 0x1000: bl 0x9000
    ret_(&code[0x04]);
    nop_insn(&code[0x08]);
    nop_insn(&code[0x0c]);
    write_le32(&code[0x10], 0x94001FFCu);   // 0x1010: bl 0x9000
    ret_(&code[0x14]);
    write_le32(&code[0x20], 0x940023F8u);   // 0x1020: bl 0xa000
    ret_(&code[0x24]);
    const armlint_symbol calls[] = {
        { 0x1000, "_f1", 0 }, { 0x1010, "_f2", 0 }, { 0x1020, "_f3", 0 },
    };
    armlint_dedup *d = dedup_of(code, 0x30, 0x1000, 0, calls, 3);
    assert(armlint_dedup_functions(d) == 3);
    assert(armlint_dedup_bytes(d) == 24);
    assert(armlint_dedup_copies(d, false) == 1);
    assert(armlint_dedup_copy_bytes(d, false) == 8);
    assert(armlint_dedup_copies(d, true) == 2);
    assert(armlint_dedup_copy_bytes(d, true) == 16);
    armlint_dedup_destroy(d);

    // A branch inside the function keeps its relative encoding: _g1 and
    // _g2 are one function at two addresses, while _g3 branches to
    // another instruction of its own and is neither kind of copy.
    memset(code, 0, sizeof(code));
    for (size_t o = 0; o < 0x30; o += 0x10) {
        write_le32(&code[o], 0xB4000040u);          // cbz x0, .+8
        write_le32(&code[o + 4], 0x52800020u);      // mov w0, #1
        ret_(&code[o + 8]);
    }
    write_le32(&code[0x20], 0xB4000020u);           // cbz x0, .+4
    const armlint_symbol branches[] = {
        { 0x2000, "_g1", 0 }, { 0x2010, "_g2", 0 }, { 0x2020, "_g3", 0 },
    };
    d = dedup_of(code, 0x30, 0x2000, 0, branches, 3);
    assert(armlint_dedup_copies(d, false) == 1);
    assert(armlint_dedup_copies(d, true) == 1);
    armlint_dedup_destroy(d);

    // ADRP keys by its page: _h1 and _h2 load one global off page
    // 0x5000 from different pages (different immediates). _h3 loads
    // another global off page 0x6000 with the ADRP word _h2 has, and is
    // a copy up to the page and the low 12 bits added to it.
    memset(code, 0, sizeof(code));
    write_le32(&code[0x0000], 0x90000028u);   // 0x1000: adrp x8, 0x5000
    write_le32(&code[0x0004], 0xF9400900u);   // ldr x0, [x8, #0x10]
    ret_(&code[0x0008]);
    write_le32(&code[0x1000], 0xF0000008u);   // 0x2000: adrp x8, 0x5000
    write_le32(&code[0x1004], 0xF9400900u);
    ret_(&code[0x1008]);
    write_le32(&code[0x2000], 0xF0000008u);   // 0x3000: adrp x8, 0x6000
    write_le32(&code[0x2004], 0xF9400D00u);   // ldr x0, [x8, #0x18]
    ret_(&code[0x2008]);
    const armlint_symbol pages[] = {
        { 0x1000, "_h1", 0 }, { 0x2000, "_h2", 0 }, { 0x3000, "_h3", 0 },
    };
    d = dedup_of(code, 0x3010, 0x1000, 0, pages, 3);
    assert(armlint_dedup_functions(d) == 3);
    assert(armlint_dedup_bytes(d) == 36);
    assert(armlint_dedup_copies(d, false) == 1);
    assert(armlint_dedup_copies(d, true) == 2);
    armlint_dedup_destroy(d);

    // Once the page register is overwritten, the offset off it is a
    // field offset again and stays in the key: _h4 and _h5 differ.
    memset(code, 0, sizeof(code));
    for (size_t o = 0; o < 0x20; o += 0x10) {
        write_le32(&code[o], 0x90000028u);          // adrp x8, 0x5000
        write_le32(&code[o + 4], 0xAA0103E8u);      // mov x8, x1
        write_le32(&code[o + 8], 0xF9400900u);      // ldr x0, [x8, #0x10]
        ret_(&code[o + 12]);
    }
    write_le32(&code[0x18], 0xF9400D00u);           // ldr x0, [x8, #0x18]
    const armlint_symbol clobbered[] = {
        { 0x1000, "_h4", 0 }, { 0x1010, "_h5", 0 },
    };
    d = dedup_of(code, 0x20, 0x1000, 0, clobbered, 2);
    assert(armlint_dedup_copies(d, true) == 0);
    armlint_dedup_destroy(d);

    // What a function's own literal loads read is data: _k3 is _k1, and
    // _k2 differs from it only in the constant. _k4's literal is zero
    // and stays part of the function rather than trimmed as padding.
    memset(code, 0, sizeof(code));
    for (size_t o = 0; o < 0x40; o += 0x10) {
        write_le32(&code[o], 0x58000040u);          // ldr x0, .+8
        ret_(&code[o + 4]);
    }
    write_le32(&code[0x08], 0x55667788u);
    write_le32(&code[0x0c], 0x11223344u);
    write_le32(&code[0x18], 0x99999999u);
    write_le32(&code[0x1c], 0x11223344u);
    write_le32(&code[0x28], 0x55667788u);
    write_le32(&code[0x2c], 0x11223344u);
    const armlint_symbol literals[] = {
        { 0x1000, "_k1", 0 }, { 0x1010, "_k2", 0 },
        { 0x1020, "_k3", 0 }, { 0x1030, "_k4", 0 },
    };
    d = dedup_of(code, 0x40, 0x1000, 0, literals, 4);
    assert(armlint_dedup_functions(d) == 4);
    assert(armlint_dedup_bytes(d) == 64);
    assert(armlint_dedup_copies(d, false) == 1);
    assert(armlint_dedup_copies(d, true) == 3);
    armlint_dedup_destroy(d);

    // Move-wide immediates are constants: _m1 and _m2 differ in one.
    memset(code, 0, sizeof(code));
    write_le32(&code[0x00], 0x52800020u);   // mov w0, #1
    ret_(&code[0x04]);
    write_le32(&code[0x08], 0x52800040u);   // mov w0, #2
    ret_(&code[0x0c]);
    const armlint_symbol moves[] = { { 0x1000, "_m1", 0 }, { 0x1008, "_m2", 0 } };
    d = dedup_of(code, 0x10, 0x1000, 0, moves, 2);
    assert(armlint_dedup_copies(d, false) == 0);
    assert(armlint_dedup_copies(d, true) == 1);
    armlint_dedup_destroy(d);

    // A V8 constant pool's data is data under V8POOL: _p1 and _p2
    // differ only in theirs. Without the feature the marker is an
    // ordinary literal load and the pool words decode as code.
    memset(code, 0, sizeof(code));
    for (size_t o = 0; o < 0x20; o += 0x10) {
        ret_(&code[o]);
        write_le32(&code[o + 4], 0x5800005Fu);      // ldr xzr: 2-word pool
    }
    write_le32(&code[0x08], 0x11111111u);
    write_le32(&code[0x0c], 0x22222222u);
    write_le32(&code[0x18], 0x33333333u);
    write_le32(&code[0x1c], 0x44444444u);
    const armlint_symbol pools[] = { { 0x1000, "_p1", 0 }, { 0x1010, "_p2", 0 } };
    d = dedup_of(code, 0x20, 0x1000, ARMLINT_FEATURE_V8POOL, pools, 2);
    assert(armlint_dedup_copies(d, false) == 0);
    assert(armlint_dedup_copies(d, true) == 1);
    armlint_dedup_destroy(d);
    d = dedup_of(code, 0x20, 0x1000, 0, pools, 2);
    assert(armlint_dedup_copies(d, true) == 0);
    armlint_dedup_destroy(d);

    // With no anchor inside it the range is one function, and copies
    // are found across ranges: a JIT dump's blob per section. Anchors
    // below the range are ignored, and a sized one ends at its size.
    memset(code, 0, sizeof(code));
    for (size_t o = 0; o < 0x10; o += 4) {
        ret_(&code[o]);
    }
    d = dedup_of(code, 0x10, 0x5000, 0, NULL, 0);
    assert(armlint_dedup_scan(d, code, 0x10, 0x6000, 0, NULL, 0));
    assert(armlint_dedup_functions(d) == 2);
    assert(armlint_dedup_bytes(d) == 32);
    assert(armlint_dedup_copies(d, false) == 1);
    const armlint_symbol sized[] = {
        { 0x6ff0, "_before", 0 }, { 0x7000, "_a", 4 }, { 0x7008, "_b", 0 },
    };
    assert(armlint_dedup_scan(d, code, 0x10, 0x7000, 0, sized, 3));
    assert(armlint_dedup_functions(d) == 4);
    assert(armlint_dedup_bytes(d) == 44);
    assert(armlint_dedup_copies(d, false) == 1);
    armlint_dedup_destroy(d);

    // Findings through a summary. The MOVZ/MOVK finding sits at offset
    // 0 of three functions: the second is a copy of the first, the
    // third is one up to its constant (0x55555555 is a bitmask
    // immediate too). Each counts toward the scan's total; the second
    // and third repeat the first.
    memset(code, 0, sizeof(code));
    for (size_t o = 0; o < 0x30; o += 0x10) {
        write_le32(&code[o], 0x528CCCC0u);          // movz w0, #0x6666
        write_le32(&code[o + 4], 0x72ACCCC0u);      // movk w0, #0x6666, lsl #16
        ret_(&code[o + 8]);
    }
    write_le32(&code[0x20], 0x528AAAA0u);           // movz w0, #0x5555
    write_le32(&code[0x24], 0x72AAAAA0u);           // movk w0, #0x5555, lsl #16
    const armlint_symbol consts[] = {
        { 0x1000, "_c1", 0 }, { 0x1010, "_c2", 0 }, { 0x1020, "_c3", 0 },
    };
    d = armlint_dedup_create();
    assert(d != NULL);
    armlint_summary *summary = armlint_summary_create();
    assert(summary != NULL);
    armlint_summary_set_dedup(summary, d);
    assert(armlint_dedup_scan(d, code, 0x30, 0x1000, 0, consts, 3));
    assert(check_instructions(g_handle, code, 0x30, 0x1000, false, summary,
                              0, consts, 3, NULL, NULL) == 3);
    assert(armlint_dedup_findings(d) == 3);
    assert(armlint_dedup_repeats(d) == 2);
    assert(armlint_dedup_copies(d, false) == 1);
    assert(armlint_dedup_copies(d, true) == 2);
    // A run over a range the dedup did not key is tallied but never
    // attributed.
    assert(check_instructions(g_handle, code, 0x30, 0x8000, false, summary,
                              0, NULL, 0, NULL, NULL) == 3);
    assert(armlint_dedup_findings(d) == 6);
    assert(armlint_dedup_repeats(d) == 2);
    armlint_summary_destroy(summary);
    armlint_dedup_destroy(d);

    // NULL is accepted everywhere.
    assert(armlint_dedup_scan(NULL, code, 4, 0, 0, NULL, 0));
    assert(armlint_dedup_functions(NULL) == 0);
    assert(armlint_dedup_bytes(NULL) == 0);
    assert(armlint_dedup_copies(NULL, true) == 0);
    assert(armlint_dedup_copy_bytes(NULL, false) == 0);
    assert(armlint_dedup_findings(NULL) == 0);
    assert(armlint_dedup_repeats(NULL) == 0);
    armlint_dedup_print(NULL, true);
    armlint_summary_set_dedup(NULL, NULL);
    armlint_dedup_destroy(NULL);
}

static armlint_constants *constants_of(const uint8_t *code, size_t len,
                                       uint64_t base, unsigned features,
                                       const armlint_symbol *syms,
                                       size_t nsyms)
{
    armlint_constants *c = armlint_constants_create();
    assert(c != NULL);
    assert(armlint_constants_scan(c, code, len, base, features, syms,
                                  nsyms));
    return c;
}

static void write_words(uint8_t *out, const uint32_t *words, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        write_le32(&out[4 * i], words[i]);
    }
}

static void test_constants(void)
{
    static uint8_t code[0x2600];
    armlint_constant_tally t;

    // _f1 builds x #0x56781234 three times, the third with a redundant
    // MOVK, and w #0x1deb8 once. _f2 builds the X value once -- its own
    // first build -- and the W value twice. w #0x56781234 is not the X
    // value: the width is part of it. A lone MOVZ is no chain, and a
    // MOVK into another register or at another width, or a chain into
    // XZR, is not part of one.
    static const uint32_t f1[] = {
        0xD2824680u,    // 0x1000: movz x0, #0x1234
        0xF2AACF00u,    //         movk x0, #0x5678, lsl #16
        0x8B000021u,    //         add x1, x1, x0
        0x529BD702u,    // 0x100c: movz w2, #0xdeb8
        0x72A00022u,    //         movk w2, #0x1, lsl #16
        0xD2824680u,    // 0x1014: movz x0, #0x1234
        0xF2AACF00u,    //         movk x0, #0x5678, lsl #16
        0x52824687u,    // 0x101c: movz w7, #0x1234
        0x72AACF07u,    //         movk w7, #0x5678, lsl #16
        0x92800005u,    // 0x1024: movn x5, #0
        0xF2E00005u,    //         movk x5, #0, lsl #48
        0x52800023u,    // 0x102c: movz w3, #1
        0x72A00044u,    //         movk w4, #2, lsl #16
        0x528000A6u,    // 0x1034: movz w6, #5
        0xF2A00026u,    //         movk x6, #1, lsl #16
        0xD280003Fu,    // 0x103c: movz xzr, #1
        0xF2A0005Fu,    //         movk xzr, #2, lsl #16
        0xD2824680u,    // 0x1044: movz x0, #0x1234
        0xF2AACF00u,    //         movk x0, #0x5678, lsl #16
        0xF2C00000u,    //         movk x0, #0, lsl #32
        0xD65F03C0u,    // 0x1050: ret
    };
    static const uint32_t f2[] = {
        0xD2824680u,    // 0x1060: movz x0, #0x1234
        0xF2AACF00u,    //         movk x0, #0x5678, lsl #16
        0x529BD702u,    // 0x1068: movz w2, #0xdeb8
        0x72A00022u,    //         movk w2, #0x1, lsl #16
        0x529BD702u,    // 0x1070: movz w2, #0xdeb8
        0x72A00022u,    //         movk w2, #0x1, lsl #16
        0xD65F03C0u,    // 0x1078: ret
    };
    memset(code, 0, sizeof(code));
    write_words(&code[0x00], f1, sizeof(f1) / sizeof(f1[0]));
    write_words(&code[0x60], f2, sizeof(f2) / sizeof(f2[0]));
    const armlint_symbol two[] = {
        { 0x1000, "_f1", 0 }, { 0x1060, "_f2", 0 },
    };
    armlint_constants *c = constants_of(code, 0x80, 0x1000, 0, two, 2);
    assert(armlint_constants_words(c) == 32);
    assert(armlint_constants_functions(c) == 2);
    assert(armlint_constants_chains(c, false) == 9);
    assert(armlint_constants_instructions(c, false) == 19);
    assert(armlint_constants_values(c) == 4);
    assert(armlint_constants_chains(c, true) == 3);
    assert(armlint_constants_instructions(c, true) == 7);
    assert(armlint_constants_rebuilding_functions(c) == 2);
    assert(armlint_constants_lookup(c, 64, 0x56781234u, &t));
    assert(t.chains == 4 && t.instructions == 9);
    assert(t.rebuilds == 2 && t.rebuild_instructions == 5);
    assert(t.functions == 1);
    assert(armlint_constants_lookup(c, 32, 0x1deb8u, &t));
    assert(t.chains == 3 && t.instructions == 6);
    assert(t.rebuilds == 1 && t.rebuild_instructions == 2);
    assert(t.functions == 1);
    assert(armlint_constants_lookup(c, 32, 0x56781234u, &t));
    assert(t.chains == 1 && t.instructions == 2 && t.rebuilds == 0);
    assert(armlint_constants_lookup(c, 64, 0xFFFFFFFFFFFFull, &t));
    assert(t.chains == 1 && t.instructions == 2);
    assert(!armlint_constants_lookup(c, 32, 0x1u, &t));
    assert(t.chains == 0 && t.instructions == 0);
    assert(!armlint_constants_lookup(c, 64, 0x20001u, &t));
    assert(!armlint_constants_lookup(c, 64, 0x10000u, &t));
    assert(!armlint_constants_lookup(c, 16, 0x1deb8u, &t));
    armlint_constants_destroy(c);

    // A chain before the range's first anchor, or past a sized
    // anchor's end, counts in the totals but in no function: the three
    // builds below rebuild nothing.
    static const uint32_t chain[] = { 0xD2824680u, 0xF2AACF00u };
    memset(code, 0, sizeof(code));
    for (size_t o = 0; o < 0x18; o += 8) {
        write_words(&code[o], chain, 2);
    }
    ret_(&code[0x18]);
    const armlint_symbol sized[] = { { 0x2008, "_s", 8 } };
    c = constants_of(code, 0x20, 0x2000, 0, sized, 1);
    assert(armlint_constants_chains(c, false) == 3);
    assert(armlint_constants_chains(c, true) == 0);
    assert(armlint_constants_functions(c) == 1);
    // With no anchor inside it the range is one function, and a build
    // in another range is another function's.
    assert(armlint_constants_scan(c, code, 0x20, 0x3000, 0, NULL, 0));
    assert(armlint_constants_chains(c, false) == 6);
    assert(armlint_constants_chains(c, true) == 2);
    assert(armlint_constants_instructions(c, true) == 4);
    assert(armlint_constants_functions(c) == 2);
    assert(armlint_constants_rebuilding_functions(c) == 1);
    assert(armlint_constants_scan(c, code, 0x10, 0x4000, 0, NULL, 0));
    assert(armlint_constants_chains(c, true) == 3);
    assert(armlint_constants_rebuilding_functions(c) == 2);
    assert(armlint_constants_lookup(c, 64, 0x56781234u, &t));
    assert(t.chains == 8 && t.rebuilds == 3 && t.functions == 2);
    armlint_constants_destroy(c);

    // A V8 constant pool is data: under the feature its words are
    // neither scanned nor chained.
    memset(code, 0, sizeof(code));
    write_le32(&code[0x00], 0x5800005Fu);   // ldr xzr, .+8: 2 data words
    write_words(&code[0x04], chain, 2);
    ret_(&code[0x0c]);
    c = constants_of(code, 0x10, 0x1000, ARMLINT_FEATURE_V8POOL, NULL, 0);
    assert(armlint_constants_words(c) == 1);
    assert(armlint_constants_chains(c, false) == 0);
    armlint_constants_destroy(c);
    c = constants_of(code, 0x10, 0x1000, 0, NULL, 0);
    assert(armlint_constants_words(c) == 4);
    assert(armlint_constants_chains(c, false) == 1);
    armlint_constants_destroy(c);

    // Enough distinct values, in one function, to grow every table.
    memset(code, 0, sizeof(code));
    for (unsigned i = 0; i < 1200; i++) {
        write_le32(&code[8 * i], 0xD2800000u | (i << 5));      // movz x0, #i
        write_le32(&code[8 * i + 4], 0xF2A00020u);  // movk x0, #1, lsl #16
    }
    c = constants_of(code, 8 * 1200, 0x1000, 0, NULL, 0);
    assert(armlint_constants_values(c) == 1200);
    assert(armlint_constants_chains(c, false) == 1200);
    assert(armlint_constants_chains(c, true) == 0);
    assert(armlint_constants_lookup(c, 64, 0x10000u + 1199, &t));
    assert(t.chains == 1 && t.instructions == 2);
    armlint_constants_destroy(c);

    // NULL is accepted everywhere.
    assert(armlint_constants_scan(NULL, code, 4, 0, 0, NULL, 0));
    assert(armlint_constants_words(NULL) == 0);
    assert(armlint_constants_functions(NULL) == 0);
    assert(armlint_constants_chains(NULL, false) == 0);
    assert(armlint_constants_instructions(NULL, true) == 0);
    assert(armlint_constants_values(NULL) == 0);
    assert(armlint_constants_rebuilding_functions(NULL) == 0);
    assert(!armlint_constants_lookup(NULL, 64, 0, &t));
    armlint_constants_print(NULL, true);
    armlint_constants_destroy(NULL);
}

// check_instructions' per-finding callback, the skipped-bytes counter
// and the symbol lookup the --json driver mode is built on.
struct cb_rec {
    unsigned n;
    const char *name[8];
    uint64_t vaddr[8];
    const uint8_t *bytes[8];
    unsigned count[8];
};

static void cb_record(void *ctx, const armlint_finding *f, uint64_t vaddr,
                      const uint8_t *bytes)
{
    struct cb_rec *r = ctx;
    assert(r->n < 8);
    r->name[r->n] = f->name;
    r->vaddr[r->n] = vaddr;
    r->bytes[r->n] = bytes;
    r->count[r->n] = f->insn_count;
    r->n++;
}

// Whether a scan of words names a finding `name`.
static bool words_find(const uint32_t *words, size_t n, const char *name)
{
    uint8_t code[16 * 4];
    assert(n <= 16);
    for (size_t i = 0; i < n; i++) {
        write_le32(&code[i * 4], words[i]);
    }
    struct cb_rec rec = { 0 };
    check_instructions(g_handle, code, n * 4, 0, false, NULL, 0, NULL, 0,
                       cb_record, &rec);
    for (unsigned i = 0; i < rec.n; i++) {
        if (strcmp(rec.name[i], name) == 0) {
            return true;
        }
    }
    return false;
}

// An undecodable word -- data in text, a word outside the function
// symbols, a relocated word in an object, all masked to 0xffffffff --
// ends a region, so no check pairs the instructions either side of it.
// Four adjacency checks once kept their producer across the flush --
// the copy + ADD/SUB fold, MOV to SP, AND + ORR to BFI and the funnel
// to EXTR -- so that `mov x0, x27`, a kernel module's masked
// `bl strlen` and `add w0, w0, #1` read as a copy the ADD could
// bypass; the hammock, the CCMP chain and the LVN copy chain kept
// state the flush did not clear but test adjacency another way. Each
// pair fires adjacent and not across the word; the B.cond pairs'
// targets move with it, so the branch still lands where the pair
// needs.
static void test_flush_breaks_adjacency(void)
{
    static const struct {
        const char *name;
        uint32_t adjacent[6];
        unsigned nadj;
        uint32_t split[7];
        unsigned nsplit;
    } cases[] = {
        // mov x0, x27 ; add w0, w0, #1 ; ret
        { "MOV + ADD/SUB foldable to the original source",
          { 0xAA1B03E0u, 0x11000400u, 0xD65F03C0u }, 3,
          { 0xAA1B03E0u, 0xFFFFFFFFu, 0x11000400u, 0xD65F03C0u }, 4 },
        // mov sp, x1 ; add sp, x2, #16 ; ret
        { "MOV to SP overwritten unread",
          { 0x9100003Fu, 0x9100405Fu, 0xD65F03C0u }, 3,
          { 0x9100003Fu, 0xFFFFFFFFu, 0x9100405Fu, 0xD65F03C0u }, 4 },
        // b.eq 1f ; mov x0, xzr ; 1: ret
        { "B.cond over one instruction foldable into a conditional select",
          { 0x54000040u, 0xAA1F03E0u, 0xD65F03C0u }, 3,
          { 0x54000060u, 0xFFFFFFFFu, 0xAA1F03E0u, 0xD65F03C0u }, 4 },
        // b.ne 1f ; cmp x8, #3 ; b.ne 1f ; nop ; 1: ret
        { "B.cond + CMP + B.cond foldable into CCMP + B.cond",
          { 0x54000081u, 0xF1000D1Fu, 0x54000041u, 0xD503201Fu,
            0xD65F03C0u }, 5,
          { 0x540000A1u, 0xF1000D1Fu, 0xFFFFFFFFu, 0x54000041u,
            0xD503201Fu, 0xD65F03C0u }, 6 },
        // and w8, w8, #0x3f ; orr w8, w8, w10, lsl #6 ; ret
        { "BFI synthesis via AND-ORR",
          { 0x12001508u, 0x2A0A1908u, 0xD65F03C0u }, 3,
          { 0x12001508u, 0xFFFFFFFFu, 0x2A0A1908u, 0xD65F03C0u }, 4 },
        // lsr x2, x1, #56 ; orr x2, x2, x3, lsl #8 ; ret
        { "shift + shifted OR/EOR/ADD foldable into EXTR",
          { 0xD378FC22u, 0xAA032042u, 0xD65F03C0u }, 3,
          { 0xD378FC22u, 0xFFFFFFFFu, 0xAA032042u, 0xD65F03C0u }, 4 },
        // mov x1, x0 ; mov x2, x1 ; ret
        { "chained register copy foldable to the original source",
          { 0xAA0003E1u, 0xAA0103E2u, 0xD65F03C0u }, 3,
          { 0xAA0003E1u, 0xFFFFFFFFu, 0xAA0103E2u, 0xD65F03C0u }, 4 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        bool adj = words_find(cases[i].adjacent, cases[i].nadj, cases[i].name);
        bool split = words_find(cases[i].split, cases[i].nsplit,
                                cases[i].name);
        if (!adj || split) {
            fprintf(stderr, "flush adjacency case %zu (%s): adjacent %d, "
                    "split %d\n", i, cases[i].name, adj, split);
            assert(0);
        }
    }
}

static void test_finding_callback(void)
{
    // mov x0, #7 ; cmp x0, #7 ; csel x1, x2, x3, eq ; <undecodable> ; ret
    uint8_t code[20];
    write_le32(&code[0], 0xD28000E0u);
    write_le32(&code[4], 0xF1001C1Fu);
    write_le32(&code[8], 0x9A830041u);
    write_le32(&code[12], 0xFFFFFFFFu);
    ret_(&code[16]);

    armlint_summary *summary = armlint_summary_create();
    assert(summary != NULL);
    struct cb_rec rec = { 0 };
    int n = check_instructions(g_handle, code, sizeof(code), 0x1000, false,
                               summary, 0, NULL, 0, cb_record, &rec);
    assert(n >= 1);
    // One call per finding, with the finding's absolute address and the
    // bytes of the window it names inside the scanned buffer.
    assert((unsigned)n == rec.n);
    bool seen = false;
    for (unsigned i = 0; i < rec.n; i++) {
        assert(rec.vaddr[i] >= 0x1000 && rec.vaddr[i] < 0x1000 + sizeof(code));
        assert(rec.bytes[i] == code + (rec.vaddr[i] - 0x1000));
        if (strcmp(rec.name[i], "conditional select decided by known flags")
                == 0) {
            assert(rec.vaddr[i] == 0x1008);
            assert(rec.count[i] == 1);
            seen = true;
        }
    }
    assert(seen);
    // The undecodable word is stepped over and counted, not decoded.
    assert(armlint_summary_instructions(summary) == 4);
    assert(armlint_summary_skipped(summary) == 4);
    // The callback changes nothing about the count.
    assert(check_instructions(g_handle, code, sizeof(code), 0x1000, false,
                              NULL, 0, NULL, 0, NULL, NULL) == n);
    assert(armlint_summary_skipped(NULL) == 0);
    armlint_summary_destroy(summary);

    // The lookup names what the annotation would: the greatest anchor
    // at or below the address, unless sized and the address lies at or
    // past its end.
    const armlint_symbol syms[] = {
        { 0x1000, "_a", 8 }, { 0x1010, "_b", 0 },
    };
    assert(armlint_symbol_lookup(syms, 2, 0x1004) == &syms[0]);
    assert(armlint_symbol_lookup(syms, 2, 0x1008) == NULL);
    assert(armlint_symbol_lookup(syms, 2, 0x1010) == &syms[1]);
    assert(armlint_symbol_lookup(syms, 2, 0x1fff) == &syms[1]);
    assert(armlint_symbol_lookup(syms, 2, 0xff0) == NULL);
    assert(armlint_symbol_lookup(syms, 0, 0x1000) == NULL);
}

// The findings whose advice is not one concrete rewrite, and so carry
// no edits: the audits that name a missing immediate form, a missing
// signature or a register that must be some other register, rather
// than an instruction to put in its place.
static const char *const kNoRewrite[] = {
    "LR spill without PACIASP/PACIBSP (PAC audit)",
    "unauthenticated BR/BLR (PAC audit)",
    "zero-discriminator authenticated BR/BLR (PAC audit)",
    "MOV + ADD/SUB/CMP: constant has no add/sub immediate form (imm audit)",
    "MOV + AND/ORR/EOR/TST: constant is not a bitmask immediate "
    "(imm audit)",
    "MOV + CCMP/CCMN: constant is outside imm5 (imm audit)",
    "MOV + register-offset LDR/STR: constant has no immediate-offset form "
    "(imm audit)",
    "load with writeback into its own base (UNPREDICTABLE)",
    "store with writeback of its own base (UNPREDICTABLE)",
    "load pair into one register twice (UNPREDICTABLE)",
    "store-exclusive status overlaps an operand (UNPREDICTABLE)",
    "condition flags read after a call left them undefined",
    "scratch register read after an indirect call left it undefined "
    "(-m aapcs64)",
    "upper half of a callee-saved vector register read after an indirect "
    "call (-m aapcs64)",
    NULL,
};

// Every finding the suite saw either always carried a rewrite or is
// one of kNoRewrite -- so a new check states its rewrite, or says why
// it has none.
static void edit_coverage(void)
{
    bool ok = true;
    for (size_t t = 0; t < g_edit_tallies; t++) {
        const edit_tally *e = &g_edit_tally[t];
        bool none = false;
        for (size_t i = 0; kNoRewrite[i] != NULL; i++) {
            none |= strcmp(kNoRewrite[i], e->name) == 0;
        }
        if (none ? e->with != 0 : e->without != 0) {
            printf("edits: %s: %u with, %u without\n", e->name, e->with,
                   e->without);
            ok = false;
        }
    }
    assert(ok);
}

int main(void)
{
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &g_handle) != CS_ERR_OK) {
        fprintf(stderr, "failed to initialize Capstone\n");
        return 1;
    }
    cs_option(g_handle, CS_OPT_DETAIL, CS_OPT_ON);

    test_is_bitmask_immediate_32();
    test_is_bitmask_immediate_64();
    test_movz_movk_sequences();
    test_movz_movk_llvm_plans();
    test_lsl_fold();
    test_funnel_to_extr();
    test_cmp_zero_branch();
    test_tst_branch();
    test_zero_shift_cmp();
    test_single_bit_cbz();
    test_neg_cbz();
    test_cset_fold();
    test_cset_recompare();
    test_cmp_cset_sign();
    test_tst_cset();
    test_redundant_zext();
    test_lsl_lsr_to_ubfx();
    test_lsr_and_to_ubfx();
    test_and_lsr_to_ubfx();
    test_and_lsr_lsl_fold();
    test_mov_reg_self();
    test_redundant_sext();
    test_and_ext_chain();
    test_redundant_cmp_after_s_variant();
    test_zero_cmp_to_s_variant();
    test_sub_cmp_fold();
    test_subs_cmp_redundant();
    test_dead_compare();
    test_add_sub_zero();
    test_self_op();
    test_vector_self_op();
    test_zr_operand_alu();
    test_umov_lane0_fmov();
    test_and_lo32_mov();
    test_csel_self();
    test_fcsel_self();
    test_bfxil_synth();
    test_and_orr_shift_bfi();
    test_ldp_stp_coalesce();
    test_pair_forwarding_caveat();
    test_simd_cmp_zero();
    test_stp_wzr_to_str_xzr();
    test_mul_strength_reduce();
    test_rmw_read_not_a_kill();
    test_mneg_strength_reduce();
    test_udiv_strength_reduce();
    test_mov_add_sub_imm_fold();
    test_mov_add_sub_split();
    test_mov_cmp_branch_bvs();
    test_mov_logic_imm_fold();
    test_mov_logic_imm_split();
    test_mov_logic_known_bits();
    test_dead_mov_across_branch();
    test_mov_reg_offset_split();
    test_mov_offset_split_sub_pair();
    test_mov_reg_offset_fp();
    test_mov_add_single_split();
    test_mov_chain_orr_start();
    test_offsets_past_16mb();
    test_mov_reg_offset_plain_split();
    test_mov_reg_offset_shared();
    test_mov_reg_offset_split_up();
    test_mov_reg_offset_ext();
    test_ldr_cvtf_fold_modes();
    test_ldr_sext_fold_modes();
    test_and_mov_cmp_ubfx();
    test_mov_cage_orr_add();
    test_cheap_const_copy();
    test_reg_copy_chain();
    test_load_copy_fold();
    test_copy_add_sub_fold();
    test_sp_mov_overwritten();
    test_value_recompute();
    test_dead_write();
    test_flush_breaks_adjacency();
    test_cmp_cmn_w();
    test_branch_decided();
    test_csel_decided();
    test_finding_callback();
    test_const_fold();
    test_and_known_noop();
    test_known_bits_add();
    test_mov_zero_to_xzr();
    test_mov_ccmp_imm_fold();
    test_mov_csel_fold();
    test_mov_csel_const_pair();
    test_mov_shift_fold();
    test_mov_madd_fold();
    test_udiv_msub_remainder();
    test_fmul_fneg_fold();
    test_fsub_fabs_fold();
    test_ldr_cvtf_fold();
    test_mov_fmov_imm_fold();
    test_fp_zero_to_movi();
    test_extend_cvtf_fold();
    test_mov_reg_offset_fold();
    test_mul_add_sub_fold();
    test_ext_mul_widening();
    test_ext_shift_discard();
    test_widening_mul_add_sub_fold();
    test_neg_add_sub_fold();
    test_mvn_logic_fold();
    test_add_one_csel_fold();
    test_ldr_literal_const();
    test_v8pool_skip();
    test_smpatch_placeholder();
    test_adr_fold();
    test_cssc_minmax();
    test_cssc_minmax_imm();
    test_cssc_abs();
    test_cssc_ctz();
    test_cssc_popcount();
    test_cmpbr_fold();
    test_ccmp_chain();
    test_bcond_cmp_bcond();
    test_bcond_over_one();
    test_sha3_fold();
    test_add_sub_imm_chain();
    test_extend_add_sub_fold();
    test_add_ldr_register_offset();
    test_sxtw_ldr_fold();
    test_index_ldr_fold_kinds();
    test_load_narrow();
    test_extend_cmp_zext_fold();
    test_lsl_fold_compare();
    test_sext_lsl_sbfiz();
    test_copy_branch_fold();
    test_copy_store_fold();
    test_ldr_fmov_fold();
    test_fmov_str_fold();
    test_lane_sext_fold();
    test_vector_not_fold();
    test_vector_sra_fold();
    test_vector_shll_fold();
    test_simd_cmp_zero_deferred();
    test_deferral_slots();
    test_fp_deferral_slots();
    test_vreg_overwrite_forms();
    test_vreg_liveness_branches();
    test_aapcs64_liveness();
    test_index_offset_fold();
    test_ldr_sext_fold();
    test_add_ldr_imm_offset();
    test_add_ldr_str_multi_fold();
    test_add_ldp_stp_imm_offset();
    test_add_stlr_fold();
    test_aut_ret();
    test_pac_audit();
    test_pac_jump_table();
    test_pac_zero_disc();
    test_imm_audit();
    test_const_audit();
    test_unpredictable_overlap();
    test_undefined_after_call();
    test_br_x30();
    test_branch_to_next();
    test_lse_rmw();
    test_lse_cas();
    test_ldr_str_add_post_indexed();
    test_add_ldr_str_pre_indexed();
    test_branch_target_side_entry();
    test_central_side_entry_gate();
    test_liveness_matches_capstone();
    test_reg_liveness_matches_capstone();
    test_word_reg_liveness_matches_capstone();
    test_mops_flag_liveness();
    test_census();
    test_census_coverage();
    test_census_hardening();
    test_symbol_annotation();
    test_bti_landing();
    test_dedup();
    test_constants();
    edit_coverage();

    cs_close(&g_handle);
    printf("all tests passed\n");
    return 0;
}
