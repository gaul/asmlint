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

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <capstone/capstone.h>

#include "armlint.h"

// === ELF64 minimal definitions ===
//
// Darwin has no <elf.h>; declaring the bits we need keeps the project
// self-contained and identical-on-disk across hosts.

#define EI_NIDENT     16
#define EI_CLASS      4
#define EI_DATA       5
#define ELFMAG        "\x7f""ELF"
#define SELFMAG       4
#define ELFCLASS64    2
#define ELFDATA2LSB   1
#define ET_REL        1
#define EM_AARCH64    183
#define SHT_PROGBITS  1
#define SHT_SYMTAB    2
#define SHT_RELA      4
#define SHT_NOTE      7
#define SHT_NOBITS    8
#define SHT_DYNSYM    11
#define SHT_INIT_ARRAY    14
#define SHT_FINI_ARRAY    15
#define SHT_PREINIT_ARRAY 16
#define SHT_RELR      19
#define SHF_ALLOC     0x2
#define SHF_EXECINSTR 0x4
#define SHN_UNDEF     0
#define PT_INTERP     3
#define NT_GNU_PROPERTY_TYPE_0 5
// The AArch64 GNU property word and its bits: BTI (every indirect
// branch target carries a landing pad, so the loader maps the code
// PROT_BTI), PAC (every function signs its return address) and GCS
// (the code runs under a guarded control stack).
#define GNU_PROPERTY_AARCH64_FEATURE_1_AND 0xc0000000u
#define GNU_PROPERTY_AARCH64_FEATURE_1_BTI 0x1u
#define GNU_PROPERTY_AARCH64_FEATURE_1_PAC 0x2u
#define GNU_PROPERTY_AARCH64_FEATURE_1_GCS 0x4u
#define R_AARCH64_ABS64     257
#define R_AARCH64_PREL64    260
#define R_AARCH64_TSTBR14   279
#define R_AARCH64_CONDBR19  280
#define R_AARCH64_JUMP26    282
#define R_AARCH64_CALL26    283
#define R_AARCH64_GLOB_DAT  1025
#define R_AARCH64_JUMP_SLOT 1026
#define R_AARCH64_RELATIVE  1027
#define R_AARCH64_IRELATIVE 1032
#define ELF64_R_SYM(i)  ((uint32_t)((i) >> 32))
#define ELF64_R_TYPE(i) ((uint32_t)((i) & 0xffffffffu))
#define STB_LOCAL     0
#define STT_NOTYPE    0
#define STT_FUNC      2
#define STT_SECTION   3
#define STT_GNU_IFUNC 10

typedef struct {
    unsigned char e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} Elf64_Shdr;

typedef struct {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} Elf64_Sym;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

typedef struct {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
} Elf64_Rela;

typedef struct {
    uint32_t n_namesz;
    uint32_t n_descsz;
    uint32_t n_type;
} Elf64_Nhdr;

// === Mach-O minimal definitions ===
//
// Apple's <mach-o/*.h> would do, but they pull in <mach/machine.h> and
// host-only types. Reproducing the on-disk layout here keeps Linux
// builds buildable too.

#define MH_MAGIC_64        0xfeedfacfu       // little-endian Mach-O 64
#define MH_OBJECT          0x1u              // filetype: relocatable object
#define FAT_MAGIC          0xcafebabeu       // fat header, stored big-endian
#define FAT_MAGIC_64       0xcafebabfu       // fat header with 64-bit offsets
#define CPU_TYPE_ARM64     0x0100000cu       // includes arm64 and arm64e
// The cpusubtype's low 24 bits name the variant; the high byte holds
// capability/feature bits (CPU_SUBTYPE_PTRAUTH_ABI etc.). arm64e is 2;
// arm64e.x1 (12) is the same pointer-authentication ABI for cores
// with FEAT_PAuth_LR, whose code signs and authenticates the return
// address with pacibsppc/autibsppc/retabsppc.
#define CPU_SUBTYPE_MASK      0x00ffffffu
#define CPU_SUBTYPE_ARM64_ALL 0x00000000u
#define CPU_SUBTYPE_ARM64_V8  0x00000001u
#define CPU_SUBTYPE_ARM64E    0x00000002u
#define CPU_SUBTYPE_ARM64E_X1 0x0000000cu
#define LC_SYMTAB          0x2u
#define LC_DYSYMTAB        0xbu
#define LC_SEGMENT_64      0x19u
#define LC_FUNCTION_STARTS 0x26u
#define S_ATTR_PURE_INSTRUCTIONS 0x80000000u
// The low byte of section flags is the section *type* (the attribute
// bits live above it); S_SYMBOL_STUBS marks the linker's dyld import
// stubs (__stubs).
#define SECTION_TYPE   0x000000ffu
#define S_SYMBOL_STUBS 0x8u
// nlist_64.n_type decomposition: any stab bit marks a debug entry,
// N_SECT means defined in the section n_sect names (1-based ordinal
// across every segment's sections), N_EXT marks nm-visible externals.
#define N_STAB_MASK 0xe0u
#define N_TYPE_MASK 0x0eu
#define N_SECT      0x0eu
#define N_EXT       0x01u

typedef struct {
    uint32_t magic;
    int32_t  cputype;
    int32_t  cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
} mach_header_64;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
} load_command_hdr;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    char     segname[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    int32_t  maxprot;
    int32_t  initprot;
    uint32_t nsects;
    uint32_t flags;
} segment_command_64;

typedef struct {
    char     sectname[16];
    char     segname[16];
    uint64_t addr;
    uint64_t size;
    uint32_t offset;
    uint32_t align;
    uint32_t reloff;
    uint32_t nreloc;
    uint32_t flags;
    uint32_t reserved1;
    uint32_t reserved2;
    uint32_t reserved3;
} section_64;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t symoff;
    uint32_t nsyms;
    uint32_t stroff;
    uint32_t strsize;
} symtab_command;

// LC_DYSYMTAB: of its fields only the indirect symbol table is read,
// which maps each __stubs entry to the nlist symbol it imports.
typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t ilocalsym, nlocalsym;
    uint32_t iextdefsym, nextdefsym;
    uint32_t iundefsym, nundefsym;
    uint32_t tocoff, ntoc;
    uint32_t modtaboff, nmodtab;
    uint32_t extrefsymoff, nextrefsyms;
    uint32_t indirectsymoff, nindirectsyms;
    uint32_t extreloff, nextrel;
    uint32_t locreloff, nlocrel;
} dysymtab_command;

// LC_FUNCTION_STARTS (among others) points at an opaque linkedit blob.
typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t dataoff;
    uint32_t datasize;
} linkedit_data_command;

typedef struct {
    uint32_t n_strx;
    uint8_t  n_type;
    uint8_t  n_sect;
    uint16_t n_desc;
    uint64_t n_value;
} nlist_64;

typedef struct {
    uint32_t magic;
    uint32_t nfat_arch;
} fat_header;

typedef struct {
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t offset;
    uint32_t size;
    uint32_t align;
} fat_arch_32;

typedef struct {
    uint32_t cputype;
    uint32_t cpusubtype;
    uint64_t offset;
    uint64_t size;
    uint32_t align;
    uint32_t reserved;
} fat_arch_64;

static uint32_t be32(uint32_t v)
{
    return ((v & 0xffu) << 24) | ((v & 0xff00u) << 8)
        | ((v & 0xff0000u) >> 8) | ((v >> 24) & 0xffu);
}

static uint64_t be64(uint64_t v)
{
    return ((uint64_t)be32((uint32_t)(v & 0xffffffffu)) << 32)
        | (uint64_t)be32((uint32_t)(v >> 32));
}

static bool read_at(FILE *f, long off, void *buf, size_t n)
{
    if (fseek(f, off, SEEK_SET) != 0) {
        return false;
    }
    return fread(buf, 1, n, f) == n;
}

// === BTI landing-pad verification, -b ===
//
// With FEAT_BTI enforced -- the loader maps the code PROT_BTI when the
// GNU property note carries the BTI bit -- an indirect BR or BLR must
// land on a BTI whose targets admit it, or the CPU raises a Branch
// Target exception. Which addresses an indirect branch can reach is
// not a property of the instruction stream: nothing in the bytes
// distinguishes a landing site from fall-through code. But the ELF
// metadata of a linked binary evidences a checkable subset, collected
// below exactly as x86lint's -e collects it for ENDBR64. The subset
// under-approximates (a function pointer materialized by ADRP+ADD
// leaves no relocation behind), so a target the metadata does
// evidence really is reachable indirectly and a missing pad there
// really faults; the converse -- flagging a superfluous BTI -- would
// be guessing, and is not attempted.
//
// Every evidenced target is entered by a call or through a PLT: the
// loader's BLR into the entry point, init/fini and resolvers, a GOT
// slot's BLR, and a PLT entry's BR x16/x17. BTI c admits all of
// those (BR is permitted when it comes through x16 or x17, which is
// why a PLT branches that way and why the compilers' indirect tail
// calls use those registers under -mbranch-protection), as do BTI jc
// and the PACIASP/PACIBSP a pac-ret prologue opens with. A BTI j is
// a pad of the wrong flavour -- it admits BR alone -- and is reported
// as such: a sharper verdict than x86 has, where there is one ENDBR64.

// Evidence sources, strongest first: when several name the same
// address (an exported function also referenced by a GOT relocation),
// dedup keeps the smallest kind. Every kind but the last proves the
// address is *branched* to. An address relocation proves only that
// the address is *taken*: glibc bakes pointers to bracket labels that
// are only compared against interrupted PCs, with no pad by design.
// The verify loop therefore counts BTI_ADDR evidence only when the
// target is a known function entry, and its last-place rank keeps it
// from shadowing a stronger claim to the same address.
enum bti_kind {
    BTI_ENTRY,    // e_entry: ld.so transfers to it indirectly
    BTI_INIT,     // .init/.fini: DT_INIT/DT_FINI, called through a pointer
    BTI_ARRAY,    // .preinit_array/.init_array/.fini_array slot
    BTI_PLT,      // R_AARCH64_JUMP_SLOT resolving to a local definition
    BTI_GOT,      // R_AARCH64_GLOB_DAT resolving to a local definition
    BTI_IFUNC,    // R_AARCH64_IRELATIVE: the loader calls the resolver
    BTI_EXPORT,   // defined dynsym function: reachable via any caller's PLT
    BTI_ADDR,     // absolute-address relocation into an executable section
};

static const char *const bti_kind_name[] = {
    "entry point",
    ".init/.fini entry",
    "init/fini array entry",
    "PLT relocation",
    "GOT relocation",
    "ifunc resolver",
    "exported function",
    "address relocation",
};

struct bti_target {
    uint64_t va;
    uint32_t sym;       // index into .dynsym, or 0 (STN_UNDEF) for none
    uint8_t kind;       // enum bti_kind
};

struct bti_targets {
    struct bti_target *v;
    size_t n;
    size_t cap;
};

static bool bti_push(struct bti_targets *t, uint64_t va, uint32_t sym,
                     uint8_t kind)
{
    if (t->n == t->cap) {
        size_t cap = t->cap == 0 ? 64 : t->cap * 2;
        struct bti_target *v = realloc(t->v, cap * sizeof(*v));
        if (v == NULL) {
            return false;
        }
        t->v = v;
        t->cap = cap;
    }
    t->v[t->n].va = va;
    t->v[t->n].sym = sym;
    t->v[t->n].kind = kind;
    ++t->n;
    return true;
}

static int bti_target_cmp(const void *a, const void *b)
{
    const struct bti_target *ta = a, *tb = b;
    if (ta->va != tb->va) {
        return ta->va < tb->va ? -1 : 1;
    }
    if (ta->kind != tb->kind) {
        return ta->kind < tb->kind ? -1 : 1;
    }
    return 0;
}

static bool u64_push(uint64_t **v, size_t *n, size_t *cap, uint64_t x)
{
    if (*n == *cap) {
        size_t ncap = *cap == 0 ? 64 : *cap * 2;
        uint64_t *nv = realloc(*v, ncap * sizeof(*nv));
        if (nv == NULL) {
            return false;
        }
        *v = nv;
        *cap = ncap;
    }
    (*v)[(*n)++] = x;
    return true;
}

static int u64_cmp(const void *a, const void *b)
{
    uint64_t ua = *(const uint64_t *)a, ub = *(const uint64_t *)b;
    return ua < ub ? -1 : ua > ub ? 1 : 0;
}

static bool u64_contains(const uint64_t *v, size_t n, uint64_t x)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (v[mid] < x) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < n && v[lo] == x;
}

// Read a whole section's contents, bounds-checked against the file.
// NULL for a section with no bytes in the file or on I/O or
// allocation failure; the callers treat all of these as absent
// evidence and move on (the summary line still states how many
// targets were actually checked).
static uint8_t *load_section(FILE *f, const Elf64_Shdr *shdr,
                             uint64_t file_size)
{
    if (shdr->sh_type == SHT_NOBITS || shdr->sh_size == 0
            || shdr->sh_offset > file_size
            || shdr->sh_size > file_size - shdr->sh_offset) {
        return NULL;
    }
    uint8_t *buf = malloc(shdr->sh_size);
    if (buf != NULL && !read_at(f, (long)shdr->sh_offset, buf, shdr->sh_size)) {
        free(buf);
        buf = NULL;
    }
    return buf;
}

// Sort v and drop repeats; returns the new length. Relocation offsets
// come sorted from neither format, and two relocations can share a
// word (Mach-O's ARM64_RELOC_ADDEND precedes the one it amends), as
// two FDEs can share a start.
static size_t sort_unique_u64(uint64_t *v, size_t n)
{
    if (n == 0) {
        return 0;
    }
    qsort(v, n, sizeof(*v), u64_cmp);
    size_t m = 1;
    for (size_t i = 1; i < n; i++) {
        if (v[i] != v[m - 1]) {
            v[m++] = v[i];
        }
    }
    return m;
}

// === Function starts from .eh_frame ===
//
// A stripped ELF binary keeps .dynsym, which lists its exports alone,
// and .eh_frame, which the unwinder needs at run time and so no
// stripper removes: one FDE per function (a GCC function split into
// hot and cold parts has one per part, as .symtab has a symbol per
// part), and none for code built without unwind tables -- Go's, or
// hand-written assembly without CFI. The FDEs' initial locations are
// the best function starts such a binary carries, the ELF counterpart
// of Mach-O's LC_FUNCTION_STARTS.
//
// The format (LSB, after the DWARF .debug_frame it extends): records
// of a 32-bit length (0xffffffff then a 64-bit one; 0 ends the
// section) and a 32-bit ID, 0 for a CIE and otherwise an FDE's
// distance back to its CIE. The CIE's augmentation string says how
// the FDE encodes its initial location: after "z" and the augmentation
// data length, an 'R' is followed by the encoding byte, 'P' by an
// encoding and a pointer in it, 'L' by one byte. Without an 'R' the
// pointer is absolute and eight bytes. The encodings read here are
// the ones linkers and compilers emit -- absolute or PC-relative, and
// 2, 4 or 8 bytes or LEB128; anything else (data- or text-relative,
// indirect) skips the FDE.

#define DW_EH_PE_omit    0xffu
#define DW_EH_PE_pcrel   0x10u

static bool eh_uleb(const uint8_t *p, size_t end, size_t *pos, uint64_t *v)
{
    uint64_t r = 0;
    unsigned shift = 0;
    while (*pos < end) {
        uint8_t b = p[(*pos)++];
        if (shift < 64) {
            r |= (uint64_t)(b & 0x7fu) << shift;
        }
        shift += 7;
        if ((b & 0x80u) == 0) {
            *v = r;
            return true;
        }
    }
    return false;
}

// Decode one pointer in encoding enc at *pos (advanced past it), whose
// field lies at address field_va. False for an encoding not handled.
static bool eh_pointer(const uint8_t *p, size_t end, size_t *pos,
                       unsigned enc, uint64_t field_va, uint64_t *v)
{
    if (enc == DW_EH_PE_omit || (enc & 0x80u) != 0) {
        return false;
    }
    uint64_t raw;
    size_t n;
    switch (enc & 0x0fu) {
    case 0x00: case 0x04: case 0x0c: n = 8; break;
    case 0x03: case 0x0b: n = 4; break;
    case 0x02: case 0x0a: n = 2; break;
    case 0x01: case 0x09: {
        // LEB128: sign-extend the signed form.
        size_t start = *pos;
        if (!eh_uleb(p, end, pos, &raw)) {
            return false;
        }
        unsigned bits = (unsigned)(*pos - start) * 7u;
        if ((enc & 0x0fu) == 0x09 && bits < 64
                && (raw >> (bits - 1)) & 1u) {
            raw |= ~(uint64_t)0 << bits;
        }
        n = 0;
        break;
    }
    default:
        return false;
    }
    if (n != 0) {
        if (end - *pos < n) {
            return false;
        }
        raw = 0;
        memcpy(&raw, p + *pos, n);
        if ((enc & 0x08u) != 0 && n < 8 && ((raw >> (n * 8 - 1)) & 1u)) {
            raw |= ~(uint64_t)0 << (n * 8);     // sdata2/sdata4
        }
        *pos += n;
    }
    switch (enc & 0x70u) {
    case 0x00:
        *v = raw;
        return true;
    case DW_EH_PE_pcrel:
        *v = field_va + raw;
        return true;
    default:
        return false;
    }
}

// The FDE pointer encoding of the CIE at offset cie in buf, or
// DW_EH_PE_omit when it cannot be read.
static unsigned eh_cie_encoding(const uint8_t *buf, size_t size, size_t cie)
{
    if (cie > size || size - cie < 9) {
        return DW_EH_PE_omit;
    }
    uint32_t len32;
    memcpy(&len32, buf + cie, 4);
    size_t pos = cie + 4;
    uint64_t len = len32;
    if (len32 == 0xffffffffu) {
        if (size - pos < 8) {
            return DW_EH_PE_omit;
        }
        memcpy(&len, buf + pos, 8);
        pos += 8;
    }
    if (len > size - pos || len < 5) {
        return DW_EH_PE_omit;
    }
    size_t end = pos + (size_t)len;
    uint32_t id;
    memcpy(&id, buf + pos, 4);
    if (id != 0) {
        return DW_EH_PE_omit;
    }
    pos += 4;
    uint8_t version = buf[pos++];
    const char *aug = (const char *)buf + pos;
    const uint8_t *nul = memchr(buf + pos, 0, end - pos);
    if (nul == NULL) {
        return DW_EH_PE_omit;
    }
    size_t auglen = (size_t)(nul - (buf + pos));
    pos += auglen + 1;
    if (aug[0] != 'z') {
        // No augmentation data: absolute pointers, unless GCC's
        // pre-"z" "eh" form, which nothing current emits.
        return auglen == 0 ? 0x00u : DW_EH_PE_omit;
    }
    uint64_t skip;
    if (!eh_uleb(buf, end, &pos, &skip)                 // code alignment
            || !eh_uleb(buf, end, &pos, &skip)) {       // data alignment
        return DW_EH_PE_omit;
    }
    if (version == 1) {
        pos++;                                          // return register
    } else if (!eh_uleb(buf, end, &pos, &skip)) {
        return DW_EH_PE_omit;
    }
    uint64_t datalen;
    if (!eh_uleb(buf, end, &pos, &datalen) || datalen > end - pos) {
        return DW_EH_PE_omit;
    }
    size_t dend = pos + (size_t)datalen;
    for (size_t a = 1; a < auglen && pos < dend; a++) {
        switch (aug[a]) {
        case 'R':
            return buf[pos];
        case 'L':
            pos++;
            break;
        case 'P': {
            unsigned penc = buf[pos++];
            uint64_t ignored;
            if (!eh_pointer(buf, dend, &pos, penc & 0x0fu, 0, &ignored)) {
                return DW_EH_PE_omit;
            }
            break;
        }
        case 'S': case 'B': case 'G':
            break;                                      // no data
        default:
            return DW_EH_PE_omit;
        }
    }
    return 0x00u;                                       // no 'R': absolute
}

struct fde_range {
    uint64_t lo;
    uint64_t hi;
};

static int fde_range_cmp(const void *a, const void *b)
{
    const struct fde_range *x = a, *y = b;
    return x->lo < y->lo ? -1 : x->lo > y->lo ? 1 : 0;
}

// The sorted, deduplicated initial locations of the FDEs in the
// binary's .eh_frame, found by name, and in *covered (when not NULL)
// how many bytes their ranges cover together. *n is 0 when there is
// none, and false is returned only on allocation failure. A
// zero-length FDE or one at address 0 (a discarded function's
// leftover) is dropped.
static bool elf_fde_starts(FILE *f, const Elf64_Shdr *sh, uint64_t shnum,
                           const char *shstr, uint64_t shstrsize,
                           uint64_t file_size, uint64_t **out, size_t *n,
                           uint64_t *covered)
{
    *out = NULL;
    *n = 0;
    if (covered != NULL) {
        *covered = 0;
    }
    if (shstr == NULL) {
        return true;
    }
    const Elf64_Shdr *eh = NULL;
    for (uint64_t i = 0; i < shnum; i++) {
        if (sh[i].sh_type == SHT_PROGBITS && sh[i].sh_name < shstrsize
                && strcmp(shstr + sh[i].sh_name, ".eh_frame") == 0) {
            eh = &sh[i];
            break;
        }
    }
    if (eh == NULL) {
        return true;
    }
    uint8_t *buf = load_section(f, eh, file_size);
    if (buf == NULL) {
        return true;
    }
    size_t size = (size_t)eh->sh_size;
    struct fde_range *r = NULL;
    size_t nr = 0, cap = 0;
    size_t off = 0;
    size_t cached_cie = SIZE_MAX;
    unsigned cached_enc = DW_EH_PE_omit;
    bool ok = true;
    while (ok && size - off >= 8) {
        uint32_t len32;
        memcpy(&len32, buf + off, 4);
        if (len32 == 0) {
            break;
        }
        size_t pos = off + 4;
        uint64_t len = len32;
        if (len32 == 0xffffffffu) {
            if (size - pos < 8) {
                break;
            }
            memcpy(&len, buf + pos, 8);
            pos += 8;
        }
        if (len > size - pos || len < 4) {
            break;
        }
        size_t end = pos + (size_t)len;
        uint32_t id;
        memcpy(&id, buf + pos, 4);
        if (id != 0 && id <= pos) {
            size_t cie = pos - id;
            if (cie != cached_cie) {
                cached_cie = cie;
                cached_enc = eh_cie_encoding(buf, size, cie);
            }
            size_t q = pos + 4;
            uint64_t begin, range;
            if (cached_enc != DW_EH_PE_omit
                    && eh_pointer(buf, end, &q, cached_enc,
                                  eh->sh_addr + q, &begin)
                    && eh_pointer(buf, end, &q, cached_enc & 0x0fu, 0,
                                  &range)
                    && range != 0 && begin != 0) {
                if (nr == cap) {
                    size_t ncap = cap == 0 ? 256 : cap * 2;
                    struct fde_range *nv = realloc(r, ncap * sizeof(*r));
                    ok = nv != NULL;
                    if (ok) {
                        r = nv;
                        cap = ncap;
                    }
                }
                if (ok) {
                    r[nr].lo = begin;
                    r[nr].hi = begin + range < begin ? UINT64_MAX
                                                     : begin + range;
                    nr++;
                }
            }
        }
        off = end;
    }
    free(buf);
    if (ok && nr > 0) {
        *out = malloc(nr * sizeof(**out));
        ok = *out != NULL;
    }
    if (!ok) {
        free(r);
        return false;
    }
    qsort(r, nr, sizeof(*r), fde_range_cmp);
    uint64_t cov = 0, lo = 0, hi = 0;
    for (size_t i = 0; i < nr; i++) {
        if (*n == 0 || r[i].lo != (*out)[*n - 1]) {
            (*out)[(*n)++] = r[i].lo;
        }
        if (i == 0 || r[i].lo > hi) {
            cov += hi - lo;
            lo = r[i].lo;
            hi = r[i].hi;
        } else if (r[i].hi > hi) {
            hi = r[i].hi;
        }
    }
    cov += hi - lo;
    free(r);
    if (covered != NULL) {
        *covered = cov;
    }
    return true;
}

// === Unwind rows from .eh_frame ===
//
// The correctness audit compares what the unwind tables say of each
// function's frame with what its code does, and for that the call
// frame instructions have to be run: the CIE's, which set the rules a
// function starts with, and then the FDE's, each DW_CFA_advance_loc
// closing a row. Three things are kept of a row: the CFA when it is a
// register plus an offset, the rule for x30, and whether
// DW_CFA_AARCH64_negate_ra_state has an odd count behind it.

struct eh_cie {
    bool ok;
    bool signal;                // 'S': a signal trampoline's frame
    unsigned enc;               // the FDE pointer encoding
    bool has_z;
    uint64_t code_align;
    int64_t data_align;
    uint64_t ra_reg;
    size_t insns, end;          // the initial instructions
};

static bool eh_sleb(const uint8_t *p, size_t end, size_t *pos, int64_t *v)
{
    uint64_t r = 0;
    unsigned shift = 0;
    while (*pos < end) {
        uint8_t b = p[(*pos)++];
        if (shift < 64) {
            r |= (uint64_t)(b & 0x7fu) << shift;
        }
        shift += 7;
        if ((b & 0x80u) == 0) {
            if (shift < 64 && (b & 0x40u) != 0) {
                r |= ~(uint64_t)0 << shift;
            }
            *v = (int64_t)r;
            return true;
        }
    }
    return false;
}

static struct eh_cie eh_cie_parse(const uint8_t *buf, size_t size, size_t cie)
{
    struct eh_cie c = { 0 };
    if (cie > size || size - cie < 9) {
        return c;
    }
    uint32_t len32;
    memcpy(&len32, buf + cie, 4);
    size_t pos = cie + 4;
    uint64_t len = len32;
    if (len32 == 0xffffffffu) {
        if (size - pos < 8) {
            return c;
        }
        memcpy(&len, buf + pos, 8);
        pos += 8;
    }
    if (len > size - pos || len < 5) {
        return c;
    }
    size_t end = pos + (size_t)len;
    uint32_t id;
    memcpy(&id, buf + pos, 4);
    if (id != 0) {
        return c;
    }
    pos += 4;
    uint8_t version = buf[pos++];
    const char *aug = (const char *)buf + pos;
    const uint8_t *nul = memchr(buf + pos, 0, end - pos);
    if (nul == NULL) {
        return c;
    }
    size_t auglen = (size_t)(nul - (buf + pos));
    pos += auglen + 1;
    if (auglen != 0 && aug[0] != 'z') {
        return c;
    }
    if (!eh_uleb(buf, end, &pos, &c.code_align)
            || !eh_sleb(buf, end, &pos, &c.data_align)) {
        return c;
    }
    if (version == 1) {
        if (pos >= end) {
            return c;
        }
        c.ra_reg = buf[pos++];
    } else if (!eh_uleb(buf, end, &pos, &c.ra_reg)) {
        return c;
    }
    c.enc = 0x00u;
    if (auglen != 0) {
        c.has_z = true;
        uint64_t datalen;
        if (!eh_uleb(buf, end, &pos, &datalen) || datalen > end - pos) {
            return c;
        }
        size_t dend = pos + (size_t)datalen;
        for (size_t a = 1; a < auglen && pos <= dend; a++) {
            switch (aug[a]) {
            case 'R':
                if (pos >= dend) {
                    return c;
                }
                c.enc = buf[pos++];
                break;
            case 'L':
                pos++;
                break;
            case 'P': {
                if (pos >= dend) {
                    return c;
                }
                unsigned penc = buf[pos++];
                uint64_t ignored;
                if (!eh_pointer(buf, dend, &pos, penc & 0x0fu, 0,
                                &ignored)) {
                    return c;
                }
                break;
            }
            case 'S':
                c.signal = true;
                break;
            case 'B': case 'G':
                break;
            default:
                return c;
            }
        }
        pos = dend;
    }
    c.insns = pos;
    c.end = end;
    c.ok = true;
    return c;
}

// The rules kept: the CFA, and for x19..x30 (index register - 19,
// x30 last) an ARMLINT_UNWIND_RA_* rule with its offset.
#define EH_REGS 12
struct eh_rules {
    int64_t cfa_offset;
    int64_t offset[EH_REGS];
    uint8_t rule[EH_REGS];
    uint8_t cfa_reg;
    uint8_t ra_signed;
};

// A factored offset times the data alignment factor. A corrupt table
// can make the product overflow; it wraps, and the row then fails the
// range check that every offset gets.
static int64_t eh_scale(int64_t value, int64_t factor)
{
    return (int64_t)((uint64_t)value * (uint64_t)factor);
}

static void eh_set(struct eh_rules *r, uint64_t reg, unsigned rule,
                   int64_t offset)
{
    if (reg >= 19 && reg <= 30) {
        r->rule[reg - 19] = (uint8_t)rule;
        r->offset[reg - 19] = offset;
    }
}

// DW_CFA_restore: back to what the CIE's instructions left.
static void eh_restore(struct eh_rules *r, uint64_t reg,
                       const struct eh_rules *initial)
{
    if (reg >= 19 && reg <= 30) {
        eh_set(r, reg, initial != NULL ? initial->rule[reg - 19]
                                       : ARMLINT_UNWIND_RA_SAME,
               initial != NULL ? initial->offset[reg - 19] : 0);
    }
}

struct eh_rows {
    armlint_unwind_row *v;
    size_t n, cap;
    bool oom;
};

static void eh_row(struct eh_rows *rows, uint64_t vaddr, uint64_t fde,
                   const struct eh_rules *r)
{
    if (rows->n == rows->cap) {
        size_t ncap = rows->cap == 0 ? 1024 : rows->cap * 2;
        armlint_unwind_row *nv = realloc(rows->v, ncap * sizeof(*nv));
        if (nv == NULL) {
            rows->oom = true;
            return;
        }
        rows->v = nv;
        rows->cap = ncap;
    }
    armlint_unwind_row *row = &rows->v[rows->n++];
    memset(row, 0, sizeof(*row));
    row->vaddr = vaddr;
    row->fde = fde;
    if (r != NULL) {
        bool fits = r->cfa_offset >= INT32_MIN / 2
            && r->cfa_offset <= INT32_MAX / 2;
        row->cfa_reg = fits ? r->cfa_reg : ARMLINT_UNWIND_CFA_OTHER;
        row->cfa_offset = fits ? (int32_t)r->cfa_offset : 0;
        int64_t ra = r->offset[30 - 19];
        fits = ra >= INT32_MIN / 2 && ra <= INT32_MAX / 2;
        row->ra_rule = fits ? r->rule[30 - 19] : ARMLINT_UNWIND_RA_OTHER;
        row->ra_offset = fits ? (int32_t)ra : 0;
        row->ra_signed = r->ra_signed;
        for (unsigned i = 0; i < 11; i++) {
            int64_t off = r->offset[i];
            bool small = off >= INT16_MIN && off <= INT16_MAX;
            unsigned rule = small ? r->rule[i] : ARMLINT_UNWIND_RA_OTHER;
            row->reg_rules |= (uint32_t)rule << (2 * i);
            row->reg_offset[i] = small ? (int16_t)off : 0;
        }
    }
}

// Run the call frame instructions in buf[pos, end) over *r. With rows
// not NULL, the program is an FDE's: each advance emits the row that
// just ended, and *loc is where the next begins. initial is the state
// DW_CFA_restore returns x30 to. False on an opcode not understood,
// after which the rules cannot be trusted.
static bool eh_run(const uint8_t *buf, size_t pos, size_t end,
                   const struct eh_cie *cie, struct eh_rules *r,
                   const struct eh_rules *initial, struct eh_rows *rows,
                   uint64_t fde, uint64_t *loc, uint64_t hi)
{
    struct eh_rules stack[8];
    unsigned depth = 0;
    while (pos < end) {
        uint8_t op = buf[pos++];
        uint64_t u, u2;
        int64_t sv;
        uint64_t advance = 0;
        bool advanced = false;
        unsigned high = op & 0xC0u, low = op & 0x3Fu;
        if (high == 0x40u) {                            // advance_loc
            advance = low;
            advanced = true;
        } else if (high == 0x80u) {                     // offset
            if (!eh_uleb(buf, end, &pos, &u)) {
                return false;
            }
            eh_set(r, low, ARMLINT_UNWIND_RA_OFFSET,
                   eh_scale((int64_t)u, cie->data_align));
        } else if (high == 0xC0u) {                     // restore
            eh_restore(r, low, initial);
        } else {
            switch (op) {
            case 0x00:                                  // nop
                break;
            case 0x02:                                  // advance_loc1
                if (end - pos < 1) {
                    return false;
                }
                advance = buf[pos];
                pos += 1;
                advanced = true;
                break;
            case 0x03: {                                // advance_loc2
                uint16_t d;
                if (end - pos < 2) {
                    return false;
                }
                memcpy(&d, buf + pos, 2);
                pos += 2;
                advance = d;
                advanced = true;
                break;
            }
            case 0x04: {                                // advance_loc4
                uint32_t d;
                if (end - pos < 4) {
                    return false;
                }
                memcpy(&d, buf + pos, 4);
                pos += 4;
                advance = d;
                advanced = true;
                break;
            }
            case 0x05: case 0x11:                       // offset_extended(_sf)
                if (!eh_uleb(buf, end, &pos, &u)) {
                    return false;
                }
                if (op == 0x05) {
                    if (!eh_uleb(buf, end, &pos, &u2)) {
                        return false;
                    }
                    sv = (int64_t)u2;
                } else if (!eh_sleb(buf, end, &pos, &sv)) {
                    return false;
                }
                eh_set(r, u, ARMLINT_UNWIND_RA_OFFSET, eh_scale(sv, cie->data_align));
                break;
            case 0x06:                                  // restore_extended
                if (!eh_uleb(buf, end, &pos, &u)) {
                    return false;
                }
                eh_restore(r, u, initial);
                break;
            case 0x07:                                  // undefined
                if (!eh_uleb(buf, end, &pos, &u)) {
                    return false;
                }
                eh_set(r, u, ARMLINT_UNWIND_RA_OTHER, 0);
                break;
            case 0x08:                                  // same_value
                if (!eh_uleb(buf, end, &pos, &u)) {
                    return false;
                }
                eh_set(r, u, ARMLINT_UNWIND_RA_SAME, 0);
                break;
            case 0x09:                                  // register
                if (!eh_uleb(buf, end, &pos, &u)
                        || !eh_uleb(buf, end, &pos, &u2)) {
                    return false;
                }
                eh_set(r, u, ARMLINT_UNWIND_RA_OTHER, 0);
                break;
            case 0x0a:                                  // remember_state
                if (depth == sizeof(stack) / sizeof(stack[0])) {
                    return false;
                }
                stack[depth++] = *r;
                break;
            case 0x0b:                                  // restore_state
                if (depth == 0) {
                    return false;
                }
                *r = stack[--depth];
                break;
            case 0x0c: case 0x12:                       // def_cfa(_sf)
                if (!eh_uleb(buf, end, &pos, &u)) {
                    return false;
                }
                if (op == 0x0c) {
                    if (!eh_uleb(buf, end, &pos, &u2)) {
                        return false;
                    }
                    sv = (int64_t)u2;
                } else {
                    if (!eh_sleb(buf, end, &pos, &sv)) {
                        return false;
                    }
                    sv = eh_scale(sv, cie->data_align);
                }
                r->cfa_reg = u < 32 ? (uint8_t)u : ARMLINT_UNWIND_CFA_OTHER;
                r->cfa_offset = sv;
                break;
            case 0x0d:                                  // def_cfa_register
                if (!eh_uleb(buf, end, &pos, &u)) {
                    return false;
                }
                if (r->cfa_reg != ARMLINT_UNWIND_CFA_OTHER) {
                    r->cfa_reg = u < 32 ? (uint8_t)u
                                        : ARMLINT_UNWIND_CFA_OTHER;
                }
                break;
            case 0x0e:                                  // def_cfa_offset
                if (!eh_uleb(buf, end, &pos, &u)) {
                    return false;
                }
                r->cfa_offset = (int64_t)u;
                break;
            case 0x13:                                  // def_cfa_offset_sf
                if (!eh_sleb(buf, end, &pos, &sv)) {
                    return false;
                }
                r->cfa_offset = eh_scale(sv, cie->data_align);
                break;
            case 0x0f:                                  // def_cfa_expression
                if (!eh_uleb(buf, end, &pos, &u) || u > end - pos) {
                    return false;
                }
                pos += (size_t)u;
                r->cfa_reg = ARMLINT_UNWIND_CFA_OTHER;
                break;
            case 0x10: case 0x16:                       // (val_)expression
                if (!eh_uleb(buf, end, &pos, &u)
                        || !eh_uleb(buf, end, &pos, &u2)
                        || u2 > end - pos) {
                    return false;
                }
                {
                    // DW_OP_breg31 <offset> alone: the slot is at an
                    // offset from sp as it is at unwind time.
                    size_t e = pos + 1;
                    int64_t off;
                    if (op == 0x10 && u2 >= 2 && buf[pos] == 0x8fu
                            && eh_sleb(buf, pos + (size_t)u2, &e, &off)
                            && e == pos + (size_t)u2) {
                        eh_set(r, u, ARMLINT_UNWIND_RA_SP_OFFSET, off);
                    } else {
                        eh_set(r, u, ARMLINT_UNWIND_RA_OTHER, 0);
                    }
                }
                pos += (size_t)u2;
                break;
            case 0x14: case 0x15:                       // val_offset(_sf)
                if (!eh_uleb(buf, end, &pos, &u)
                        || (op == 0x14 ? !eh_uleb(buf, end, &pos, &u2)
                                       : !eh_sleb(buf, end, &pos, &sv))) {
                    return false;
                }
                eh_set(r, u, ARMLINT_UNWIND_RA_OTHER, 0);
                break;
            case 0x2d:                  // AARCH64_negate_ra_state
                r->ra_signed ^= 1u;
                break;
            case 0x2e:                                  // GNU_args_size
                if (!eh_uleb(buf, end, &pos, &u)) {
                    return false;
                }
                break;
            default:
                return false;
            }
        }
        if (advanced) {
            if (rows == NULL) {
                return false;       // a CIE's instructions do not advance
            }
            uint64_t next = *loc + advance * cie->code_align;
            if (next < *loc || next > hi) {
                return false;
            }
            if (next != *loc) {
                eh_row(rows, *loc, fde, r);
                *loc = next;
            }
        }
    }
    return true;
}

static int unwind_row_cmp(const void *a, const void *b)
{
    const armlint_unwind_row *x = a, *y = b;
    if (x->vaddr != y->vaddr) {
        return x->vaddr < y->vaddr ? -1 : 1;
    }
    // A row that ends a range before one that starts at its end.
    return (x->fde != 0) - (y->fde != 0);
}

// The unwind rows of the binary's .eh_frame, sorted for
// armlint_summary_set_unwind; *n is 0 when there is none. An FDE
// whose instructions are not all understood contributes no row, nor
// does a signal frame's.
static armlint_unwind_row *elf_unwind_rows(FILE *f, const Elf64_Shdr *sh,
                                           uint64_t shnum, const char *shstr,
                                           uint64_t shstrsize,
                                           uint64_t file_size, size_t *n)
{
    *n = 0;
    if (shstr == NULL) {
        return NULL;
    }
    const Elf64_Shdr *eh = NULL;
    for (uint64_t i = 0; i < shnum; i++) {
        if (sh[i].sh_type == SHT_PROGBITS && sh[i].sh_name < shstrsize
                && strcmp(shstr + sh[i].sh_name, ".eh_frame") == 0) {
            eh = &sh[i];
            break;
        }
    }
    if (eh == NULL) {
        return NULL;
    }
    uint8_t *buf = load_section(f, eh, file_size);
    if (buf == NULL) {
        return NULL;
    }
    size_t size = (size_t)eh->sh_size;
    struct eh_rows rows = { NULL, 0, 0, false };
    size_t off = 0;
    size_t cached = SIZE_MAX;
    struct eh_cie cie = { 0 };
    struct eh_rules initial = { 0 };
    bool initial_ok = false;
    while (!rows.oom && size - off >= 8) {
        uint32_t len32;
        memcpy(&len32, buf + off, 4);
        if (len32 == 0) {
            break;
        }
        size_t pos = off + 4;
        uint64_t len = len32;
        if (len32 == 0xffffffffu) {
            if (size - pos < 8) {
                break;
            }
            memcpy(&len, buf + pos, 8);
            pos += 8;
        }
        if (len > size - pos || len < 4) {
            break;
        }
        size_t end = pos + (size_t)len;
        uint32_t id;
        memcpy(&id, buf + pos, 4);
        off = end;
        if (id == 0 || id > pos) {
            continue;
        }
        size_t at = pos - id;
        if (at != cached) {
            cached = at;
            cie = eh_cie_parse(buf, size, at);
            memset(&initial, 0, sizeof(initial));
            initial.cfa_reg = ARMLINT_UNWIND_CFA_OTHER;
            initial_ok = cie.ok && !cie.signal && cie.ra_reg == 30
                && cie.code_align != 0
                && eh_run(buf, cie.insns, cie.end, &cie, &initial, NULL,
                          NULL, 0, NULL, 0);
        }
        if (!initial_ok) {
            continue;
        }
        size_t q = pos + 4;
        uint64_t begin, range;
        if (!eh_pointer(buf, end, &q, cie.enc, eh->sh_addr + q, &begin)
                || !eh_pointer(buf, end, &q, cie.enc & 0x0fu, 0, &range)
                || range == 0 || begin == 0 || begin + range < begin) {
            continue;
        }
        if (cie.has_z) {
            uint64_t datalen;
            if (!eh_uleb(buf, end, &q, &datalen) || datalen > end - q) {
                continue;
            }
            q += (size_t)datalen;
        }
        struct eh_rules r = initial;
        uint64_t loc = begin;
        size_t first = rows.n;
        if (eh_run(buf, q, end, &cie, &r, &initial, &rows, begin, &loc,
                   begin + range)) {
            eh_row(&rows, loc, begin, &r);
            eh_row(&rows, begin + range, 0, NULL);
        } else {
            rows.n = first;
        }
    }
    free(buf);
    if (rows.oom || rows.n == 0) {
        free(rows.v);
        return NULL;
    }
    qsort(rows.v, rows.n, sizeof(*rows.v), unwind_row_cmp);
    *n = rows.n;
    return rows.v;
}

// Whether a section name is the PLT glue the scans skip: .plt, .iplt,
// and the CET/BTI-era .plt.* variants.
static bool elf_is_plt(const char *name)
{
    return strcmp(name, ".plt") == 0 || strcmp(name, ".iplt") == 0
        || strncmp(name, ".plt.", 5) == 0;
}

// The bytes of code a scan reads: the executable sections' but the
// PLT's, the denominator of the FDEs' coverage.
static uint64_t elf_code_bytes(const Elf64_Shdr *sh, uint64_t shnum,
                               const char *shstr, uint64_t shstrsize)
{
    uint64_t total = 0;
    for (uint64_t i = 0; i < shnum; i++) {
        if (sh[i].sh_type == SHT_PROGBITS && (sh[i].sh_flags & SHF_EXECINSTR)
                && !(shstr != NULL && sh[i].sh_name < shstrsize
                     && elf_is_plt(shstr + sh[i].sh_name))) {
            total += sh[i].sh_size;
        }
    }
    return total;
}

// The AArch64 feature word of the GNU property note (an
// NT_GNU_PROPERTY_TYPE_0 note named "GNU"), or 0 when no note carries
// one, which *present (when not NULL) tells apart from a word of 0.
// Property notes are 8-aligned in ELF64; other note sections
// (build-id) use 4, hence the per-section alignment. Each property is
// {u32 pr_type, u32 pr_datasz, data padded to 8}.
static uint32_t elf_aarch64_feature_1_and(FILE *f, const Elf64_Shdr *sh,
                                          uint64_t shnum, uint64_t file_size,
                                          bool *present)
{
    uint32_t feat = 0;
    bool found = false;
    for (uint64_t i = 0; i < shnum && !found; ++i) {
        if (sh[i].sh_type != SHT_NOTE) {
            continue;
        }
        uint8_t *buf = load_section(f, &sh[i], file_size);
        if (buf == NULL) {
            continue;
        }
        uint64_t size = sh[i].sh_size;
        uint64_t align = sh[i].sh_addralign == 8 ? 8 : 4;
        uint64_t off = 0;
        while (off + sizeof(Elf64_Nhdr) <= size) {
            Elf64_Nhdr nh;
            memcpy(&nh, buf + off, sizeof(nh));
            uint64_t name_off = off + sizeof(nh);
            uint64_t desc_off = (name_off + nh.n_namesz + align - 1)
                & ~(align - 1);
            if (desc_off > size || nh.n_descsz > size - desc_off
                    || nh.n_namesz > size - name_off) {
                break;      // malformed: stop parsing this section
            }
            if (nh.n_type == NT_GNU_PROPERTY_TYPE_0 && nh.n_namesz == 4
                    && memcmp(buf + name_off, "GNU", 4) == 0) {
                uint64_t p = desc_off;
                uint64_t dend = desc_off + nh.n_descsz;
                while (p + 8 <= dend) {
                    uint32_t pr_type, pr_datasz;
                    memcpy(&pr_type, buf + p, 4);
                    memcpy(&pr_datasz, buf + p + 4, 4);
                    if (pr_datasz > dend - (p + 8)) {
                        break;
                    }
                    if (!found
                            && pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND
                            && pr_datasz >= 4) {
                        memcpy(&feat, buf + p + 8, 4);
                        found = true;
                    }
                    p += 8 + (((uint64_t)pr_datasz + 7) & ~(uint64_t)7);
                }
            }
            off = (desc_off + nh.n_descsz + align - 1) & ~(align - 1);
        }
        free(buf);
    }
    if (present != NULL) {
        *present = found;
    }
    return feat;
}

// Resolve one RELR-relocated slot: the packed format encodes only
// WHERE a relative relocation applies; its target is the slot's raw
// link-time value, read here from whichever section holds the slot.
// Slots arrive sorted, so the single-section cache almost always
// hits. Returns false only on allocation failure; a slot outside any
// loadable section, an unreadable section, and a 0/-1 sentinel value
// are skipped.
static bool bti_relr_slot(FILE *f, const Elf64_Shdr *sh, uint64_t shnum,
                          uint64_t file_size, uint64_t where,
                          uint64_t *cache_i, uint8_t **cache,
                          struct bti_targets *targets)
{
    if (*cache_i >= shnum || where < sh[*cache_i].sh_addr
            || where - sh[*cache_i].sh_addr > sh[*cache_i].sh_size - 8) {
        free(*cache);
        *cache = NULL;
        *cache_i = shnum;
        for (uint64_t i = 0; i < shnum; ++i) {
            if ((sh[i].sh_flags & SHF_ALLOC) && sh[i].sh_type != SHT_NOBITS
                    && sh[i].sh_size >= 8 && where >= sh[i].sh_addr
                    && where - sh[i].sh_addr <= sh[i].sh_size - 8) {
                *cache = load_section(f, &sh[i], file_size);
                if (*cache == NULL) {
                    return true;
                }
                *cache_i = i;
                break;
            }
        }
        if (*cache_i >= shnum) {
            return true;
        }
    }
    uint64_t value;
    memcpy(&value, *cache + (where - sh[*cache_i].sh_addr), 8);
    if (value == 0 || value == UINT64_MAX) {
        return true;
    }
    return bti_push(targets, value, 0, BTI_ADDR);
}

// Name a target: by its recorded dynsym index, or by reverse value
// lookup for targets evidenced without a symbol. NULL when nothing
// matches.
static const char *bti_sym_name(const Elf64_Sym *dynsym, size_t ndynsym,
                                const char *dynstr, uint64_t dynstr_size,
                                uint32_t symi, uint64_t va)
{
    if (dynstr == NULL) {
        return NULL;
    }
    if (symi == 0) {
        for (size_t s = 1; s < ndynsym; ++s) {
            unsigned st = dynsym[s].st_info & 0xfu;
            if ((st == STT_FUNC || st == STT_GNU_IFUNC)
                    && dynsym[s].st_shndx != SHN_UNDEF
                    && dynsym[s].st_value == va) {
                symi = (uint32_t)s;
                break;
            }
        }
        if (symi == 0) {
            return NULL;
        }
    }
    if (symi >= ndynsym || dynsym[symi].st_name == 0
            || dynsym[symi].st_name >= dynstr_size) {
        return NULL;
    }
    return dynstr + dynsym[symi].st_name;
}

// === The libraries a program loads, -L ===
//
// glibc maps each object PROT_BTI by its own property note, so a
// library without the BTI marker runs unguarded beside guarded ones.
// GCS is the process's: the kernel enables one shadow stack per thread,
// and under glibc.cpu.aarch64_gcs=2 ("optional") a single object
// without the GCS marker keeps it off for everything, while =1
// ("enforced") refuses to start. Whether a program could run under
// GCS is therefore a question about every object the loader maps,
// which the survey answered with ldd and readelf -n: 67 of Fedora 45's
// 117 user-space binaries lacked the marker or loaded an object that
// did. Given the directories to look in, -b answers it itself,
// following DT_NEEDED breadth-first as ld.so does: the needing
// object's DT_RUNPATH (or, without one, DT_RPATH) entries that start
// with $ORIGIN, expanded to its own directory, then each -L directory,
// taking the first AArch64 ELF64 file of that name and skipping any
// other (an x86-64 host's /usr/lib64 holds the wrong architecture's
// libraries under the same names, which ld.so skips too). The program
// interpreter (PT_INTERP) is looked up by its base name the same way.
// A name is loaded once: like _dl_map_object, the walk takes a name
// that an object already loaded answers to -- the one it was needed
// by, or its DT_SONAME, the program's own included -- to be that
// object. On Fedora 45, libharfbuzz.so.0 and libfreetype.so.6 need
// each other, and -L on either lists the other once and not itself:
// 12 libraries, as ldd lists. Each object is searched for when a name
// first reaches it, so its soname answers every later name, as in
// ld.so. A run-path entry that is not relative to $ORIGIN names a
// directory of the system the binary was built for, not necessarily
// of this one, and is not searched: -L says where that system's
// libraries are.

#define SHT_DYNAMIC 6
#define DT_NULL     0
#define DT_NEEDED   1
#define DT_SONAME   14
#define DT_RPATH    15
#define DT_RUNPATH  29

// The -L directories, in command-line order.
static const char **g_libpath = NULL;
static size_t g_nlibpath = 0;

struct elf_deps {
    char **needed;      // DT_NEEDED names, in order
    size_t nneeded;
    char *runpath;      // DT_RUNPATH, else DT_RPATH; NULL for none
    char *interp;       // PT_INTERP, NULL for none
    char *soname;       // DT_SONAME, NULL for none
};

static void elf_deps_free(struct elf_deps *d)
{
    for (size_t i = 0; i < d->nneeded; i++) {
        free(d->needed[i]);
    }
    free(d->needed);
    free(d->runpath);
    free(d->interp);
    free(d->soname);
    memset(d, 0, sizeof(*d));
}

static char *str_dup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p != NULL) {
        memcpy(p, s, n);
    }
    return p;
}

// Read an AArch64 ELF64 file's dependencies and AArch64 feature word.
// False when f is not one (wrong class, byte order or machine), which a
// search then skips; an unreadable .dynamic yields no dependencies.
static bool elf_read_deps(FILE *f, uint64_t file_size, struct elf_deps *d,
                          uint32_t *feat)
{
    memset(d, 0, sizeof(*d));
    *feat = 0;
    Elf64_Ehdr eh;
    if (!read_at(f, 0, &eh, sizeof(eh))
            || memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0
            || eh.e_ident[EI_CLASS] != ELFCLASS64
            || eh.e_ident[EI_DATA] != ELFDATA2LSB
            || eh.e_machine != EM_AARCH64) {
        return false;
    }
    if (eh.e_shnum == 0 || eh.e_shoff > file_size
            || eh.e_shnum > (file_size - eh.e_shoff) / sizeof(Elf64_Shdr)) {
        return true;
    }
    Elf64_Shdr *sh = malloc((size_t)eh.e_shnum * sizeof(*sh));
    if (sh == NULL || !read_at(f, (long)eh.e_shoff, sh,
                               (size_t)eh.e_shnum * sizeof(*sh))) {
        free(sh);
        return true;
    }
    *feat = elf_aarch64_feature_1_and(f, sh, eh.e_shnum, file_size, NULL);
    for (uint16_t i = 0; i < eh.e_shnum; i++) {
        if (sh[i].sh_type != SHT_DYNAMIC || sh[i].sh_link >= eh.e_shnum) {
            continue;
        }
        uint8_t *dyn = load_section(f, &sh[i], file_size);
        char *str = (char *)load_section(f, &sh[sh[i].sh_link], file_size);
        uint64_t strsz = sh[sh[i].sh_link].sh_size;
        if (dyn != NULL && str != NULL && strsz > 0) {
            str[strsz - 1] = '\0';
            const char *rpath = NULL, *runpath = NULL, *soname = NULL;
            size_t cap = 0;
            for (uint64_t o = 0; o + 16 <= sh[i].sh_size; o += 16) {
                int64_t tag;
                uint64_t val;
                memcpy(&tag, dyn + o, 8);
                memcpy(&val, dyn + o + 8, 8);
                if (tag == DT_NULL) {
                    break;
                }
                if (val >= strsz) {
                    continue;
                }
                if (tag == DT_NEEDED) {
                    if (d->nneeded == cap) {
                        size_t ncap = cap == 0 ? 8 : cap * 2;
                        char **nv = realloc(d->needed, ncap * sizeof(*nv));
                        if (nv == NULL) {
                            break;
                        }
                        d->needed = nv;
                        cap = ncap;
                    }
                    char *name = str_dup(str + val);
                    if (name == NULL) {
                        break;
                    }
                    d->needed[d->nneeded++] = name;
                } else if (tag == DT_RUNPATH) {
                    runpath = str + val;
                } else if (tag == DT_RPATH) {
                    rpath = str + val;
                } else if (tag == DT_SONAME) {
                    soname = str + val;
                }
            }
            const char *rp = runpath != NULL ? runpath : rpath;
            if (rp != NULL) {
                d->runpath = str_dup(rp);
            }
            if (soname != NULL) {
                d->soname = str_dup(soname);
            }
        }
        free(dyn);
        free(str);
        break;
    }
    free(sh);
    if (eh.e_phoff != 0 && eh.e_phentsize == sizeof(Elf64_Phdr)
            && eh.e_phoff <= file_size
            && eh.e_phnum <= (file_size - eh.e_phoff) / sizeof(Elf64_Phdr)) {
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            Elf64_Phdr ph;
            if (!read_at(f, (long)(eh.e_phoff + i * sizeof(ph)), &ph,
                         sizeof(ph))) {
                break;
            }
            if (ph.p_type == PT_INTERP && ph.p_filesz > 1
                    && ph.p_filesz < 4096 && ph.p_offset <= file_size
                    && ph.p_filesz <= file_size - ph.p_offset) {
                d->interp = malloc(ph.p_filesz + 1);
                if (d->interp != NULL
                        && !read_at(f, (long)ph.p_offset, d->interp,
                                    ph.p_filesz)) {
                    free(d->interp);
                    d->interp = NULL;
                } else if (d->interp != NULL) {
                    d->interp[ph.p_filesz] = '\0';
                }
                break;
            }
        }
    }
    return true;
}

// One object the walk reached: name as the needing object spelled it,
// path where it was found (NULL when nowhere), and its feature word.
struct loaded_lib {
    char *name;
    char *path;
    uint32_t feat;
    struct elf_deps deps;
    size_t needer;      // index of the object that needs it; SIZE_MAX:
                        // the program
};

// Open path if it is an AArch64 ELF64 file, reading its dependencies.
static bool lib_try(const char *path, struct elf_deps *deps, uint32_t *feat)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return false;
    }
    bool ok = false;
    if (fseek(f, 0, SEEK_END) == 0) {
        long size = ftell(f);
        ok = size > 0 && elf_read_deps(f, (uint64_t)size, deps, feat);
    }
    fclose(f);
    return ok;
}

// dir + "/" + name, with a leading $ORIGIN or ${ORIGIN} in dir replaced
// by origin (the needing object's directory). NULL on allocation
// failure.
static char *lib_join(const char *dir, size_t dirlen, const char *origin,
                      const char *name)
{
    const char *rest = dir;
    size_t restlen = dirlen, olen = 0;
    if (dirlen >= 7 && strncmp(dir, "$ORIGIN", 7) == 0) {
        rest = dir + 7;
        restlen = dirlen - 7;
        olen = strlen(origin);
    } else if (dirlen >= 9 && strncmp(dir, "${ORIGIN}", 9) == 0) {
        rest = dir + 9;
        restlen = dirlen - 9;
        olen = strlen(origin);
    }
    size_t n = olen + restlen + 1 + strlen(name) + 1;
    char *p = malloc(n);
    if (p != NULL) {
        snprintf(p, n, "%.*s%.*s/%s", (int)olen, olen != 0 ? origin : "",
            (int)restlen, rest, name);
    }
    return p;
}

// Find name for the object at needer (a path) with the given run path:
// the run path's $ORIGIN entries, then the -L directories. The found
// path, malloc'd, with its dependencies in *deps; NULL when no
// candidate is an AArch64 ELF64 file.
static char *lib_find(const char *name, const char *needer,
                      const char *runpath, struct elf_deps *deps,
                      uint32_t *feat)
{
    const char *base = strrchr(name, '/');
    if (base != NULL) {
        name = base + 1;    // a path names the system's file: search it
    }
    char origin[4096];
    const char *slash = strrchr(needer, '/');
    if (slash == NULL) {
        snprintf(origin, sizeof origin, ".");
    } else {
        snprintf(origin, sizeof origin, "%.*s", (int)(slash - needer),
            needer);
    }
    for (const char *p = runpath; p != NULL && *p != '\0';) {
        const char *colon = strchr(p, ':');
        size_t len = colon != NULL ? (size_t)(colon - p) : strlen(p);
        if ((len >= 7 && strncmp(p, "$ORIGIN", 7) == 0)
                || (len >= 9 && strncmp(p, "${ORIGIN}", 9) == 0)) {
            char *cand = lib_join(p, len, origin, name);
            if (cand != NULL && lib_try(cand, deps, feat)) {
                return cand;
            }
            free(cand);
        }
        p = colon != NULL ? colon + 1 : NULL;
    }
    for (size_t i = 0; i < g_nlibpath; i++) {
        char *cand = lib_join(g_libpath[i], strlen(g_libpath[i]), origin,
                              name);
        if (cand != NULL && lib_try(cand, deps, feat)) {
            return cand;
        }
        free(cand);
    }
    return NULL;
}

// The walk so far: every object loaded, in ld.so's order.
struct lib_walk {
    struct loaded_lib *libs;
    size_t n, cap;
    size_t found;                   // how many of them were found
    const char *path;               // the program
    const struct elf_deps *root;    // its dependencies
};

// Load name, needed by object needer (SIZE_MAX: the program), unless an
// object already loaded answers to it by the name it was needed by or
// by its DT_SONAME. False on allocation failure.
static bool lib_load(struct lib_walk *w, const char *name, size_t needer)
{
    if (w->root->soname != NULL && strcmp(w->root->soname, name) == 0) {
        return true;
    }
    for (size_t q = 0; q < w->n; q++) {
        const struct loaded_lib *l = &w->libs[q];
        if (strcmp(l->name, name) == 0
                || (l->deps.soname != NULL
                    && strcmp(l->deps.soname, name) == 0)) {
            return true;
        }
    }
    if (w->n == w->cap) {
        size_t ncap = w->cap == 0 ? 32 : w->cap * 2;
        struct loaded_lib *nv = realloc(w->libs, ncap * sizeof(*nv));
        if (nv == NULL) {
            return false;
        }
        w->libs = nv;
        w->cap = ncap;
    }
    struct loaded_lib *l = &w->libs[w->n];
    memset(l, 0, sizeof(*l));
    l->needer = needer;
    l->name = str_dup(name);
    if (l->name == NULL) {
        return false;
    }
    w->n++;
    const char *by = needer == SIZE_MAX ? w->path : w->libs[needer].path;
    const char *runpath = needer == SIZE_MAX ? w->root->runpath
                                             : w->libs[needer].deps.runpath;
    l->path = lib_find(name, by, runpath, &l->deps, &l->feat);
    w->found += l->path != NULL;
    return true;
}

// One closure line: how many of the objects lack bit, and which. one
// and many follow "lacks the marker" and "lack the marker": what
// that means for one object and for several.
static void print_lacking(const char *label, const char *self,
                          uint32_t self_feat, const struct loaded_lib *libs,
                          size_t n, size_t found, uint32_t bit,
                          const char *one, const char *many)
{
    const char *objects = found == n ? "" : " found";
    size_t lacking = (self_feat & bit) == 0;
    for (size_t i = 0; i < n; i++) {
        lacking += libs[i].path != NULL && (libs[i].feat & bit) == 0;
    }
    if (found == 0) {
        // A static program, ld.so, or a program none of whose
        // libraries were found: its own marker is the whole answer.
        printf("%s: the only object%s, itself, %s the %s marker%s\n",
            label, objects, lacking == 0 ? "carries" : "lacks", label,
            lacking == 0 ? "" : one);
        return;
    }
    if (lacking == 0) {
        printf("%s: all %zu objects%s, itself included, carry the %s "
            "marker\n", label, found + 1, objects, label);
        return;
    }
    printf("%s: %zu of the %zu objects%s, itself included, %s the %s "
        "marker%s:", label, lacking, found + 1, objects,
        lacking == 1 ? "lacks" : "lack", label, lacking == 1 ? one : many);
    const char *sep = " ";
    if ((self_feat & bit) == 0) {
        printf("%s%s (itself)", sep, self);
        sep = ", ";
    }
    for (size_t i = 0; i < n; i++) {
        if (libs[i].path != NULL && (libs[i].feat & bit) == 0) {
            printf("%s%s", sep, libs[i].name);
            sep = ", ";
        }
    }
    printf("\n");
}

// The -L report: every object the program at path (open as f) has the
// loader map, and which of them lack the BTI and GCS markers.
// Informational, like the PAC and GCS lines before it. False on
// allocation failure.
static bool report_libraries(FILE *f, const char *path, uint64_t file_size,
                             bool verbose)
{
    struct elf_deps root;
    uint32_t feat;
    if (!elf_read_deps(f, file_size, &root, &feat)) {
        return true;
    }
    struct lib_walk w = { .path = path, .root = &root };
    bool ok = true;
    // The interpreter first, then the program's DT_NEEDED, then each
    // found object's in turn: ld.so's breadth-first order.
    if (root.interp != NULL) {
        const char *base = strrchr(root.interp, '/');
        ok = lib_load(&w, base != NULL ? base + 1 : root.interp, SIZE_MAX);
    }
    for (size_t k = 0; k < root.nneeded && ok; k++) {
        ok = lib_load(&w, root.needed[k], SIZE_MAX);
    }
    for (size_t i = 0; i < w.n && ok; i++) {
        // lib_load may move w.libs: index it afresh each time.
        for (size_t k = 0; k < w.libs[i].deps.nneeded && ok; k++) {
            ok = lib_load(&w, w.libs[i].deps.needed[k], i);
        }
    }
    struct loaded_lib *libs = w.libs;
    size_t n = w.n, found = w.found;
    if (ok) {
        const char *self = strrchr(path, '/');
        self = self != NULL ? self + 1 : path;
        if (n == 0) {
            printf("Libraries: none loaded\n");
        } else {
            printf("Libraries: %zu loaded, %s found under the library path",
                n, found == n ? "all" : found == 0 ? "none" : "not all");
            if (found < n) {
                printf("; missing:");
                const char *sep = " ";
                for (size_t i = 0; i < n; i++) {
                    if (libs[i].path == NULL) {
                        printf("%s%s", sep, libs[i].name);
                        sep = ", ";
                    }
                }
            }
            printf("\n");
        }
        if (verbose) {
            for (size_t i = 0; i < n; i++) {
                uint32_t b = libs[i].feat;
                if (libs[i].path == NULL) {
                    printf("  %s => not found\n", libs[i].name);
                    continue;
                }
                printf("  %s => %s (%s%s%s%s)\n", libs[i].name, libs[i].path,
                    b & GNU_PROPERTY_AARCH64_FEATURE_1_BTI ? "BTI" : "",
                    b & GNU_PROPERTY_AARCH64_FEATURE_1_PAC
                        ? (b & 1u ? ", PAC" : "PAC") : "",
                    b & GNU_PROPERTY_AARCH64_FEATURE_1_GCS
                        ? (b & 3u ? ", GCS" : "GCS") : "",
                    (b & 7u) == 0 ? "no marker" : "");
            }
        }
        print_lacking("GCS", self, feat, libs, n, found,
                      GNU_PROPERTY_AARCH64_FEATURE_1_GCS,
                      ", which keeps GCS off for a process that maps it",
                      ", which keeps GCS off for a process that maps them");
        print_lacking("BTI", self, feat, libs, n, found,
                      GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
                      " and is mapped without PROT_BTI",
                      ", each mapped without PROT_BTI");
    }
    for (size_t i = 0; i < n; i++) {
        free(libs[i].name);
        free(libs[i].path);
        elf_deps_free(&libs[i].deps);
    }
    free(libs);
    elf_deps_free(&root);
    return ok;
}

// === -b on a relocatable object ===
//
// The linker ANDs the AArch64 property word over its inputs, so one
// object without the BTI, PAC or GCS bit clears it from every binary it
// goes into, and a linked binary can only show that the bit was lost,
// not which input lost it. In five of the Fedora 45 survey's lost
// notes every target had a landing pad: the culprit was an input with
// no indirect target to point at, as zstd's empty huf_decompress_amd64.S
// is -- its hand-written note declares BTI and PAC, so Ubuntu's libzstd
// loses GCS. Run over a build's objects, -b names each one's missing
// bits, and holds the declared BTI bit to the code the same way it does
// in a linked binary, with the evidence an object has: every global
// function (a caller in another object may arrive through a PLT, or a
// shared object export it), and every function whose address a
// non-branch relocation takes (an ADRP/ADD pair, a GOT load, a data
// pointer). Relocations in .eh_frame and the debug sections name
// function starts without branching to them, and are not evidence. A
// PACIASP admits a call as a BTI c does, but pac-ret code opens with
// one whether or not it was built for BTI, so pads without the note
// make a finding only when some of them are BTI instructions.

struct obj_target {
    uint64_t off;       // within the section
    uint32_t shndx;
    uint32_t sym;       // its .symtab index
    uint8_t why;        // 0: not reachable; 1: global; 2: address taken
};

static int obj_target_cmp(const void *a, const void *b)
{
    const struct obj_target *x = a, *y = b;
    if (x->shndx != y->shndx) {
        return x->shndx < y->shndx ? -1 : 1;
    }
    return x->off < y->off ? -1 : x->off > y->off ? 1 : 0;
}

static struct obj_target *obj_target_find(struct obj_target *v, size_t n,
                                          uint32_t shndx, uint64_t off)
{
    struct obj_target key = { off, shndx, 0, 0 };
    return bsearch(&key, v, n, sizeof(*v), obj_target_cmp);
}

// The property bits named, "BTI, PAC and GCS" style, into buf.
static const char *bits_named(uint32_t bits, char *buf, size_t size)
{
    const char *names[3] = { NULL, NULL, NULL };
    size_t k = 0;
    if (bits & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) {
        names[k++] = "BTI";
    }
    if (bits & GNU_PROPERTY_AARCH64_FEATURE_1_PAC) {
        names[k++] = "PAC";
    }
    if (bits & GNU_PROPERTY_AARCH64_FEATURE_1_GCS) {
        names[k++] = "GCS";
    }
    if (k == 3) {
        snprintf(buf, size, "%s, %s and %s", names[0], names[1], names[2]);
    } else if (k == 2) {
        snprintf(buf, size, "%s and %s", names[0], names[1]);
    } else {
        snprintf(buf, size, "%s", k == 1 ? names[0] : "none");
    }
    return buf;
}

// -b's verdicts for an object, as check_elf_bti's for a linked binary,
// then the line naming what linking it clears. Returns the finding
// count, or -1 on tool failure.
static int check_object_bti(FILE *f, const char *path, uint64_t file_size,
                            const Elf64_Shdr *sh, uint64_t shnum,
                            const char *shstr, uint64_t shstrsize,
                            bool verbose)
{
    bool present;
    uint32_t feat = elf_aarch64_feature_1_and(f, sh, shnum, file_size,
                                              &present);
    bool bti = (feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) != 0;
    int rc = -1;
    Elf64_Sym *syms = NULL;
    char *str = NULL;
    size_t nsyms = 0;
    uint64_t strsz = 0;
    struct obj_target *t = NULL;
    size_t nt = 0, cap = 0;
    uint8_t **code = calloc(shnum, sizeof(*code));
    if (code == NULL) {
        fprintf(stderr, "%s: failed to allocate section list\n", path);
        return -1;
    }
    for (uint64_t i = 0; i < shnum; i++) {
        if (sh[i].sh_type == SHT_PROGBITS && (sh[i].sh_flags & SHF_EXECINSTR)
                && sh[i].sh_size != 0) {
            code[i] = load_section(f, &sh[i], file_size);
        }
    }
    for (uint64_t i = 0; i < shnum; i++) {
        if (sh[i].sh_type == SHT_SYMTAB && sh[i].sh_entsize == sizeof(Elf64_Sym)
                && sh[i].sh_link < shnum) {
            syms = (Elf64_Sym *)load_section(f, &sh[i], file_size);
            str = (char *)load_section(f, &sh[sh[i].sh_link], file_size);
            if (syms != NULL && str != NULL) {
                nsyms = sh[i].sh_size / sizeof(Elf64_Sym);
                strsz = sh[sh[i].sh_link].sh_size;
                str[strsz - 1] = '\0';
            }
            break;
        }
    }
    // The functions: typed ones of any binding, and global untyped
    // labels in code (assembly without .type), as the annotations count
    // them. A global one is reachable as it stands.
    for (size_t s = 1; s < nsyms && str != NULL; s++) {
        const Elf64_Sym *y = &syms[s];
        unsigned type = y->st_info & 0xfu, bind = y->st_info >> 4;
        if (y->st_shndx >= shnum || code[y->st_shndx] == NULL
                || y->st_name >= strsz || str[y->st_name] == '\0'
                || str[y->st_name] == '$'
                || (type != STT_FUNC
                    && !(type == STT_NOTYPE && bind != STB_LOCAL))) {
            continue;
        }
        if (nt == cap) {
            size_t ncap = cap == 0 ? 64 : cap * 2;
            struct obj_target *nv = realloc(t, ncap * sizeof(*nv));
            if (nv == NULL) {
                fprintf(stderr, "%s: failed to allocate target list\n", path);
                goto out;
            }
            t = nv;
            cap = ncap;
        }
        t[nt].off = y->st_value;
        t[nt].shndx = y->st_shndx;
        t[nt].sym = (uint32_t)s;
        t[nt].why = bind != STB_LOCAL ? 1 : 0;
        nt++;
    }
    if (nt > 0) {
        qsort(t, nt, sizeof(*t), obj_target_cmp);
    }
    // Address-taking relocations: any but a branch's, in an allocated
    // section other than .eh_frame, resolving to a function's start.
    for (uint64_t r = 0; r < shnum && nt > 0; r++) {
        const Elf64_Shdr *rs = &sh[r];
        if (rs->sh_type != SHT_RELA || rs->sh_entsize != sizeof(Elf64_Rela)
                || rs->sh_info >= shnum
                || !(sh[rs->sh_info].sh_flags & SHF_ALLOC)
                || (shstr != NULL && sh[rs->sh_info].sh_name < shstrsize
                    && strcmp(shstr + sh[rs->sh_info].sh_name,
                              ".eh_frame") == 0)) {
            continue;
        }
        uint8_t *buf = load_section(f, rs, file_size);
        size_t n = buf == NULL ? 0 : rs->sh_size / sizeof(Elf64_Rela);
        for (size_t k = 0; k < n; k++) {
            Elf64_Rela rela;
            memcpy(&rela, buf + k * sizeof(rela), sizeof(rela));
            uint32_t type = ELF64_R_TYPE(rela.r_info);
            uint32_t symi = ELF64_R_SYM(rela.r_info);
            if (type == 0 || type == R_AARCH64_CALL26
                    || type == R_AARCH64_JUMP26 || type == R_AARCH64_CONDBR19
                    || type == R_AARCH64_TSTBR14 || symi == 0
                    || symi >= nsyms || syms[symi].st_shndx >= shnum) {
                continue;
            }
            const Elf64_Sym *y = &syms[symi];
            uint64_t off = (uint64_t)rela.r_addend
                + ((y->st_info & 0xfu) == STT_SECTION ? 0 : y->st_value);
            struct obj_target *hit = obj_target_find(t, nt, y->st_shndx, off);
            if (hit != NULL && hit->why == 0) {
                hit->why = 2;
            }
        }
        free(buf);
    }

    // real counts the pads that are BTI instructions: a PACIASP admits
    // a call too, but pac-ret code opens with one whether or not it was
    // built for BTI -- the kernel modules' GCC code does.
    size_t checked = 0, misses = 0, wrong = 0, real = 0;
    for (size_t k = 0; k < nt; k++) {
        if (t[k].why == 0 || t[k].off >= sh[t[k].shndx].sh_size) {
            continue;
        }
        checked++;
        const uint8_t *at = code[t[k].shndx] + t[k].off;
        uint32_t w = 0;
        if (sh[t[k].shndx].sh_size - t[k].off >= 4) {
            memcpy(&w, at, 4);
        }
        real += (w & 0xFFFFFF3Fu) == 0xD503241Fu;   // BTI, any targets
        unsigned pad = armlint_bti_landing(code[t[k].shndx],
                                           sh[t[k].shndx].sh_size, t[k].off);
        if (pad & ARMLINT_BTI_CALL) {
            continue;
        }
        misses++;
        wrong += pad != 0;
        if (bti || verbose) {
            printf("indirect branch target %s: %s+0x%" PRIx64 " <%s> (%s)\n",
                pad != 0 ? "has BTI j, which admits no call" : "missing BTI c",
                shstr != NULL && sh[t[k].shndx].sh_name < shstrsize
                    ? shstr + sh[t[k].shndx].sh_name : "?",
                t[k].off, str + syms[t[k].sym].st_name,
                t[k].why == 1 ? "global function" : "address taken");
        }
    }
    if (checked == 0) {
        printf("BTI: relocatable object; no function an indirect branch "
            "may reach, nothing to check\n");
        rc = 0;
    } else if (bti && misses == 0) {
        printf("BTI: relocatable object; BTI property note present; all "
            "%zu functions an indirect branch may reach begin with a "
            "BTI c\n", checked);
        rc = 0;
    } else if (bti) {
        printf("BTI: relocatable object; BTI property note present; %zu "
            "of %zu functions an indirect branch may reach lack a BTI c%s "
            "(Branch Target exception when BTI is enforced)\n", misses,
            checked, wrong != 0 ? ", some carrying a BTI j" : "");
        rc = (int)misses;
    } else if (misses < checked && real > 0) {
        printf("BTI: relocatable object; no BTI in the property note, but "
            "%zu of %zu functions an indirect branch may reach begin with "
            "a BTI c (assembled without the note?)\n", checked - misses,
            checked);
        if (misses > 0 && !verbose) {
            printf("  (pass -v to list the %zu without one)\n", misses);
        }
        rc = (int)misses + 1;
    } else {
        printf("BTI: relocatable object; no BTI in the property note and "
            "no BTI landing pads%s; not built for BTI\n",
            misses < checked ? " (only pac-ret's PACIASP)" : "");
        rc = 0;
    }
    // What the link's AND makes of the object's bits: the line that
    // finds the input a binary lost its marker to.
    uint32_t all = GNU_PROPERTY_AARCH64_FEATURE_1_BTI
        | GNU_PROPERTY_AARCH64_FEATURE_1_PAC
        | GNU_PROPERTY_AARCH64_FEATURE_1_GCS;
    char has[32], lacks[32];
    if (!present) {
        printf("Link: no AArch64 property note; a binary this object is "
            "linked into loses %s\n", bits_named(all, lacks, sizeof lacks));
    } else if ((feat & all) == all) {
        printf("Link: the property note declares %s; linking this object "
            "clears none of them\n", bits_named(all, has, sizeof has));
    } else {
        printf("Link: the property note declares %s; a binary this object "
            "is linked into loses %s\n",
            bits_named(feat & all, has, sizeof has),
            bits_named(all & ~feat, lacks, sizeof lacks));
    }

out:
    for (uint64_t i = 0; i < shnum; i++) {
        free(code[i]);
    }
    free(code);
    free(t);
    free(syms);
    free(str);
    return rc;
}

// Verify that every indirect branch target the ELF metadata evidences
// begins with a landing pad that admits a call (armlint_bti_landing),
// and reconcile the result with the binary's property note. Four
// verdicts: BTI declared and every target padded -- clean; BTI
// declared with misses -- each is a Branch Target exception once the
// pages are mapped PROT_BTI, so every miss is printed regardless of
// verbosity; BTI not declared but pads present -- the compiler emitted
// them and the link lost the note (the property is ANDed across
// inputs, so one object built without -mbranch-protection silently
// disarms the whole binary), one finding, with the per-target detail
// behind -v; no declaration and no pads -- not a BTI binary, no
// findings. Pads at the targets with few in the functions -- startup
// objects built for BTI linked into code that was not -- and a Go
// program are not BTI binaries either (see the verdict below).
// Returns the finding count, or -1 on tool failure.
static int check_elf_bti(FILE *f, const char *path, uint64_t file_size,
                         bool verbose)
{
    Elf64_Ehdr ehdr;
    if (!read_at(f, 0, &ehdr, sizeof(ehdr))) {
        fprintf(stderr, "%s: failed to read ELF header\n", path);
        return -1;
    }
    uint64_t shnum = ehdr.e_shnum;
    if (shnum == 0) {
        printf("BTI: no section headers; nothing to check\n");
        return 0;
    }

    int rc = -1;
    struct bti_targets targets = {NULL, 0, 0};
    Elf64_Sym *dynsym = NULL;
    size_t ndynsym = 0;
    char *dynstr = NULL;
    uint64_t dynstr_size = 0;
    char *shstr = NULL;
    uint64_t shstrsize = 0;
    uint8_t **exec_bufs = NULL;
    uint64_t *fentry = NULL;
    size_t nfentry = 0;
    size_t fentry_cap = 0;
    uint64_t *funcs = NULL;     // the function starts, for the pad share
    size_t nfuncs = 0;
    size_t funcs_cap = 0;

    Elf64_Shdr *sh = malloc(shnum * sizeof(*sh));
    if (sh == NULL
            || ehdr.e_shoff > file_size
            || shnum > (file_size - ehdr.e_shoff) / sizeof(*sh)
            || !read_at(f, (long)ehdr.e_shoff, sh, shnum * sizeof(*sh))) {
        fprintf(stderr, "%s: failed to read section headers\n", path);
        goto out;
    }
    if (ehdr.e_shstrndx != 0 && ehdr.e_shstrndx < shnum) {
        shstr = (char *)load_section(f, &sh[ehdr.e_shstrndx], file_size);
        if (shstr != NULL) {
            shstrsize = sh[ehdr.e_shstrndx].sh_size;
            shstr[shstrsize - 1] = '\0';
        }
    }

    // An object's evidence is its own (see check_object_bti), and it
    // loads no libraries.
    if (ehdr.e_type == ET_REL) {
        rc = check_object_bti(f, path, file_size, sh, shnum, shstr,
                              shstrsize, verbose);
        goto out;
    }

    uint32_t feat = elf_aarch64_feature_1_and(f, sh, shnum, file_size, NULL);
    bool bti = (feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) != 0;
    bool pac = (feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC) != 0;
    bool gcs = (feat & GNU_PROPERTY_AARCH64_FEATURE_1_GCS) != 0;

    // The dynamic symbol table names relocation targets and lists the
    // exported functions, each an indirect target in its own right.
    for (uint64_t i = 0; i < shnum; ++i) {
        if (sh[i].sh_type != SHT_DYNSYM
                || sh[i].sh_entsize != sizeof(Elf64_Sym)) {
            continue;
        }
        dynsym = (Elf64_Sym *)load_section(f, &sh[i], file_size);
        if (dynsym == NULL) {
            break;
        }
        ndynsym = sh[i].sh_size / sizeof(Elf64_Sym);
        if (sh[i].sh_link < shnum) {
            dynstr = (char *)load_section(f, &sh[sh[i].sh_link], file_size);
            if (dynstr != NULL) {
                dynstr_size = sh[sh[i].sh_link].sh_size;
                dynstr[dynstr_size - 1] = '\0';     // bound every lookup
            }
        }
        break;
    }

    // Function entries known to the symbol tables (.symtab when the
    // binary kept one, .dynsym always), for grading the
    // address-relocation evidence in the verify loop: a baked code
    // pointer is proven a branch target only when it addresses a
    // function entry. A compare-only label is NOTYPE and drops out
    // here; a stripped binary loses this evidence class and nothing
    // else -- erring, as everywhere, toward the false negative.
    bool oom = false;
    for (uint64_t i = 0; i < shnum && !oom; ++i) {
        if (sh[i].sh_type != SHT_SYMTAB
                || sh[i].sh_entsize != sizeof(Elf64_Sym)) {
            continue;
        }
        Elf64_Sym *syms = (Elf64_Sym *)load_section(f, &sh[i], file_size);
        if (syms == NULL) {
            continue;
        }
        size_t nsyms = sh[i].sh_size / sizeof(Elf64_Sym);
        for (size_t s = 1; s < nsyms && !oom; ++s) {
            unsigned st = syms[s].st_info & 0xfu;
            if ((st == STT_FUNC || st == STT_GNU_IFUNC)
                    && syms[s].st_shndx != SHN_UNDEF
                    && syms[s].st_value != 0) {
                oom |= !u64_push(&fentry, &nfentry, &fentry_cap,
                    syms[s].st_value);
                oom |= !u64_push(&funcs, &nfuncs, &funcs_cap,
                    syms[s].st_value);
            }
        }
        free(syms);
    }
    for (size_t s = 1; s < ndynsym && !oom; ++s) {
        unsigned st = dynsym[s].st_info & 0xfu;
        if ((st == STT_FUNC || st == STT_GNU_IFUNC)
                && dynsym[s].st_shndx != SHN_UNDEF && dynsym[s].st_value != 0) {
            oom |= !u64_push(&fentry, &nfentry, &fentry_cap,
                dynsym[s].st_value);
        }
    }
    if (nfentry != 0) {
        qsort(fentry, nfentry, sizeof(*fentry), u64_cmp);
    }
    // The function starts the verdicts below weigh the pads against:
    // .symtab's functions, else the FDEs' (a stripped binary), else
    // the exports.
    // FDEs that cover too little of the code are no sample of its
    // functions (see ARMLINT_FDE_MIN_COVERAGE), and give way.
    if (nfuncs == 0 && !oom) {
        uint64_t covered;
        oom |= !elf_fde_starts(f, sh, shnum, shstr, shstrsize, file_size,
                               &funcs, &nfuncs, &covered);
        if (covered * 100 < elf_code_bytes(sh, shnum, shstr, shstrsize)
                * ARMLINT_FDE_MIN_COVERAGE) {
            free(funcs);
            funcs = NULL;
            nfuncs = 0;
            funcs_cap = 0;
        }
    }
    bool by_exports = nfuncs == 0;
    for (size_t s = 1; s < ndynsym && by_exports && !oom; ++s) {
        unsigned st = dynsym[s].st_info & 0xfu;
        if ((st == STT_FUNC || st == STT_GNU_IFUNC)
                && dynsym[s].st_shndx != SHN_UNDEF && dynsym[s].st_value != 0) {
            oom |= !u64_push(&funcs, &nfuncs, &funcs_cap, dynsym[s].st_value);
        }
    }
    nfuncs = sort_unique_u64(funcs, nfuncs);
    // A Go program: its linker writes .go.buildinfo (and the build ID
    // note) into every binary.
    bool go = false;
    for (uint64_t i = 0; i < shnum && shstr != NULL; ++i) {
        if (sh[i].sh_name < shstrsize
                && (strcmp(shstr + sh[i].sh_name, ".go.buildinfo") == 0
                    || strcmp(shstr + sh[i].sh_name,
                              ".note.go.buildid") == 0)) {
            go = true;
        }
    }

    // The entry point is an indirect branch target only for a program
    // with an interpreter: ld.so's _dl_start_user transfers to e_entry
    // with a BR through x16, which a BTI c admits. A kernel-entered
    // binary -- static, static-PIE, ld.so itself -- starts with no
    // guarded page to land on and owes no pad there.
    bool has_interp = false;
    if (ehdr.e_phoff != 0 && ehdr.e_phentsize == sizeof(Elf64_Phdr)
            && ehdr.e_phoff <= file_size
            && ehdr.e_phnum <= (file_size - ehdr.e_phoff) / sizeof(Elf64_Phdr)) {
        for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
            Elf64_Phdr ph;
            if (!read_at(f, (long)(ehdr.e_phoff + i * sizeof(ph)), &ph,
                         sizeof(ph))) {
                break;
            }
            if (ph.p_type == PT_INTERP) {
                has_interp = true;
                break;
            }
        }
    }
    if (has_interp && ehdr.e_entry != 0) {
        oom |= !bti_push(&targets, ehdr.e_entry, 0, BTI_ENTRY);
    }

    for (uint64_t i = 0; i < shnum && !oom; ++i) {
        const Elf64_Shdr *s = &sh[i];
        switch (s->sh_type) {
        case SHT_PROGBITS:
            // .init and .fini hold DT_INIT/DT_FINI, which the loader
            // calls through a function pointer. Identified by name;
            // without a section string table they are simply not
            // evidenced.
            if (shstr != NULL && s->sh_name < shstrsize
                    && (s->sh_flags & SHF_EXECINSTR) && s->sh_addr != 0) {
                const char *name = shstr + s->sh_name;
                if (strcmp(name, ".init") == 0 || strcmp(name, ".fini") == 0) {
                    oom |= !bti_push(&targets, s->sh_addr, 0, BTI_INIT);
                }
            }
            break;
        case SHT_PREINIT_ARRAY:
        case SHT_INIT_ARRAY:
        case SHT_FINI_ARRAY: {
            // Each slot is a function pointer the startup code calls
            // indirectly. The linker stores the link-time address in
            // the slot even when a RELATIVE (or packed RELR)
            // relocation also covers it, so the raw values serve PIE
            // and non-PIE alike.
            uint8_t *buf = load_section(f, s, file_size);
            if (buf == NULL) {
                break;
            }
            for (uint64_t off = 0; off + 8 <= s->sh_size && !oom; off += 8) {
                uint64_t va;
                memcpy(&va, buf + off, 8);
                if (va != 0 && va != UINT64_MAX) {
                    oom |= !bti_push(&targets, va, 0, BTI_ARRAY);
                }
            }
            free(buf);
            break;
        }
        case SHT_RELA: {
            if (s->sh_entsize != sizeof(Elf64_Rela)) {
                break;
            }
            uint8_t *buf = load_section(f, s, file_size);
            if (buf == NULL) {
                break;
            }
            size_t n = s->sh_size / sizeof(Elf64_Rela);
            for (size_t r = 0; r < n && !oom; ++r) {
                Elf64_Rela rela;
                memcpy(&rela, buf + r * sizeof(rela), sizeof(rela));
                uint32_t type = ELF64_R_TYPE(rela.r_info);
                uint32_t symi = ELF64_R_SYM(rela.r_info);
                switch (type) {
                case R_AARCH64_JUMP_SLOT:
                case R_AARCH64_GLOB_DAT:
                case R_AARCH64_ABS64:
                    // Meaningful when the symbol is defined here: the
                    // runtime slot value is then this object's own
                    // function entry. Imports resolve elsewhere. A
                    // symbolless absolute relocation is a baked
                    // address, handled like RELATIVE.
                    if (symi != 0 && symi < ndynsym) {
                        const Elf64_Sym *y = &dynsym[symi];
                        unsigned st = y->st_info & 0xfu;
                        if ((st != STT_FUNC && st != STT_GNU_IFUNC)
                                || y->st_shndx == SHN_UNDEF || y->st_value == 0) {
                            break;
                        }
                        uint64_t va = y->st_value;
                        uint8_t kind = type == R_AARCH64_JUMP_SLOT ? BTI_PLT
                            : type == R_AARCH64_GLOB_DAT ? BTI_GOT : BTI_ADDR;
                        if (type == R_AARCH64_ABS64) {
                            va += (uint64_t)rela.r_addend;
                        }
                        oom |= !bti_push(&targets, va, symi, kind);
                    } else if (type == R_AARCH64_ABS64 && rela.r_addend != 0) {
                        oom |= !bti_push(&targets, (uint64_t)rela.r_addend, 0,
                            BTI_ADDR);
                    }
                    break;
                case R_AARCH64_IRELATIVE:
                    // The addend is the ifunc resolver, which the
                    // loader calls indirectly at startup.
                    if (rela.r_addend != 0) {
                        oom |= !bti_push(&targets, (uint64_t)rela.r_addend, 0,
                            BTI_IFUNC);
                    }
                    break;
                case R_AARCH64_RELATIVE:
                    // A baked pointer; one landing in an executable
                    // section is an address-taken function or label.
                    if (rela.r_addend != 0) {
                        oom |= !bti_push(&targets, (uint64_t)rela.r_addend, 0,
                            BTI_ADDR);
                    }
                    break;
                }
            }
            free(buf);
            break;
        }
        case SHT_RELR: {
            if (s->sh_entsize != 8) {
                break;
            }
            uint8_t *buf = load_section(f, s, file_size);
            if (buf == NULL) {
                break;
            }
            uint64_t cache_i = shnum;
            uint8_t *cache = NULL;
            uint64_t where = 0;
            size_t n = s->sh_size / 8;
            for (size_t r = 0; r < n && !oom; ++r) {
                uint64_t e;
                memcpy(&e, buf + r * 8, 8);
                if ((e & 1) == 0) {
                    oom |= !bti_relr_slot(f, sh, shnum, file_size, e,
                        &cache_i, &cache, &targets);
                    where = e + 8;
                } else {
                    for (unsigned b = 1; b < 64 && !oom; ++b) {
                        if (e & (1ULL << b)) {
                            oom |= !bti_relr_slot(f, sh, shnum, file_size,
                                where + (b - 1) * 8, &cache_i, &cache,
                                &targets);
                        }
                    }
                    where += 63 * 8;
                }
            }
            free(cache);
            free(buf);
            break;
        }
        }
    }

    // Every defined dynamic function symbol is indirectly reachable:
    // a cross-object call always arrives through the caller's PLT or
    // GOT, an indirect branch landing here.
    for (size_t s = 1; s < ndynsym && !oom; ++s) {
        unsigned st = dynsym[s].st_info & 0xfu;
        if ((st == STT_FUNC || st == STT_GNU_IFUNC)
                && dynsym[s].st_shndx != SHN_UNDEF && dynsym[s].st_value != 0) {
            oom |= !bti_push(&targets, dynsym[s].st_value, (uint32_t)s,
                BTI_EXPORT);
        }
    }

    if (oom) {
        fprintf(stderr, "%s: failed to allocate target list\n", path);
        goto out;
    }
    if (targets.n != 0) {
        qsort(targets.v, targets.n, sizeof(*targets.v), bti_target_cmp);
    }

    // The landing pads are read raw, never through the symbol-table
    // mask. Only targets inside an executable section are checked:
    // the address-relocation sweep pushes every baked pointer it
    // sees, and the ones aimed at data drop out here.
    exec_bufs = calloc(shnum, sizeof(*exec_bufs));
    if (exec_bufs == NULL) {
        fprintf(stderr, "%s: failed to allocate section list\n", path);
        goto out;
    }
    for (uint64_t i = 0; i < shnum; ++i) {
        if (sh[i].sh_type == SHT_PROGBITS && (sh[i].sh_flags & SHF_EXECINSTR)
                && (sh[i].sh_flags & SHF_ALLOC) && sh[i].sh_addr != 0) {
            exec_bufs[i] = load_section(f, &sh[i], file_size);
        }
    }

    size_t checked = 0;
    size_t misses = 0;
    size_t wrong = 0;
    uint64_t prev_va = 0;
    bool have_prev = false;
    for (size_t t = 0; t < targets.n; ++t) {
        uint64_t va = targets.v[t].va;
        if (have_prev && va == prev_va) {
            continue;       // sorted dedup; the most specific kind is first
        }
        prev_va = va;
        have_prev = true;
        if (targets.v[t].kind == BTI_ADDR && !u64_contains(fentry, nfentry, va)) {
            continue;       // address-taken only: see enum bti_kind
        }
        uint64_t sec = shnum;
        for (uint64_t i = 0; i < shnum; ++i) {
            if (exec_bufs[i] != NULL && va >= sh[i].sh_addr
                    && va - sh[i].sh_addr < sh[i].sh_size) {
                sec = i;
                break;
            }
        }
        if (sec == shnum) {
            continue;
        }
        ++checked;
        unsigned pad = armlint_bti_landing(exec_bufs[sec], sh[sec].sh_size,
                                           va - sh[sec].sh_addr);
        if (pad & ARMLINT_BTI_CALL) {
            continue;
        }
        ++misses;
        wrong += pad != 0;
        if (bti || verbose) {
            const char *nm = bti_sym_name(dynsym, ndynsym, dynstr,
                dynstr_size, targets.v[t].sym, va);
            printf("indirect branch target %s: 0x%" PRIx64 "%s%s%s (%s)\n",
                pad != 0 ? "has BTI j, which admits no call"
                         : "missing BTI c",
                va, nm != NULL ? " <" : "", nm != NULL ? nm : "",
                nm != NULL ? ">" : "", bti_kind_name[targets.v[t].kind]);
        }
    }

    // How much of the code itself has landing pads: the function starts
    // that begin with one a call may land on.
    size_t padded_funcs = 0;
    size_t counted_funcs = 0;
    uint64_t fsec = shnum;
    for (size_t k = 0; k < nfuncs; ++k) {
        uint64_t va = funcs[k];
        if (fsec >= shnum || va < sh[fsec].sh_addr
                || va - sh[fsec].sh_addr >= sh[fsec].sh_size) {
            fsec = shnum;
            for (uint64_t i = 0; i < shnum; ++i) {
                if (exec_bufs[i] != NULL && va >= sh[i].sh_addr
                        && va - sh[i].sh_addr < sh[i].sh_size) {
                    fsec = i;
                    break;
                }
            }
            if (fsec == shnum) {
                continue;
            }
        }
        counted_funcs++;
        padded_funcs += (armlint_bti_landing(exec_bufs[fsec],
            sh[fsec].sh_size, va - sh[fsec].sh_addr) & ARMLINT_BTI_CALL) != 0;
    }
    // Pads at some targets do not make a lost annotation when the code
    // never had them: the C startup files (crt1.o's _start, crti.o's
    // .init and .fini, crtbegin.o's frame_dummy) and the static
    // runtime pieces (libgcc's outline-atomics and CPU-feature
    // constructors) arrive built for BTI in every link a BTI-built
    // distribution makes, so a Rust program's entry point and init
    // arrays have pads its own code lacks. On Fedora 45 and Ubuntu
    // 26.10 such programs carry pads at under 2% of their functions,
    // and C code whose note was lost at 58% or more (13% in a libnode
    // whose V8 was built without); the verdict splits at 10%. A Go
    // program's own code has no FDEs, so in a stripped one the
    // functions counted are its C's: it is recognized by its section
    // instead, the Go toolchain emitting no landing pads.
    bool sparse = counted_funcs > 0 && padded_funcs * 10 < counted_funcs;
    bool lost = !bti && checked != 0 && misses < checked && !go && !sparse;
    if (checked == 0) {
        printf("BTI: no indirect branch targets evidenced; nothing to check\n");
        rc = 0;
    } else if (bti) {
        if (misses == 0) {
            printf("BTI: BTI property note present; all %zu indirect branch "
                "targets land on a BTI c\n", checked);
        } else {
            printf("BTI: BTI property note present; %zu of %zu indirect "
                "branch targets lack a BTI c%s (Branch Target exception "
                "when BTI is enforced)\n", misses, checked,
                wrong != 0 ? ", some carrying a BTI j" : "");
        }
        rc = (int)misses;
    } else if (lost) {
        printf("BTI: no BTI in the property note, but %zu of %zu indirect "
            "branch targets begin with a BTI c (BTI annotation lost at "
            "link?)\n", checked - misses, checked);
        if (misses > 0 && !verbose) {
            printf("  (pass -v to list the %zu targets without one)\n",
                misses);
        }
        rc = (int)misses + 1;
    } else if (misses < checked && go) {
        printf("BTI: no BTI in the property note; %zu of %zu indirect "
            "branch targets begin with a BTI c, in the C linked into a Go "
            "program, whose own code has none (Go emits no landing pads); "
            "not a BTI binary\n", checked - misses, checked);
        rc = 0;
    } else if (misses < checked) {
        printf("BTI: no BTI in the property note; %zu of %zu indirect "
            "branch targets begin with a BTI c, but only %zu of %zu "
            "functions do -- startup or runtime objects built for BTI, "
            "linked into code that was not; not a BTI binary\n",
            checked - misses, checked, padded_funcs, counted_funcs);
        rc = 0;
    } else {
        printf("BTI: no BTI in the property note and no BTI landing pads; "
            "not a BTI binary\n");
        rc = 0;
    }

    // The same word carries the pac-ret bit, and
    // -mbranch-protection=standard emits both, so an asymmetric
    // declaration earns a line. Informational only, never the exit
    // status: pac-ret leaves a prologue in the instruction stream
    // (which the -a pac audit judges, function by function), but the
    // note's claim is about every input object having signed, which a
    // linked binary's instruction stream cannot be held to -- a leaf
    // function legitimately never signs. In the annotation-lost
    // verdict the pads evidence branch protection only -- a lost note
    // takes BTI and PAC down together -- so the line states the bit's
    // absence without claiming a loss. GCS has no instruction-stream
    // signature at all and is reported as declared.
    if (bti && pac) {
        printf("PAC: pac-ret declared alongside BTI\n");
    } else if (bti) {
        printf("PAC: no pac-ret in the property note despite BTI "
            "(-mbranch-protection=bti?)\n");
    } else if (pac) {
        printf("PAC: pac-ret declared without BTI (pac-ret-only asm in the "
            "link, or -mbranch-protection=pac-ret?)\n");
    } else if (lost) {
        printf("PAC: no pac-ret in the property note\n");
    }
    if (gcs) {
        printf("GCS: guarded control stack declared\n");
    }
    // -L: the objects the loader maps beside it.
    if (g_nlibpath > 0 && !report_libraries(f, path, file_size, verbose)) {
        fprintf(stderr, "%s: failed to allocate the library list\n", path);
        rc = -1;
    }

out:
    if (exec_bufs != NULL) {
        for (uint64_t i = 0; i < shnum; ++i) {
            free(exec_bufs[i]);
        }
    }
    free(exec_bufs);
    free(fentry);
    free(funcs);
    free(dynstr);
    free(dynsym);
    free(shstr);
    free(targets.v);
    free(sh);
    return rc;
}

// === Symbolization ===
//
// Findings are annotated with the containing function
// ("<_foo+0x18>"), resolved from whatever the container carries:
// Mach-O nlist plus LC_FUNCTION_STARTS, or the ELF .symtab (falling
// back to .dynsym plus the FDE starts of .eh_frame). The parsing lives
// here because it is container-format work; the library only consumes
// a finished, sorted armlint_symbol table. Everything below is
// best-effort -- a stripped binary or malformed symbol metadata
// degrades to unannotated findings, never to a failed lint.

// Working entry while assembling one code section's anchor table.
typedef struct {
    uint64_t vaddr;
    const char *name;   // NULL for a bare function start
    bool external;
    uint64_t size;      // ELF st_size; 0 when the format records none
} anchor;

static int anchor_cmp(const void *a, const void *b)
{
    const anchor *x = (const anchor *)a;
    const anchor *y = (const anchor *)b;
    if (x->vaddr != y->vaddr) {
        return x->vaddr < y->vaddr ? -1 : 1;
    }
    // Same address: the preferred anchor sorts first and survives the
    // dedupe. Named beats nameless (a function start usually
    // duplicates some symbol's address), external beats local (_main
    // beats the assembler's ltmp0), and the name itself breaks any
    // remaining tie so the ordering is deterministic.
    if ((x->name != NULL) != (y->name != NULL)) {
        return x->name != NULL ? -1 : 1;
    }
    if (x->external != y->external) {
        return x->external ? -1 : 1;
    }
    return x->name != NULL ? strcmp(x->name, y->name) : 0;
}

// Sort n working anchors, keep the preferred one per address, and lay
// the survivors out in the armlint_symbol shape the library consumes.
// out must have room for n entries; returns how many were written.
static size_t anchors_finish(anchor *tmp, size_t n, armlint_symbol *out)
{
    qsort(tmp, n, sizeof(*tmp), anchor_cmp);
    size_t m = 0;
    for (size_t i = 0; i < n; i++) {
        if (m > 0 && out[m - 1].vaddr == tmp[i].vaddr) {
            // A duplicate that knows the extent lends it to the
            // survivor (an unsized alias of a sized function).
            if (tmp[i].size > out[m - 1].size) {
                out[m - 1].size = tmp[i].size;
            }
            continue;
        }
        out[m].vaddr = tmp[i].vaddr;
        out[m].name = tmp[i].name;
        out[m].size = tmp[i].size;
        m++;
    }
    return m;
}

// CLI-level reporting state, set once in main() and read by scan_code
// (the only caller of check_instructions). g_features is the baseline
// feature/audit set from the command line; scan_macho augments it
// per-slice (arm64e implies the PAC audit) and passes the result to
// scan_code explicitly, so features -- unlike g_verbose/g_summary --
// is threaded rather than read from the global.
static bool g_verbose = false;
static unsigned g_features = 0;
static armlint_summary *g_summary = NULL;
// The unwind rows installed on g_summary, of the ELF file last
// scanned (see elf_unwind_rows).
static armlint_unwind_row *g_unwind_rows = NULL;
// -s: which ARM64-family slice of a fat binary to scan. NULL keeps
// the default (the lowest variant; see scan_fat), "all" scans every
// one, and anything else names one slice by its fat_arch index or its
// variant name.
static const char *g_slice = NULL;
// -A: scan every byte of each code section. By default an ELF binary
// that kept its .symtab is scanned only inside the ranges of its
// function symbols (see scan_elf); -A is the override, x86lint's -a.
// g_restrict_symbols counts the function symbols that restricted the
// scan, for the summary line and the --json document.
static bool g_scan_all = false;
static size_t g_restrict_symbols = 0;
// Words of a relocatable object's code that a relocation patches,
// masked by scan_code (see mask_relocated); for the summary line and
// the --json document.
static size_t g_relocated_words = 0;
// -f NAME: lint just the one function, every site that spells its
// name (a versioned export has several). g_func_sites and
// g_func_bytes report what was scanned; no site at all is a tool
// failure.
static const char *g_func = NULL;
static size_t g_func_sites = 0;
static uint64_t g_func_bytes = 0;
// -b: verify the ELF binary's BTI landing pads against the targets
// its own metadata evidences (see check_elf_bti).
static bool g_bti = false;
// Non-NULL in -i census mode: scan_code then tallies instead of
// linting, and main prints the census in place of the findings report.
static armlint_census *g_census = NULL;
// Non-NULL under -d: scan_code keys every range's functions before
// scanning it, and main prints the duplicate-code report after the
// findings report (or the census).
static armlint_dedup *g_dedup = NULL;
// Non-NULL under -c: scan_code tallies every range's constant chains,
// and main prints the constant report last.
static armlint_constants *g_constants = NULL;

// --json: the findings as a machine-readable stream, for a consumer
// that joins them against something else keyed by address -- most
// usefully an execution profile, so each opportunity can be weighted
// by how often the instruction it names actually runs. Findings print
// as they are found rather than accumulating in an array: a large
// binary yields tens of thousands of them, and the per-finding
// callback exists precisely so that nothing has to be buffered to
// report them. The totals therefore land after the findings, being
// unknown until the scan ends.
//
// The document covers the lint scan only. -v, -i, -d and -c are
// reports with their own shapes, and interleaving any of them with
// this one would produce neither valid JSON nor a coherent schema, so
// the driver rejects the combination rather than choosing for the
// caller. The same shape as x86lint's, with two AArch64 differences:
// a finding spans a window of whole instructions, so `text` is an
// array of its lines and `length` a multiple of four, and a finding
// carries the check's `detail` (the rewrite) besides its name.
static bool g_json = false;
static bool g_json_begun = false;       // the opening line is out
static bool g_json_any = false;         // a finding has been written
static const char *g_json_path = NULL;
static const char *g_json_section = ""; // the section being scanned
static const char *g_json_slice = NULL; // the fat slice, when there is one

// Write s as a JSON string. Escapes what the grammar requires -- the
// quote, the backslash, and every control character -- and passes
// bytes >= 0x80 through unchanged: section and symbol names are copied
// out of the file verbatim, so a binary whose string tables are not
// UTF-8 yields strings that are not either, the same bytes nm and
// objdump reproduce.
static void json_string(const char *s)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        switch (*p) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\b': fputs("\\b", stdout);  break;
        case '\f': fputs("\\f", stdout);  break;
        case '\n': fputs("\\n", stdout);  break;
        case '\r': fputs("\\r", stdout);  break;
        case '\t': fputs("\\t", stdout);  break;
        default:
            if (*p < 0x20) {
                printf("\\u%04x", (unsigned)*p);
            } else {
                putchar((char)*p);
            }
        }
    }
    putchar('"');
}

// Open the document. Deferred to the first range scanned (or to the
// close, for a file with no code), so that every way the file itself
// can be rejected -- an unknown format, a malformed header -- leaves
// stdout empty rather than holding half a document. A failure inside
// the scan can still truncate it, which the exit status reports and
// the diagnostic on stderr explains.
static void json_begin(void)
{
    if (g_json_begun) {
        return;
    }
    g_json_begun = true;
    printf("{\"file\": ");
    json_string(g_json_path);
    printf(",\n  \"findings\": [");
}

// What scan_code hands the callback: the range's symbol table, for
// the function attribution the verbose report prints as "<f+0x18>".
struct json_ctx {
    const armlint_symbol *symbols;
    size_t nsymbols;
};

// One finding, one line: compact enough to grep and to stream through
// jq, and small enough that a scan yielding tens of thousands of them
// stays readable. vaddr is a number rather than a hex string so that
// it composes with arithmetic -- range tests against a code object,
// sums of profile weights -- which is the whole point of reporting
// the absolute address. A function start that LC_FUNCTION_STARTS
// records without a name is reported by its address.
static void json_finding(void *ctx, const armlint_finding *f,
                         uint64_t vaddr, const uint8_t *bytes)
{
    const struct json_ctx *j = ctx;

    printf("%s\n    {\"vaddr\": %" PRIu64 ", \"check\": ",
        g_json_any ? "," : "", vaddr);
    json_string(f->name);
    g_json_any = true;
    printf(", \"detail\": ");
    json_string(f->detail);
    printf(", \"section\": ");
    json_string(g_json_section);
    if (g_json_slice != NULL) {
        printf(", \"slice\": ");
        json_string(g_json_slice);
    }

    const armlint_symbol *sym =
        armlint_symbol_lookup(j->symbols, j->nsymbols, vaddr);
    if (sym != NULL) {
        if (sym->name != NULL) {
            printf(", \"function\": ");
            json_string(sym->name);
        } else {
            printf(", \"function_start\": %" PRIu64, sym->vaddr);
        }
        printf(", \"function_offset\": %" PRIu64, vaddr - sym->vaddr);
    }

    unsigned length = f->insn_count * 4u;
    printf(", \"length\": %u, \"bytes\": \"", length);
    for (unsigned i = 0; i < length; ++i) {
        printf("%02x", bytes[i]);
    }
    printf("\", \"text\": [");
    bool first = true;
    for (unsigned i = 0; i < ARMLINT_FINDING_LINES; ++i) {
        if (f->lines[i][0] != '\0') {
            fputs(first ? "" : ", ", stdout);
            json_string(f->lines[i]);
            first = false;
        }
    }
    printf("]}");
}

// A byte range of a code section the scan keeps: section-relative,
// end-exclusive.
typedef struct {
    uint64_t start;
    uint64_t end;
} code_range;

static int code_range_cmp(const void *a, const void *b)
{
    const code_range *x = a, *y = b;
    return x->start < y->start ? -1 : x->start > y->start ? 1 : 0;
}

// Overwrite every word of buf outside the kept ranges with 0xffffffff,
// an unallocated encoding Capstone refuses to decode (0 would not do:
// it decodes as UDF #0). The scan's resync loop then steps over those
// words one at a time and tallies them as skipped, so the excluded
// volume surfaces in the summary's skipped count instead of being
// linted as code. Ranges are rounded outward to whole words -- a
// symbol's size need not be a multiple of four -- so coverage errs
// toward keeping bytes. keep must be sorted by start.
static void mask_outside_ranges(uint8_t *buf, uint64_t size,
                                const code_range *keep, size_t nkeep)
{
    uint64_t pos = 0;
    for (size_t i = 0; i <= nkeep; i++) {
        uint64_t start = i < nkeep ? keep[i].start & ~(uint64_t)3 : size;
        uint64_t end = i < nkeep ? (keep[i].end + 3) & ~(uint64_t)3 : size;
        if (start > size) {
            start = size;
        }
        if (end > size) {
            end = size;
        }
        if (start > pos) {
            memset(buf + pos, 0xff, (size_t)(start - pos));
        }
        if (end > pos) {
            pos = end;
        }
    }
}

// -f: the kept ranges of one section, from its anchor table -- every
// anchor named g_func, reaching to its recorded size or, unsized, to
// the next anchor or the section end (the rule the annotation, the
// census and -d already define a function by, and the only one
// Mach-O's sizeless nlist admits). The table is sorted and deduped,
// so one address yields one site. Returns the count, with *keep
// allocated for it (NULL when there is none); -1 on allocation
// failure.
static int keep_named_function(const armlint_symbol *table, size_t ntable,
                               uint64_t base, uint64_t size,
                               code_range **keep)
{
    *keep = NULL;
    size_t n = 0;
    for (size_t k = 0; k < ntable; k++) {
        if (table[k].name != NULL && strcmp(table[k].name, g_func) == 0) {
            n++;
        }
    }
    if (n == 0) {
        return 0;
    }
    *keep = malloc(n * sizeof(**keep));
    if (*keep == NULL) {
        return -1;
    }
    size_t m = 0;
    for (size_t k = 0; k < ntable; k++) {
        if (table[k].name == NULL || strcmp(table[k].name, g_func) != 0
                || table[k].vaddr < base || table[k].vaddr - base >= size) {
            continue;
        }
        uint64_t start = table[k].vaddr - base;
        uint64_t end;
        if (table[k].size != 0) {
            end = table[k].size > size - start ? size : start + table[k].size;
        } else if (k + 1 < ntable && table[k + 1].vaddr - base < size) {
            end = table[k + 1].vaddr - base;
        } else {
            end = size;
        }
        (*keep)[m].start = start;
        (*keep)[m].end = end;
        m++;
        g_func_sites++;
        g_func_bytes += end - start;
    }
    return (int)m;
}

// === Relocated words ===
//
// An unlinked object's relocated fields are not values. An ADRP's page,
// an ADD's or a load's low twelve bits, a branch's displacement, a
// literal-pool word: each is zero or a bare addend until the linker
// writes the real one, and a peephole that reads one reasons about a
// number that will not be there at run time. Fedora 45's and Ubuntu
// 26.10's kernel modules are relocatable objects, and 70-75% of their
// findings were that -- `add x0, x0, #0` that is `:lo12:sym` read as an
// ADD of zero, two `adrp x0, 0` of different symbols read as one page,
// a register "already holding" a placeholder -- and applying any of
// them would corrupt the relocation. The words a relocation patches
// are therefore masked exactly as mask_outside_ranges masks, which the
// scan skips and counts, and which also ends every window, so that no
// multi-instruction check reasons across a placeholder either; x86lint
// excludes them the same way. The whole word goes, not the field: an
// instruction with its immediate cut out would decode as another.
// Only the census reads them unmasked -- an opcode is real whatever its
// immediate will be.

// The word offsets that relocations patch in section shndx of an
// ET_REL object: every SHT_RELA section whose sh_info names it. A
// linked binary's .rela.dyn and .rela.plt name no section (sh_info 0
// or the .got.plt), so this finds nothing there. False on a read or
// allocation failure, which the caller treats as fatal: unmasked
// placeholders are advice that would corrupt a relocation.
static bool elf_relocated_words(FILE *f, const Elf64_Shdr *shdrs,
                                uint16_t shnum, uint16_t shndx,
                                uint64_t sec_size, uint64_t file_size,
                                uint64_t **out, size_t *nout)
{
    *out = NULL;
    *nout = 0;
    size_t cap = 0;
    for (uint16_t i = 0; i < shnum; i++) {
        const Elf64_Shdr *rs = &shdrs[i];
        if (rs->sh_type != SHT_RELA || rs->sh_info != shndx
                || rs->sh_entsize != sizeof(Elf64_Rela) || rs->sh_size == 0) {
            continue;
        }
        uint8_t *buf = load_section(f, rs, file_size);
        if (buf == NULL) {
            free(*out);
            *out = NULL;
            *nout = 0;
            return false;
        }
        size_t n = rs->sh_size / sizeof(Elf64_Rela);
        for (size_t r = 0; r < n; r++) {
            Elf64_Rela rela;
            memcpy(&rela, buf + r * sizeof(rela), sizeof(rela));
            if (rela.r_offset >= sec_size) {
                continue;
            }
            // A doubleword in a literal pool (ABS64, PREL64) is two.
            uint32_t type = ELF64_R_TYPE(rela.r_info);
            uint64_t word = rela.r_offset & ~(uint64_t)3;
            bool ok = u64_push(out, nout, &cap, word);
            if (type == R_AARCH64_ABS64 || type == R_AARCH64_PREL64) {
                ok = ok && u64_push(out, nout, &cap, word + 4);
            }
            if (!ok) {
                free(buf);
                free(*out);
                *out = NULL;
                *nout = 0;
                return false;
            }
        }
        free(buf);
    }
    *nout = sort_unique_u64(*out, *nout);
    return true;
}

// The same for a Mach-O object's section: its nreloc relocation_info
// entries at reloff, each an r_address (the section offset, which
// arm64 never marks scattered) and a packed word whose r_length (bits
// 25-26) is 3 for a doubleword.
static bool macho_relocated_words(FILE *f, long base_offset,
                                  uint64_t slice_size, uint32_t reloff,
                                  uint32_t nreloc, uint64_t sec_size,
                                  uint64_t **out, size_t *nout)
{
    *out = NULL;
    *nout = 0;
    if (nreloc == 0) {
        return true;
    }
    if ((uint64_t)reloff > slice_size
            || (uint64_t)nreloc > (slice_size - reloff) / 8u) {
        return false;
    }
    uint8_t *buf = malloc((size_t)nreloc * 8u);
    if (buf == NULL || !read_at(f, base_offset + (long)reloff, buf,
                                (size_t)nreloc * 8u)) {
        free(buf);
        return false;
    }
    size_t cap = 0;
    for (uint32_t r = 0; r < nreloc; r++) {
        int32_t addr;
        uint32_t info;
        memcpy(&addr, buf + (size_t)r * 8u, 4);
        memcpy(&info, buf + (size_t)r * 8u + 4u, 4);
        if (addr < 0 || (uint64_t)addr >= sec_size) {
            continue;
        }
        uint64_t word = (uint64_t)addr & ~(uint64_t)3;
        bool ok = u64_push(out, nout, &cap, word);
        if (((info >> 25) & 3u) == 3u) {
            ok = ok && u64_push(out, nout, &cap, word + 4);
        }
        if (!ok) {
            free(buf);
            free(*out);
            *out = NULL;
            *nout = 0;
            return false;
        }
    }
    free(buf);
    *nout = sort_unique_u64(*out, *nout);
    return true;
}

// Mask the relocated words of buf (see above), counting each word not
// already masked -- one outside the kept ranges is the restriction's.
static void mask_relocated(uint8_t *buf, uint64_t size,
                           const uint64_t *relocs, size_t nrelocs)
{
    for (size_t r = 0; r < nrelocs; r++) {
        if (relocs[r] > size || size - relocs[r] < 4) {
            continue;
        }
        static const uint8_t masked[4] = {0xff, 0xff, 0xff, 0xff};
        if (memcmp(buf + relocs[r], masked, 4) != 0) {
            memset(buf + relocs[r], 0xff, 4);
            g_relocated_words++;
        }
    }
}

// === The stack protector's failure routine ===
//
// The census counts the functions that call __stack_chk_fail, which it
// can only recognize by address, and the address is the container's
// to give. A linked ELF binary calls it through a PLT entry (or, in
// glibc itself, at its definition); a Mach-O binary through a __stubs
// entry; and an unlinked object through a branch whose relocation
// names it, the word itself pointing nowhere yet. objdump's <sym@plt>
// labels are no help here: it assumes one entry size, and on a
// BTI-padded PLT names the wrong import (libLLVM's canary calls read as
// memcpy@plt+0xb40). So each PLT entry is decoded instead -- the ADRP
// and LDR of x16/x17 that load its GOT slot -- and the slot matched
// against the JUMP_SLOT relocation that names the import.

// Whether name is the failure routine, under either object format's
// spelling (Mach-O prefixes an underscore) or glibc's local alias.
static bool is_stack_chk_fail(const char *name)
{
    while (*name == '_') {
        name++;
    }
    return strcmp(name, "stack_chk_fail") == 0
        || strcmp(name, "stack_chk_fail_local") == 0;
}

#define BTI_C_WORD 0xD503245Fu

// The addresses a call to the failure routine lands on in a linked ELF
// binary, sorted: its definitions in .symtab and .dynsym, and the PLT
// entries whose GOT slot a JUMP_SLOT relocation binds to it. False when
// the binary cannot say -- it imports the routine but no PLT entry
// decodes to it, or it carries no symbol table at all (a stripped
// static binary) -- or on allocation failure, with *out NULL.
static bool elf_stack_chk_targets(FILE *f, const Elf64_Shdr *sh,
                                  uint64_t shnum, const char *shstr,
                                  uint64_t shstrsize, uint64_t file_size,
                                  uint64_t **out, size_t *n)
{
    *out = NULL;
    *n = 0;
    size_t cap = 0;
    bool ok = true, tables = false, imported = false;
    uint64_t *slots = NULL;
    size_t nslots = 0, slots_cap = 0;
    for (uint64_t i = 0; i < shnum && ok; i++) {
        if ((sh[i].sh_type != SHT_SYMTAB && sh[i].sh_type != SHT_DYNSYM)
                || sh[i].sh_entsize != sizeof(Elf64_Sym)
                || sh[i].sh_link >= shnum) {
            continue;
        }
        tables = true;
        Elf64_Sym *syms = (Elf64_Sym *)load_section(f, &sh[i], file_size);
        char *str = (char *)load_section(f, &sh[sh[i].sh_link], file_size);
        size_t nsyms = sh[i].sh_size / sizeof(Elf64_Sym);
        uint64_t strsz = sh[sh[i].sh_link].sh_size;
        if (syms == NULL || str == NULL || strsz == 0) {
            free(syms);
            free(str);
            continue;
        }
        str[strsz - 1] = '\0';
        bool dyn = sh[i].sh_type == SHT_DYNSYM;
        bool *named = dyn ? calloc(nsyms == 0 ? 1 : nsyms, 1) : NULL;
        ok = !dyn || named != NULL;
        for (size_t s = 1; s < nsyms && ok; s++) {
            if (syms[s].st_name >= strsz
                    || !is_stack_chk_fail(str + syms[s].st_name)) {
                continue;
            }
            if (syms[s].st_shndx == SHN_UNDEF) {
                imported |= dyn;
                if (dyn) {
                    named[s] = true;
                }
            } else if (syms[s].st_value != 0) {
                ok = u64_push(out, n, &cap, syms[s].st_value);
            }
        }
        // The JUMP_SLOT relocations against the import: their GOT slots.
        for (uint64_t r = 0; dyn && ok && r < shnum; r++) {
            if (sh[r].sh_type != SHT_RELA || sh[r].sh_link != i
                    || sh[r].sh_entsize != sizeof(Elf64_Rela)) {
                continue;
            }
            uint8_t *buf = load_section(f, &sh[r], file_size);
            size_t nr = buf == NULL ? 0 : sh[r].sh_size / sizeof(Elf64_Rela);
            for (size_t k = 0; k < nr && ok; k++) {
                Elf64_Rela rela;
                memcpy(&rela, buf + k * sizeof(rela), sizeof(rela));
                uint32_t symi = ELF64_R_SYM(rela.r_info);
                if (ELF64_R_TYPE(rela.r_info) == R_AARCH64_JUMP_SLOT
                        && symi < nsyms && named[symi]) {
                    ok = u64_push(&slots, &nslots, &slots_cap, rela.r_offset);
                }
            }
            free(buf);
        }
        free(named);
        free(syms);
        free(str);
    }
    // The PLT entries loading those slots: ADRP x16, <page> then
    // LDR x17, [x16, #<off>], opened by a BTI c where the PLT is padded.
    size_t resolved = 0;
    nslots = sort_unique_u64(slots, nslots);
    for (uint64_t i = 0; i < shnum && ok && nslots > 0; i++) {
        if (sh[i].sh_type != SHT_PROGBITS || !(sh[i].sh_flags & SHF_EXECINSTR)
                || shstr == NULL || sh[i].sh_name >= shstrsize
                || !elf_is_plt(shstr + sh[i].sh_name)) {
            continue;
        }
        uint8_t *buf = load_section(f, &sh[i], file_size);
        if (buf == NULL) {
            continue;
        }
        for (uint64_t o = 0; o + 8 <= sh[i].sh_size && ok; o += 4) {
            uint32_t adrp, ldr;
            memcpy(&adrp, buf + o, 4);
            memcpy(&ldr, buf + o + 4, 4);
            if ((adrp & 0x9F00001Fu) != 0x90000010u
                    || (ldr & 0xFFC003FFu) != 0xF9400211u) {
                continue;
            }
            uint64_t pc = sh[i].sh_addr + o;
            int64_t imm = (int64_t)((uint64_t)(((adrp >> 5) & 0x7FFFFu) << 2
                | ((adrp >> 29) & 3u)) << 43) >> 31;
            uint64_t slot = (pc & ~(uint64_t)0xFFF) + (uint64_t)imm
                + ((ldr >> 10) & 0xFFFu) * 8;
            if (!u64_contains(slots, nslots, slot)) {
                continue;
            }
            uint32_t before = 0;
            if (o >= 4) {
                memcpy(&before, buf + o - 4, 4);
            }
            ok = u64_push(out, n, &cap, before == BTI_C_WORD ? pc - 4 : pc);
            resolved++;
        }
        free(buf);
    }
    free(slots);
    if (!ok) {
        free(*out);
        *out = NULL;
        *n = 0;
        return false;
    }
    *n = sort_unique_u64(*out, *n);
    return tables && (!imported || resolved > 0);
}

// The call sites a relocation binds to the failure routine in section
// shndx of an ELF object, at sec_addr plus the relocated offset, sorted;
// syms/strtab are the object's .symtab. False on allocation failure.
static bool elf_stack_chk_sites(FILE *f, const Elf64_Shdr *shdrs,
                                uint16_t shnum, uint16_t shndx,
                                uint64_t sec_addr, uint64_t file_size,
                                const Elf64_Sym *syms, size_t nsyms,
                                const char *strtab, uint64_t strsize,
                                uint64_t **out, size_t *n)
{
    *out = NULL;
    *n = 0;
    size_t cap = 0;
    for (uint16_t i = 0; i < shnum; i++) {
        const Elf64_Shdr *rs = &shdrs[i];
        if (rs->sh_type != SHT_RELA || rs->sh_info != shndx
                || rs->sh_entsize != sizeof(Elf64_Rela)) {
            continue;
        }
        uint8_t *buf = load_section(f, rs, file_size);
        size_t nr = buf == NULL ? 0 : rs->sh_size / sizeof(Elf64_Rela);
        for (size_t r = 0; r < nr; r++) {
            Elf64_Rela rela;
            memcpy(&rela, buf + r * sizeof(rela), sizeof(rela));
            uint32_t type = ELF64_R_TYPE(rela.r_info);
            uint32_t symi = ELF64_R_SYM(rela.r_info);
            if ((type != R_AARCH64_CALL26 && type != R_AARCH64_JUMP26)
                    || symi >= nsyms || syms[symi].st_name >= strsize
                    || !is_stack_chk_fail(strtab + syms[symi].st_name)) {
                continue;
            }
            if (!u64_push(out, n, &cap, sec_addr + (rela.r_offset & ~3ull))) {
                free(buf);
                free(*out);
                *out = NULL;
                *n = 0;
                return false;
            }
        }
        free(buf);
    }
    *n = sort_unique_u64(*out, *n);
    return true;
}

// The same in a Mach-O object's section: its ARM64_RELOC_BRANCH26
// entries against an external symbol of the routine's name, at sec_addr
// plus r_address, sorted. False on a read or allocation failure.
#define ARM64_RELOC_BRANCH26 2u
static bool macho_stack_chk_sites(FILE *f, long base_offset,
                                  uint64_t slice_size, uint32_t reloff,
                                  uint32_t nreloc, uint64_t sec_addr,
                                  uint64_t sec_size, const nlist_64 *nl,
                                  size_t nsyms, const char *strtab,
                                  uint64_t strsize, uint64_t **out,
                                  size_t *nout)
{
    *out = NULL;
    *nout = 0;
    if (nreloc == 0) {
        return true;
    }
    if ((uint64_t)reloff > slice_size
            || (uint64_t)nreloc > (slice_size - reloff) / 8u) {
        return false;
    }
    uint8_t *buf = malloc((size_t)nreloc * 8u);
    if (buf == NULL || !read_at(f, base_offset + (long)reloff, buf,
                                (size_t)nreloc * 8u)) {
        free(buf);
        return false;
    }
    size_t cap = 0;
    for (uint32_t r = 0; r < nreloc; r++) {
        int32_t addr;
        uint32_t info;
        memcpy(&addr, buf + (size_t)r * 8u, 4);
        memcpy(&info, buf + (size_t)r * 8u + 4u, 4);
        uint32_t symi = info & 0x00FFFFFFu;
        if (addr < 0 || (uint64_t)addr >= sec_size
                || (info >> 28) != ARM64_RELOC_BRANCH26
                || ((info >> 27) & 1u) == 0 || symi >= nsyms
                || nl[symi].n_strx >= strsize
                || !is_stack_chk_fail(strtab + nl[symi].n_strx)) {
            continue;
        }
        if (!u64_push(out, nout, &cap, sec_addr + ((uint64_t)addr & ~3ull))) {
            free(buf);
            free(*out);
            *out = NULL;
            *nout = 0;
            return false;
        }
    }
    free(buf);
    *nout = sort_unique_u64(*out, *nout);
    return true;
}

// Read `size` bytes at `base_offset` and run all checks with the
// given feature/audit set. vmaddr is the section's runtime base,
// reported back to the user in findings; symbols/nsymbols (possibly
// NULL/0) annotate verbose findings with the containing function.
// When restricted is set, only the nkeep ranges in keep are linted
// (see mask_outside_ranges). The census is restricted only under -f
// -- it is a description of the file, not a per-function report,
// unless one function is exactly what was asked for -- and then it
// scans each kept range as its own slice rather than through the
// mask, so the masked words do not count as undecodable. relocs (NULL
// and 0 for none) are the section offsets of the words a relocation
// patches in an object, masked for everything but the census.
static int scan_code(FILE *f, const char *path, long base_offset,
                     uint64_t size, uint64_t vmaddr, csh handle,
                     unsigned features,
                     const armlint_symbol *symbols, size_t nsymbols,
                     bool restricted, const code_range *keep, size_t nkeep,
                     const uint64_t *relocs, size_t nrelocs)
{
    // A64 instructions are 4 bytes. Truncate trailing slop (e.g.
    // section padding) rather than fail the whole binary.
    uint64_t aligned = size & ~(uint64_t)3;
    if (aligned == 0) {
        return 0;
    }
    uint8_t *buf = malloc(aligned);
    if (buf == NULL) {
        fprintf(stderr, "%s: failed to allocate %" PRIu64 " bytes\n",
            path, aligned);
        return -1;
    }
    if (!read_at(f, base_offset, buf, aligned)) {
        fprintf(stderr, "%s: failed to read code at offset %ld\n",
            path, base_offset);
        free(buf);
        return -1;
    }
    if (restricted && g_census == NULL) {
        mask_outside_ranges(buf, aligned, keep, nkeep);
    }
    if (g_census == NULL) {
        mask_relocated(buf, aligned, relocs, nrelocs);
    }
    // -d keys the range's functions first, so that the lint run's
    // findings resolve against them.
    if (g_dedup != NULL
            && !armlint_dedup_scan(g_dedup, buf, aligned, vmaddr, features,
                                   symbols, nsymbols)) {
        fprintf(stderr, "%s: failed to allocate the duplicate-code tables\n",
            path);
        free(buf);
        return -1;
    }
    if (g_constants != NULL
            && !armlint_constants_scan(g_constants, buf, aligned, vmaddr,
                                       features, symbols, nsymbols)) {
        fprintf(stderr, "%s: failed to allocate the constant tables\n",
            path);
        free(buf);
        return -1;
    }
    int n;
    if (g_census != NULL) {
        // Census mode: tally only. The report prints once, after every
        // section of every slice has been scanned. Boundaries feed the
        // per-function pac-ret coverage.
        if (restricted) {
            for (size_t k = 0; k < nkeep; k++) {
                uint64_t start = keep[k].start & ~(uint64_t)3;
                uint64_t end = (keep[k].end + 3) & ~(uint64_t)3;
                if (end > aligned) {
                    end = aligned;
                }
                if (start < end) {
                    armlint_census_scan(g_census, handle, buf + start,
                                        end - start, vmaddr + start,
                                        g_features, symbols, nsymbols);
                }
            }
        } else {
            armlint_census_scan(g_census, handle, buf, aligned, vmaddr,
                                g_features, symbols, nsymbols);
        }
        n = 0;
    } else {
        struct json_ctx jctx = { symbols, nsymbols };
        if (g_json) {
            json_begin();
        }
        n = check_instructions(handle, buf, aligned, vmaddr,
                               g_verbose, g_summary, features,
                               symbols, nsymbols,
                               g_json ? json_finding : NULL,
                               g_json ? &jctx : NULL);
    }
    free(buf);
    return n;
}

static int scan_elf(FILE *f, const char *path, uint64_t file_size, csh handle)
{
    Elf64_Ehdr ehdr;
    if (!read_at(f, 0, &ehdr, sizeof(ehdr))) {
        fprintf(stderr, "%s: failed to read ELF header\n", path);
        return -1;
    }

    if (ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        fprintf(stderr, "%s: only 64-bit ELF files are supported\n", path);
        return -1;
    }
    if (ehdr.e_ident[EI_DATA] != ELFDATA2LSB) {
        fprintf(stderr, "%s: only little-endian ELF files are supported\n", path);
        return -1;
    }
    if (ehdr.e_machine != EM_AARCH64) {
        fprintf(stderr, "%s: not an AArch64 ELF (e_machine=%u)\n",
            path, ehdr.e_machine);
        return -1;
    }

    // Read the section header table whole: the scan wants the
    // executable sections; symbolization wants .symtab (or .dynsym)
    // and the string table it links to.
    if (ehdr.e_shnum == 0) {
        return 0;
    }
    Elf64_Shdr *shdrs = malloc((size_t)ehdr.e_shnum * sizeof(*shdrs));
    if (shdrs == NULL) {
        fprintf(stderr, "%s: failed to allocate section headers\n", path);
        return -1;
    }
    for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        if (!read_at(f, ehdr.e_shoff + (long)i * (long)sizeof(Elf64_Shdr),
                     &shdrs[i], sizeof(Elf64_Shdr))) {
            fprintf(stderr, "%s: failed to read section header %u\n", path, i);
            free(shdrs);
            return -1;
        }
    }

    // Load the symbol table whole, preferring the full .symtab over
    // .dynsym (a stripped binary's exports still name the functions
    // that matter most). Five consumers want the boundaries: the
    // default scan restriction below, -v finding annotations, the
    // census's per-function pac-ret coverage, -d's functions and -c's.
    Elf64_Sym *syms = NULL;
    size_t nsyms = 0;
    char *strtab = NULL;
    uint64_t strsize = 0;
    bool have_symtab = false;   // the table is .symtab, not .dynsym
    {
        uint16_t symidx = 0;    // section 0 is the null section: "none"
        for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
            if (shdrs[i].sh_type == SHT_SYMTAB) {
                symidx = i;
                break;
            }
            if (shdrs[i].sh_type == SHT_DYNSYM && symidx == 0) {
                symidx = i;
            }
        }
        if (symidx != 0
                && shdrs[symidx].sh_link < ehdr.e_shnum
                && shdrs[symidx].sh_offset <= file_size
                && shdrs[symidx].sh_size <= file_size - shdrs[symidx].sh_offset) {
            const Elf64_Shdr *str = &shdrs[shdrs[symidx].sh_link];
            if (str->sh_size > 0
                    && str->sh_offset <= file_size
                    && str->sh_size <= file_size - str->sh_offset) {
                nsyms = shdrs[symidx].sh_size / sizeof(Elf64_Sym);
                syms = malloc(nsyms * sizeof(Elf64_Sym));
                strtab = malloc(str->sh_size + 1);
                if (syms != NULL && strtab != NULL
                        && read_at(f, (long)shdrs[symidx].sh_offset, syms,
                                   nsyms * sizeof(Elf64_Sym))
                        && read_at(f, (long)str->sh_offset, strtab,
                                   str->sh_size)) {
                    strsize = str->sh_size;
                    strtab[strsize] = '\0';
                    have_symtab = shdrs[symidx].sh_type == SHT_SYMTAB;
                } else {
                    free(syms);
                    free(strtab);
                    syms = NULL;
                    strtab = NULL;
                    nsyms = 0;
                }
            }
        }
    }

    // The default restriction: lint only inside the function symbols'
    // ranges. Executable sections routinely interleave non-code that
    // decodes cleanly -- literal pools, jump tables, alignment
    // islands -- which a linear sweep lints as code (four copies of
    // SHA-1's round constant in libcrypto's literal pools once made
    // six of ten "dead write" findings). When the binary says where
    // its functions are, scanning only there removes those findings
    // at the source. Only .symtab qualifies: .dynsym survives
    // stripping but lists exports alone, and restricting to those
    // would silently skip almost every internal function -- a clean
    // report that scanned nothing -- so a stripped binary scans whole
    // sections exactly as before. STT_FUNC and STT_GNU_IFUNC symbols
    // place the functions; a table that kept its symbols but dropped
    // their types (some strippers do) must not exclude every byte, so
    // the restriction needs at least one. -A forces the full sweep,
    // and the census never restricts. Mach-O records no symbol sizes,
    // so this is an ELF-only gate.
    size_t nfunc_syms = 0;
    if (have_symtab && !g_scan_all && g_census == NULL && g_func == NULL) {
        for (size_t s = 0; s < nsyms; ++s) {
            unsigned type = syms[s].st_info & 0xfu;
            if ((type == STT_FUNC || type == STT_GNU_IFUNC)
                    && syms[s].st_shndx != 0
                    && syms[s].st_shndx < ehdr.e_shnum) {
                nfunc_syms++;
            }
        }
    }

    // Section names live in the e_shstrndx string table; the scan
    // needs them to recognize linker-synthesized PLT glue below.
    // Best-effort: index 0 is SHN_UNDEF ("no table"), and a missing
    // or malformed table just means no names to match, so every
    // executable section is scanned as before.
    char *shstr = NULL;
    uint64_t shstrsize = 0;
    if (ehdr.e_shstrndx != 0 && ehdr.e_shstrndx < ehdr.e_shnum) {
        const Elf64_Shdr *str = &shdrs[ehdr.e_shstrndx];
        if (str->sh_size > 0
                && str->sh_offset <= file_size
                && str->sh_size <= file_size - str->sh_offset) {
            shstr = malloc(str->sh_size + 1);
            if (shstr != NULL
                    && read_at(f, (long)str->sh_offset, shstr,
                               str->sh_size)) {
                shstrsize = str->sh_size;
                shstr[shstrsize] = '\0';
            } else {
                free(shstr);
                shstr = NULL;
            }
        }
    }

    // A stripped binary's function starts: its FDEs' (elf_fde_starts),
    // merged nameless into each section's anchors below, so that the
    // annotations, the census's pac-ret coverage, -d and -c see every
    // function with unwind information rather than the exports alone
    // (Fedora's stripped libxul read "2 of 2 functions"). .symtab
    // supersedes them, and a relocatable object's .eh_frame is
    // unrelocated. Best-effort like the rest: no starts on failure.
    // The correctness audit's unwind rows, of a linked binary only: a
    // relocatable object's .eh_frame is unrelocated. They stay
    // installed until the next file is scanned.
    armlint_summary_set_unwind(g_summary, NULL, 0);
    free(g_unwind_rows);
    g_unwind_rows = NULL;
    if ((g_features & ARMLINT_AUDIT_CORRECTNESS) != 0
            && ehdr.e_type != ET_REL) {
        size_t nrows;
        g_unwind_rows = elf_unwind_rows(f, shdrs, ehdr.e_shnum, shstr,
                                        shstrsize, file_size, &nrows);
        armlint_summary_set_unwind(g_summary, g_unwind_rows, nrows);
    }

    uint64_t *fstarts = NULL;
    size_t nfstarts = 0;
    if (!have_symtab && ehdr.e_type != ET_REL) {
        uint64_t covered = 0;
        (void)elf_fde_starts(f, shdrs, ehdr.e_shnum, shstr, shstrsize,
                             file_size, &fstarts, &nfstarts, &covered);
        // The census says what the starts cover, and counts no
        // functions by too few (ARMLINT_FDE_MIN_COVERAGE) -- nor by
        // .dynsym's exports alone, when there are none.
        armlint_census_fde_coverage(g_census, covered,
                                    elf_code_bytes(shdrs, ehdr.e_shnum,
                                                   shstr, shstrsize));
    }

    // The census's canary count needs the failure routine's address: in
    // a linked binary one set for the file, in an object the call
    // sites of each section (below).
    uint64_t *chk_targets = NULL;
    size_t nchk_targets = 0;
    bool chk_known = g_census != NULL && ehdr.e_type == ET_REL;
    if (g_census != NULL && ehdr.e_type != ET_REL
            && elf_stack_chk_targets(f, shdrs, ehdr.e_shnum, shstr,
                                     shstrsize, file_size, &chk_targets,
                                     &nchk_targets)) {
        armlint_census_stack_chk(g_census, chk_targets, nchk_targets,
                                 NULL, 0);
        chk_known = true;
    }

    int errors = 0;
    for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        const Elf64_Shdr *shdr = &shdrs[i];
        if (shdr->sh_type != SHT_PROGBITS
            || !(shdr->sh_flags & SHF_EXECINSTR)
            || shdr->sh_size == 0) {
            continue;
        }
        // The ELF analogue of Mach-O stub glue: .plt, .iplt, and the
        // CET/BTI-era .plt.* variants are fixed-format linker
        // trampolines, not compiler output, so a finding there
        // restates the psABI. The name is the only marker -- their
        // sh_type is plain SHT_PROGBITS.
        const char *sname = "";
        if (shstr != NULL && shdr->sh_name < shstrsize) {
            sname = shstr + shdr->sh_name;
            if (elf_is_plt(sname)) {
                continue;
            }
        }
        g_json_section = sname;
        if (shdr->sh_offset > file_size
            || shdr->sh_size > file_size - shdr->sh_offset) {
            fprintf(stderr, "%s: section %u out of bounds\n", path, i);
            errors = -1;
            break;
        }

        // This section's anchors: defined symbols the table assigns to
        // section i. st_value is absolute in linked binaries and
        // section-relative in ET_REL objects (where sh_addr, normally
        // 0, still offsets it) -- in both cases the same space as
        // sh_addr + buffer offset, under which findings resolve.
        // Three filters: mapping symbols ($x/$d mark code/data runs,
        // not functions); STT_FUNC of any binding (a C or Go function,
        // local or exported); STT_NOTYPE only when non-local --
        // assembly functions carry no .type and surface as global
        // NOTYPE, but *local* NOTYPE labels are inner jump targets
        // that Mach-O assemblers never emit into the symtab, and
        // admitting them would fork the fixture snapshots by host
        // object format. STT_OBJECT is dropped so a data island inside
        // .text cannot claim the code after it.
        armlint_symbol *table = NULL;
        anchor *tmp = NULL;
        size_t ntable = 0;
        size_t sec_starts = 0;
        for (size_t k = 0; k < nfstarts; ++k) {
            sec_starts += fstarts[k] >= shdr->sh_addr
                && fstarts[k] - shdr->sh_addr < shdr->sh_size;
        }
        if (nsyms + sec_starts > 0) {
            tmp = malloc((nsyms + sec_starts) * sizeof(*tmp));
            table = malloc((nsyms + sec_starts) * sizeof(*table));
            if (tmp != NULL && table != NULL) {
                size_t n = 0;
                for (size_t k = 0; k < nfstarts; ++k) {
                    if (fstarts[k] >= shdr->sh_addr
                            && fstarts[k] - shdr->sh_addr < shdr->sh_size) {
                        tmp[n].vaddr = fstarts[k];
                        tmp[n].name = NULL;
                        tmp[n].external = false;
                        tmp[n].size = 0;
                        n++;
                    }
                }
                for (size_t s = 0; s < nsyms; ++s) {
                    const Elf64_Sym *sym = &syms[s];
                    unsigned type = sym->st_info & 0xfu;
                    unsigned bind = sym->st_info >> 4;
                    if (sym->st_shndx != i || sym->st_name >= strsize) {
                        continue;
                    }
                    const char *name = strtab + sym->st_name;
                    if (name[0] == '\0' || name[0] == '$') {
                        continue;
                    }
                    if (type != STT_FUNC
                        && !(type == STT_NOTYPE && bind != STB_LOCAL)) {
                        continue;
                    }
                    tmp[n].vaddr = sym->st_value
                        + (ehdr.e_type == ET_REL ? shdr->sh_addr : 0);
                    tmp[n].name = name;
                    tmp[n].external = bind != STB_LOCAL;
                    // st_size bounds the annotation's reach; 0 (an
                    // assembler label without .size) means unknown.
                    tmp[n].size = sym->st_size;
                    n++;
                }
                ntable = anchors_finish(tmp, n, table);
            }
        }

        // This section's kept ranges under the restriction: its
        // function symbols, section-relative (st_value is absolute in
        // a linked binary, section-relative in an ET_REL object). An
        // unsized symbol -- an assembly label without .size -- extends
        // to the next function's start or the section end. A section
        // with no function symbol at all is masked whole: the table
        // positively places the functions, and this is not where it
        // put any. Allocation failure keeps the unmasked full sweep.
        code_range *keep = NULL;
        size_t nkeep = 0;
        bool restricted = false;
        if (g_func != NULL) {
            // -f: the named function's sites, or nothing from this
            // section. Skipped whole rather than scanned masked, so a
            // name matching nowhere leaves stdout empty under --json.
            int m = keep_named_function(table, ntable, shdr->sh_addr,
                                        shdr->sh_size, &keep);
            if (m < 0) {
                fprintf(stderr, "%s: failed to allocate the -f ranges\n",
                    path);
                free(tmp);
                free(table);
                errors = -1;
                break;
            }
            if (m == 0) {
                free(tmp);
                free(table);
                continue;
            }
            nkeep = (size_t)m;
            restricted = true;
        } else if (nfunc_syms > 0) {
            keep = malloc(nfunc_syms * sizeof(*keep));
            if (keep != NULL) {
                restricted = true;
                for (size_t s = 0; s < nsyms; ++s) {
                    const Elf64_Sym *sym = &syms[s];
                    unsigned type = sym->st_info & 0xfu;
                    if ((type != STT_FUNC && type != STT_GNU_IFUNC)
                            || sym->st_shndx != i) {
                        continue;
                    }
                    uint64_t off;
                    if (ehdr.e_type == ET_REL) {
                        off = sym->st_value;
                    } else if (sym->st_value >= shdr->sh_addr) {
                        off = sym->st_value - shdr->sh_addr;
                    } else {
                        continue;
                    }
                    if (off >= shdr->sh_size) {
                        continue;
                    }
                    keep[nkeep].start = off;
                    keep[nkeep].end = sym->st_size > shdr->sh_size - off
                        ? shdr->sh_size : off + sym->st_size;
                    nkeep++;
                }
                qsort(keep, nkeep, sizeof(*keep), code_range_cmp);
                for (size_t k = 0; k < nkeep; ++k) {
                    if (keep[k].end == keep[k].start) {
                        keep[k].end = k + 1 < nkeep ? keep[k + 1].start
                                                    : shdr->sh_size;
                    }
                }
                g_restrict_symbols += nkeep;
            }
        }

        // ELF has no arm64e slice concept: pac-ret/BTI on Linux is
        // recorded in .note.gnu.property, not the cpusubtype, so the
        // Mach-O auto-arm does not apply here -- pass the baseline.
        uint64_t *relocs = NULL;
        size_t nrelocs = 0;
        if (ehdr.e_type == ET_REL
                && !elf_relocated_words(f, shdrs, ehdr.e_shnum, i,
                                        shdr->sh_size, file_size,
                                        &relocs, &nrelocs)) {
            fprintf(stderr, "%s: failed to read the relocations of section "
                "%u; cannot tell which instructions they patch\n", path, i);
            free(keep);
            free(tmp);
            free(table);
            errors = -1;
            break;
        }
        uint64_t *chk_sites = NULL;
        size_t nchk_sites = 0;
        if (g_census != NULL && ehdr.e_type == ET_REL) {
            if (!elf_stack_chk_sites(f, shdrs, ehdr.e_shnum, i,
                                     shdr->sh_addr, file_size, syms, nsyms,
                                     strtab, strsize, &chk_sites,
                                     &nchk_sites)) {
                fprintf(stderr, "%s: failed to allocate the call sites of "
                    "section %u\n", path, i);
                free(relocs);
                free(keep);
                free(tmp);
                free(table);
                errors = -1;
                break;
            }
            armlint_census_stack_chk(g_census, NULL, 0, chk_sites,
                                     nchk_sites);
        }
        int n = scan_code(f, path, (long)shdr->sh_offset, shdr->sh_size,
                          shdr->sh_addr, handle, g_features, table, ntable,
                          restricted, keep, nkeep, relocs, nrelocs);
        free(chk_sites);
        free(relocs);
        free(keep);
        free(tmp);
        free(table);
        if (n < 0) {
            errors = -1;
            break;
        }
        errors += n;
    }
    // The census keeps the arrays it was given; leave it none to dangle.
    if (chk_known) {
        armlint_census_stack_chk(g_census, NULL, 0, NULL, 0);
    }
    free(chk_targets);
    free(fstarts);
    free(shdrs);
    free(syms);
    free(strtab);
    free(shstr);
    return errors;
}

// Scan a single Mach-O 64-bit slice. base_offset is its byte offset
// within the file (0 for thin Mach-O, fat_arch.offset for fat).
// slice_size bounds it.
static int scan_macho(FILE *f, const char *path, long base_offset,
                      uint64_t slice_size, csh handle)
{
    // An ELF file's unwind rows describe none of this.
    armlint_summary_set_unwind(g_summary, NULL, 0);
    mach_header_64 mh;
    if (slice_size < sizeof(mh)
            || !read_at(f, base_offset, &mh, sizeof(mh))) {
        fprintf(stderr, "%s: failed to read Mach-O header\n", path);
        return -1;
    }
    if (mh.magic != MH_MAGIC_64) {
        fprintf(stderr, "%s: unsupported Mach-O magic 0x%08x\n",
            path, mh.magic);
        return -1;
    }
    if ((uint32_t)mh.cputype != CPU_TYPE_ARM64) {
        fprintf(stderr, "%s: not an ARM64 Mach-O (cputype=0x%08x)\n",
            path, (uint32_t)mh.cputype);
        return -1;
    }
    if (mh.ncmds > 4096) {
        fprintf(stderr, "%s: implausible ncmds=%u\n", path, mh.ncmds);
        return -1;
    }
    if ((uint64_t)mh.sizeofcmds > slice_size - sizeof(mh)) {
        fprintf(stderr, "%s: sizeofcmds exceeds slice\n", path);
        return -1;
    }

    // An arm64e slice has opted into the PAC ABI: every function
    // signs its return address and routes indirect calls through the
    // authenticated branches. Two things follow, and arm64e arms
    // both. First, the PAC audit (-a pac): its central assumption
    // (the binary opted into pac-ret) is exactly true here, whereas a
    // plain arm64 slice never opted in and arming there would flag
    // every function's unsigned spill (the reason the audit is
    // opt-in). Second, the PAuth fold (-m pauth): arm64e mandates
    // Armv8.3 FEAT_PAuth, so the combined RETAA/RETAB it suggests are
    // guaranteed to decode and run -- which is what an -m feature
    // flag asserts -- and the split autibsp+ret epilogues it folds
    // are exactly what arm64e code emits. Neither of the other -m
    // features is implied: arm64e is a statement about pointer auth,
    // not about CSSC/LRCPC2/LSE. Explicit flags still force any of
    // these on any slice.
    //
    // arm64e.x1 has opted into the same ABI but is deliberately not
    // armed. Its functions sign and authenticate with FEAT_PAuth_LR
    // (pacibsppc, autibsppc, retabsppc), which Capstone 5 does not
    // decode and neither check models, so the audit would report
    // every function's LR spill as unsigned: 1,325 of 1,325 in the
    // x1 slice of macOS 27's /bin/bash.
    unsigned features = g_features;
    if (((uint32_t)mh.cpusubtype & CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E) {
        features |= ARMLINT_AUDIT_PAC | ARMLINT_FEATURE_PAUTH;
    }

    // Walk the load commands, collecting rather than scanning: the
    // code sections to lint, the __TEXT vmaddr (the base
    // LC_FUNCTION_STARTS deltas accumulate from), and the two
    // linkedit commands symbolization reads. Those sort after the
    // segments, so scanning inline would annotate nothing.
    long lc_offset = base_offset + (long)sizeof(mh);
    long lc_end = lc_offset + (long)mh.sizeofcmds;

    struct code_section {
        uint64_t offset;    // slice-relative file offset
        uint64_t size;
        uint64_t addr;
        uint32_t ordinal;   // 1-based across all segments, as n_sect counts
        uint32_t reloff;    // an object's relocation entries
        uint32_t nreloc;
        char name[34];      // "__TEXT,__text", for the --json document
    } *sections = NULL;
    size_t nsections = 0, sections_cap = 0;
    // The import stubs (S_SYMBOL_STUBS), for the census's canary count:
    // entry k of one is reserved2 bytes long and imports the symbol at
    // indirect-table index reserved1 + k.
    struct stub_section {
        uint64_t addr;
        uint64_t size;
        uint32_t first;     // reserved1
        uint32_t stride;    // reserved2
    } stubs[16];
    size_t nstubs = 0;
    symtab_command st;
    dysymtab_command dst;
    linkedit_data_command fs;
    bool have_st = false, have_fs = false, have_text = false;
    bool have_dst = false;
    uint64_t text_vmaddr = 0;
    uint32_t sect_ordinal = 0;

    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        if (lc_offset + (long)sizeof(load_command_hdr) > lc_end) {
            fprintf(stderr, "%s: load command %u truncated\n", path, i);
            goto fail;
        }
        load_command_hdr lc;
        if (!read_at(f, lc_offset, &lc, sizeof(lc))) {
            fprintf(stderr, "%s: failed to read load command %u\n", path, i);
            goto fail;
        }
        if (lc.cmdsize < sizeof(lc)
                || (long)lc.cmdsize > lc_end - lc_offset) {
            fprintf(stderr, "%s: invalid cmdsize on load command %u\n", path, i);
            goto fail;
        }

        if (lc.cmd == LC_SEGMENT_64) {
            if (lc.cmdsize < sizeof(segment_command_64)) {
                fprintf(stderr, "%s: short LC_SEGMENT_64\n", path);
                goto fail;
            }
            segment_command_64 seg;
            if (!read_at(f, lc_offset, &seg, sizeof(seg))) {
                fprintf(stderr, "%s: failed to read segment %u\n", path, i);
                goto fail;
            }
            if (seg.nsects > 1024) {
                fprintf(stderr, "%s: implausible nsects=%u\n", path, seg.nsects);
                goto fail;
            }
            uint64_t need = (uint64_t)sizeof(seg)
                + (uint64_t)seg.nsects * sizeof(section_64);
            if (need > lc.cmdsize) {
                fprintf(stderr, "%s: section headers overflow segment\n", path);
                goto fail;
            }
            if (strncmp(seg.segname, "__TEXT", sizeof(seg.segname)) == 0) {
                text_vmaddr = seg.vmaddr;
                have_text = true;
            }
            long sects_off = lc_offset + (long)sizeof(seg);
            for (uint32_t j = 0; j < seg.nsects; ++j) {
                section_64 sec;
                long off = sects_off + (long)j * (long)sizeof(sec);
                if (!read_at(f, off, &sec, sizeof(sec))) {
                    fprintf(stderr, "%s: failed to read section %u of segment %u\n",
                        path, j, i);
                    goto fail;
                }
                sect_ordinal++;     // n_sect counts every section
                if (!(sec.flags & S_ATTR_PURE_INSTRUCTIONS) || sec.size == 0) {
                    continue;
                }
                // Linker-synthesized import glue is not compiler
                // output, so a finding there restates the dyld ABI
                // rather than a codegen miss. Three sections
                // qualify: __stubs (type S_SYMBOL_STUBS), the
                // classic lazy-binding __stub_helper -- each fixed
                // 12-byte entry LDRs its lazy-bind-info offset into
                // w16 from an inline literal, exactly the shape
                // check_ldr_literal_const flags, so one minos<12
                // binary can contribute hundreds of spurious
                // findings -- and ld's __objc_stubs msgSend
                // trampolines. Skipped before the bounds check, like
                // any other unscanned section, and thereby excluded
                // from the census too.
                if ((sec.flags & SECTION_TYPE) == S_SYMBOL_STUBS
                        && sec.reserved2 >= 4
                        && nstubs < sizeof(stubs) / sizeof(stubs[0])) {
                    stubs[nstubs].addr = sec.addr;
                    stubs[nstubs].size = sec.size;
                    stubs[nstubs].first = sec.reserved1;
                    stubs[nstubs].stride = sec.reserved2;
                    nstubs++;
                }
                if ((sec.flags & SECTION_TYPE) == S_SYMBOL_STUBS
                        || strncmp(sec.sectname, "__stub_helper",
                                   sizeof(sec.sectname)) == 0
                        || strncmp(sec.sectname, "__objc_stubs",
                                   sizeof(sec.sectname)) == 0) {
                    continue;
                }
                if ((uint64_t)sec.offset > slice_size
                        || sec.size > slice_size - (uint64_t)sec.offset) {
                    fprintf(stderr, "%s: section %.16s,%.16s out of bounds\n",
                        path, sec.segname, sec.sectname);
                    goto fail;
                }
                if (nsections == sections_cap) {
                    size_t cap = sections_cap == 0 ? 8 : sections_cap * 2;
                    struct code_section *grown =
                        realloc(sections, cap * sizeof(*sections));
                    if (grown == NULL) {
                        fprintf(stderr, "%s: failed to allocate section list\n",
                            path);
                        goto fail;
                    }
                    sections = grown;
                    sections_cap = cap;
                }
                sections[nsections].offset = sec.offset;
                sections[nsections].size = sec.size;
                sections[nsections].addr = sec.addr;
                sections[nsections].ordinal = sect_ordinal;
                sections[nsections].reloff = sec.reloff;
                sections[nsections].nreloc = sec.nreloc;
                snprintf(sections[nsections].name,
                    sizeof(sections[nsections].name), "%.16s,%.16s",
                    sec.segname, sec.sectname);
                nsections++;
            }
        } else if (lc.cmd == LC_SYMTAB
                   && lc.cmdsize >= sizeof(symtab_command)) {
            have_st = read_at(f, lc_offset, &st, sizeof(st));
        } else if (lc.cmd == LC_DYSYMTAB
                   && lc.cmdsize >= sizeof(dysymtab_command)) {
            have_dst = read_at(f, lc_offset, &dst, sizeof(dst));
        } else if (lc.cmd == LC_FUNCTION_STARTS
                   && lc.cmdsize >= sizeof(linkedit_data_command)) {
            have_fs = read_at(f, lc_offset, &fs, sizeof(fs));
        }
        lc_offset += (long)lc.cmdsize;
    }

    // Symbolization inputs, loaded whole per slice and shared by every
    // code section: the nlist array with its string table, and the
    // decoded function-start addresses. Best-effort throughout --
    // absence (a stripped binary; Go's linker emits neither) or
    // malformed metadata degrades to unannotated findings. All
    // linkedit offsets are slice-relative. Every mode wants the
    // boundaries: the summary's by-function table, -v finding
    // annotations, -f, the census's per-function pac-ret coverage,
    // -d's functions and -c's.
    bool want_symbols = true;
    nlist_64 *nl = NULL;
    size_t nsyms = 0;
    char *strtab = NULL;
    uint64_t strsize = 0;
    uint64_t *fstarts = NULL;
    size_t nfstarts = 0;
    if (want_symbols && have_st && st.nsyms > 0
            && st.nsyms < (1u << 24)
            && (uint64_t)st.symoff <= slice_size
            && (uint64_t)st.nsyms * sizeof(nlist_64)
                <= slice_size - st.symoff
            && st.strsize > 0
            && (uint64_t)st.stroff <= slice_size
            && (uint64_t)st.strsize <= slice_size - st.stroff) {
        nl = malloc((size_t)st.nsyms * sizeof(nlist_64));
        strtab = malloc((size_t)st.strsize + 1);
        if (nl != NULL && strtab != NULL
                && read_at(f, base_offset + (long)st.symoff, nl,
                           (size_t)st.nsyms * sizeof(nlist_64))
                && read_at(f, base_offset + (long)st.stroff, strtab,
                           st.strsize)) {
            nsyms = st.nsyms;
            strsize = st.strsize;
            strtab[strsize] = '\0';
        } else {
            free(nl);
            free(strtab);
            nl = NULL;
            strtab = NULL;
        }
    }
    if (want_symbols && have_fs && have_text
            && fs.datasize > 0
            && (uint64_t)fs.dataoff <= slice_size
            && (uint64_t)fs.datasize <= slice_size - fs.dataoff) {
        // The blob is a ULEB128 stream: deltas between successive
        // function entries, the first relative to __TEXT's vmaddr; a
        // zero where a new delta would begin terminates it (the tail
        // is zero padding). Each entry consumes at least one byte, so
        // datasize bounds the count.
        uint8_t *blob = malloc(fs.datasize);
        fstarts = malloc((size_t)fs.datasize * sizeof(uint64_t));
        if (blob != NULL && fstarts != NULL
                && read_at(f, base_offset + (long)fs.dataoff, blob,
                           fs.datasize)) {
            const uint8_t *p = blob;
            const uint8_t *end = blob + fs.datasize;
            uint64_t addr = text_vmaddr;
            while (p < end && *p != 0) {
                uint64_t delta = 0;
                unsigned shift = 0;
                bool malformed = false;
                for (;;) {
                    if (p == end || shift >= 64) {
                        malformed = true;   // dangling continuation bit
                        break;
                    }
                    uint8_t byte = *p++;
                    delta |= (uint64_t)(byte & 0x7fu) << shift;
                    shift += 7;
                    if ((byte & 0x80u) == 0) {
                        break;
                    }
                }
                if (malformed) {
                    break;      // keep the valid prefix
                }
                addr += delta;
                fstarts[nfstarts++] = addr;
            }
        } else {
            free(fstarts);
            fstarts = NULL;
        }
        free(blob);
    }

    // The census's canary count: in a linked image, the failure
    // routine's definition and the __stubs entries importing it,
    // resolvable when the image has its symbol table and, if it
    // imports the routine, the stub that does; in an object, the call
    // sites its relocations bind to it, per section below.
    uint64_t *chk_targets = NULL;
    size_t nchk_targets = 0, chk_cap = 0;
    bool chk_known = g_census != NULL && mh.filetype == MH_OBJECT
        && nl != NULL;
    if (g_census != NULL && mh.filetype != MH_OBJECT && nl != NULL) {
        bool imported = false, ok = true;
        size_t resolved = 0;
        for (size_t s = 0; s < nsyms && ok; ++s) {
            if ((nl[s].n_type & N_STAB_MASK) != 0 || nl[s].n_strx >= strsize
                    || !is_stack_chk_fail(strtab + nl[s].n_strx)) {
                continue;
            }
            if ((nl[s].n_type & N_TYPE_MASK) == N_SECT) {
                ok = u64_push(&chk_targets, &nchk_targets, &chk_cap,
                              nl[s].n_value);
            } else {
                imported = true;
            }
        }
        uint32_t *ind = NULL;
        if (have_dst && dst.nindirectsyms > 0 && dst.nindirectsyms < (1u << 24)
                && (uint64_t)dst.indirectsymoff <= slice_size
                && (uint64_t)dst.nindirectsyms * 4u
                    <= slice_size - dst.indirectsymoff) {
            ind = malloc((size_t)dst.nindirectsyms * 4u);
            if (ind != NULL && !read_at(f, base_offset
                                        + (long)dst.indirectsymoff, ind,
                                        (size_t)dst.nindirectsyms * 4u)) {
                free(ind);
                ind = NULL;
            }
        }
        for (size_t k = 0; k < nstubs && ind != NULL && ok; ++k) {
            for (uint64_t e = 0; (e + 1) * stubs[k].stride <= stubs[k].size
                     && ok; ++e) {
                uint64_t idx = stubs[k].first + e;
                if (idx >= dst.nindirectsyms || ind[idx] >= nsyms
                        || nl[ind[idx]].n_strx >= strsize
                        || !is_stack_chk_fail(strtab + nl[ind[idx]].n_strx)) {
                    continue;
                }
                ok = u64_push(&chk_targets, &nchk_targets, &chk_cap,
                              stubs[k].addr + e * stubs[k].stride);
                resolved++;
            }
        }
        free(ind);
        if (!ok) {
            fprintf(stderr, "%s: failed to allocate the stub targets\n", path);
            free(chk_targets);
            free(sections);
            free(nl);
            free(strtab);
            free(fstarts);
            return -1;
        }
        nchk_targets = sort_unique_u64(chk_targets, nchk_targets);
        if (!imported || resolved > 0) {
            armlint_census_stack_chk(g_census, chk_targets, nchk_targets,
                                     NULL, 0);
            chk_known = true;
        }
    }

    int errors = 0;
    for (size_t sidx = 0; sidx < nsections; ++sidx) {
        const struct code_section *cs = &sections[sidx];
        // Assemble this section's anchor table: nlist definitions
        // claiming its ordinal, plus function starts landing inside
        // it. A function start usually duplicates some symbol's
        // address; anchors_finish keeps the named external one. Stab
        // entries are debug records, not definitions, and unlike ELF
        // there is no type field to filter on -- any named definition
        // in a code section anchors (which is also what keeps the
        // Darwin-only fixtures' non-.globl labels annotating).
        armlint_symbol *table = NULL;
        anchor *tmp = NULL;
        size_t ntable = 0;
        size_t max = nsyms + nfstarts;
        if (max > 0) {
            tmp = malloc(max * sizeof(*tmp));
            table = malloc(max * sizeof(*table));
            if (tmp != NULL && table != NULL) {
                size_t n = 0;
                for (size_t s = 0; s < nsyms; ++s) {
                    const nlist_64 *sym = &nl[s];
                    if ((sym->n_type & N_STAB_MASK) != 0
                            || (sym->n_type & N_TYPE_MASK) != N_SECT
                            || sym->n_sect != cs->ordinal
                            || sym->n_strx >= strsize) {
                        continue;
                    }
                    const char *name = strtab + sym->n_strx;
                    if (name[0] == '\0') {
                        continue;
                    }
                    tmp[n].vaddr = sym->n_value;
                    tmp[n].name = name;
                    tmp[n].external = (sym->n_type & N_EXT) != 0;
                    tmp[n].size = 0;   // nlist records no extent
                    n++;
                }
                for (size_t s = 0; s < nfstarts; ++s) {
                    if (fstarts[s] >= cs->addr
                            && fstarts[s] - cs->addr < cs->size) {
                        tmp[n].vaddr = fstarts[s];
                        tmp[n].name = NULL;
                        tmp[n].external = false;
                        tmp[n].size = 0;
                        n++;
                    }
                }
                ntable = anchors_finish(tmp, n, table);
            }
        }
        g_json_section = cs->name;
        // Restricted only under -f: nlist records no symbol sizes, so
        // there is nothing to place a function's end by except the
        // next anchor, which is what -f settles for.
        code_range *keep = NULL;
        size_t nkeep = 0;
        bool restricted = false;
        if (g_func != NULL) {
            int m = keep_named_function(table, ntable, cs->addr, cs->size,
                                        &keep);
            if (m < 0) {
                fprintf(stderr, "%s: failed to allocate the -f ranges\n",
                    path);
                free(tmp);
                free(table);
                errors = -1;
                break;
            }
            if (m == 0) {
                free(tmp);
                free(table);
                continue;
            }
            nkeep = (size_t)m;
            restricted = true;
        }
        uint64_t *relocs = NULL;
        size_t nrelocs = 0;
        if (mh.filetype == MH_OBJECT
                && !macho_relocated_words(f, base_offset, slice_size,
                                          cs->reloff, cs->nreloc, cs->size,
                                          &relocs, &nrelocs)) {
            fprintf(stderr, "%s: failed to read the relocations of %s; "
                "cannot tell which instructions they patch\n", path,
                cs->name);
            free(keep);
            free(tmp);
            free(table);
            errors = -1;
            break;
        }
        uint64_t *chk_sites = NULL;
        size_t nchk_sites = 0;
        if (chk_known && mh.filetype == MH_OBJECT
                && !macho_stack_chk_sites(f, base_offset, slice_size,
                                          cs->reloff, cs->nreloc, cs->addr,
                                          cs->size, nl, nsyms, strtab,
                                          strsize, &chk_sites,
                                          &nchk_sites)) {
            fprintf(stderr, "%s: failed to read the relocations of %s\n",
                path, cs->name);
            free(relocs);
            free(keep);
            free(tmp);
            free(table);
            errors = -1;
            break;
        }
        if (chk_known && mh.filetype == MH_OBJECT) {
            armlint_census_stack_chk(g_census, NULL, 0, chk_sites,
                                     nchk_sites);
        }
        int n = scan_code(f, path, base_offset + (long)cs->offset,
                          cs->size, cs->addr, handle, features,
                          table, ntable, restricted, keep, nkeep,
                          relocs, nrelocs);
        free(chk_sites);
        free(relocs);
        free(keep);
        free(tmp);
        free(table);
        if (n < 0) {
            errors = -1;
            break;
        }
        errors += n;
    }
    // The census keeps the arrays it was given; leave it none to dangle.
    if (chk_known) {
        armlint_census_stack_chk(g_census, NULL, 0, NULL, 0);
    }
    free(chk_targets);

    free(sections);
    free(nl);
    free(strtab);
    free(fstarts);
    return errors;

fail:
    free(sections);
    return -1;
}

// The variant name lipo prints for an ARM64 cpusubtype, or NULL for
// a variant this table does not know.
static const char *arm64_variant_name(uint32_t cpusubtype)
{
    switch (cpusubtype & CPU_SUBTYPE_MASK) {
    case CPU_SUBTYPE_ARM64_ALL:
        return "arm64";
    case CPU_SUBTYPE_ARM64_V8:
        return "arm64v8";
    case CPU_SUBTYPE_ARM64E:
        return "arm64e";
    case CPU_SUBTYPE_ARM64E_X1:
        return "arm64e.x1";
    default:
        return NULL;
    }
}

// One ARM64-family entry of a fat header: its index among all the
// fat_arch entries (as `otool -f` numbers them), its cpusubtype, and
// where it lies in the file.
typedef struct {
    uint32_t index;
    uint32_t cpusubtype;
    uint64_t offset;
    uint64_t size;
} arm64_slice;

// Print a slice as "2 (arm64e.x1)", falling back to the raw variant
// number for a cpusubtype arm64_variant_name does not know.
static void print_slice(FILE *out, const arm64_slice *s)
{
    const char *name = arm64_variant_name(s->cpusubtype);
    if (name != NULL) {
        fprintf(out, "%" PRIu32 " (%s)", s->index, name);
    } else {
        fprintf(out, "%" PRIu32 " (arm64 variant %" PRIu32 ")", s->index,
            s->cpusubtype & CPU_SUBTYPE_MASK);
    }
}

// Walk a fat binary and scan its ARM64-family slices. arm64, arm64e
// and arm64e.x1 all share CPU_TYPE_ARM64, and one file may hold
// several: macOS 27's /bin/bash, /usr/bin/ssh and /usr/lib/dyld each
// carry an arm64e and an arm64e.x1 slice, two compilations of one
// program, so scanning both reports each program about twice. By
// default one slice is scanned, the lowest variant -- the most widely
// runnable (arm64 before arm64e before arm64e.x1), and for those two
// system slices also the one Capstone 5 can read, since the x1 code's
// FEAT_PAuth_LR prologues and epilogues are undecodable to it (3,140
// words in /bin/bash). A note on stderr names what was skipped.
// -s all scans every ARM64 slice; -s INDEX or -s NAME picks one.
static int scan_fat(FILE *f, const char *path, bool is_fat_64,
                    uint64_t file_size, csh handle)
{
    fat_header fh;
    if (!read_at(f, 0, &fh, sizeof(fh))) {
        fprintf(stderr, "%s: failed to read fat header\n", path);
        return -1;
    }
    uint32_t nfat = be32(fh.nfat_arch);
    if (nfat > 256) {
        fprintf(stderr, "%s: implausible nfat_arch=%u\n", path, nfat);
        return -1;
    }

    size_t arch_size = is_fat_64 ? sizeof(fat_arch_64) : sizeof(fat_arch_32);
    long arches_off = (long)sizeof(fh);

    // nfat is at most 256, so every ARM64 entry fits.
    arm64_slice slices[256];
    size_t nslices = 0;
    for (uint32_t i = 0; i < nfat; ++i) {
        uint32_t cputype, cpusubtype;
        uint64_t off, size;
        long entry = arches_off + (long)i * (long)arch_size;
        if (is_fat_64) {
            fat_arch_64 a;
            if (!read_at(f, entry, &a, sizeof(a))) {
                fprintf(stderr, "%s: failed to read fat arch %u\n", path, i);
                return -1;
            }
            cputype = be32(a.cputype);
            cpusubtype = be32(a.cpusubtype);
            off = be64(a.offset);
            size = be64(a.size);
        } else {
            fat_arch_32 a;
            if (!read_at(f, entry, &a, sizeof(a))) {
                fprintf(stderr, "%s: failed to read fat arch %u\n", path, i);
                return -1;
            }
            cputype = be32(a.cputype);
            cpusubtype = be32(a.cpusubtype);
            off = (uint64_t)be32(a.offset);
            size = (uint64_t)be32(a.size);
        }
        if (cputype != CPU_TYPE_ARM64) {
            continue;
        }
        if (off > file_size || size > file_size - off) {
            fprintf(stderr, "%s: fat arch %u out of bounds\n", path, i);
            return -1;
        }
        slices[nslices].index = i;
        slices[nslices].cpusubtype = cpusubtype;
        slices[nslices].offset = off;
        slices[nslices].size = size;
        nslices++;
    }
    if (nslices == 0) {
        fprintf(stderr, "%s: fat binary contains no ARM64 slice\n", path);
        return -1;
    }

    bool all = g_slice != NULL && strcmp(g_slice, "all") == 0;
    size_t pick = 0;
    if (all) {
        // Every slice; pick is unused.
    } else if (g_slice != NULL) {
        char *end;
        unsigned long want = strtoul(g_slice, &end, 10);
        bool by_index = g_slice[0] >= '0' && g_slice[0] <= '9'
            && *end == '\0';
        pick = nslices;
        for (size_t k = 0; k < nslices; k++) {
            const char *name = arm64_variant_name(slices[k].cpusubtype);
            if (by_index ? slices[k].index == want
                    : name != NULL && strcmp(name, g_slice) == 0) {
                pick = k;
                break;
            }
        }
        if (pick == nslices) {
            fprintf(stderr, "%s: no ARM64 slice '%s'; the slices are",
                path, g_slice);
            for (size_t k = 0; k < nslices; k++) {
                fputs(k == 0 ? " " : ", ", stderr);
                print_slice(stderr, &slices[k]);
            }
            fputc('\n', stderr);
            return -1;
        }
    } else {
        for (size_t k = 1; k < nslices; k++) {
            if ((slices[k].cpusubtype & CPU_SUBTYPE_MASK)
                    < (slices[pick].cpusubtype & CPU_SUBTYPE_MASK)) {
                pick = k;
            }
        }
    }
    if (!all && nslices > 1) {
        fprintf(stderr, "%s: scanning ARM64 slice ", path);
        print_slice(stderr, &slices[pick]);
        fputs(", skipping", stderr);
        bool first = true;
        for (size_t k = 0; k < nslices; k++) {
            if (k == pick) {
                continue;
            }
            fputs(first ? " " : ", ", stderr);
            print_slice(stderr, &slices[k]);
            first = false;
        }
        fputs("; -s all scans every slice\n", stderr);
    }

    int errors = 0;
    for (size_t k = 0; k < nslices; k++) {
        if (!all && k != pick) {
            continue;
        }
        g_json_slice = arm64_variant_name(slices[k].cpusubtype);
        int n = scan_macho(f, path, (long)slices[k].offset, slices[k].size,
                           handle);
        g_json_slice = NULL;
        if (n < 0) {
            return -1;
        }
        errors += n;
    }
    return errors;
}

// The command line. Every option has a long name, which is the
// documented spelling, and a one-letter alias, kept because the
// letters predate the names and scripts use them. The letters shared
// with x86lint (-v, -A, -f, -i, -c, -m, -a and --json) mean the same
// thing in both tools, so a reader of one report can read the other,
// and so do the long names. This table is also what --help and a
// usage error print, so no option can be parsed without being
// documented.
enum option_id {
    OPT_VERBOSE,
    OPT_ALL_BYTES,
    OPT_FUNCTION,
    OPT_BTI,
    OPT_ISA,
    OPT_DUPLICATES,
    OPT_CONSTANTS,
    OPT_JSON,
    OPT_ASSUME,
    OPT_ENABLE,
    OPT_SLICE,
    OPT_LIBPATH,
    OPT_HELP,
};

struct option_spec {
    enum option_id id;
    const char *shrt;   // the one-letter alias, or NULL
    const char *lng;    // the long name
    const char *arg;    // what the help calls the value, or NULL for a switch
    const char *help;   // wrapped at its newlines
};

static const struct option_spec options[] = {
    {OPT_VERBOSE, "-v", "--verbose", NULL,
     "print each finding with its one-line summary"},
    {OPT_ALL_BYTES, "-A", "--all-bytes", NULL,
     "scan every byte, not only the sized functions"},
    {OPT_FUNCTION, "-f", "--function", "FUNC",
     "scan only the function named FUNC"},
    {OPT_BTI, "-b", "--bti", NULL,
     "also verify the BTI landing pads (ELF)"},
    {OPT_ISA, "-i", "--isa", NULL,
     "an ISA census in place of the lint scan"},
    {OPT_DUPLICATES, "-d", "--duplicates", NULL,
     "also report the functions that copy one another"},
    {OPT_CONSTANTS, "-c", "--constants", NULL,
     "also report the constants MOVZ/MOVK chains build"},
    {OPT_JSON, NULL, "--json", NULL,
     "the findings as a JSON document on stdout"},
    // "assume" rather than "feature" because not every value is one:
    // v8 and spidermonkey name the JIT whose dump the input is.
    {OPT_ASSUME, "-m", "--assume", "FEATURE",
     "the target has FEATURE: cssc, lrcpc2, pauth, lse,\n"
     "cmpbr, sha3 or fp16; v8 and spidermonkey name a JIT dump;\n"
     "aapcs64 says calls and returns follow the standard"},
    {OPT_ENABLE, "-a", "--enable", "AUDIT",
     "also run the pac, imm, const or correctness audit"},
    {OPT_SLICE, "-s", "--slice", "SLICE",
     "the slice of a universal binary: all, INDEX or NAME"},
    {OPT_LIBPATH, "-L", "--library-path", "DIR",
     "with -b, find the libraries it loads in DIR\n"
     "(repeatable) and report their BTI and GCS markers"},
    {OPT_HELP, "-h", "--help", NULL,
     "print this help"},
};

static void usage(FILE *to, const char *argv0)
{
    fprintf(to, "usage: %s [OPTION]... <FILE>\n", argv0);
    for (size_t k = 0; k < sizeof options / sizeof options[0]; k++) {
        const struct option_spec *o = &options[k];
        char name[32];
        snprintf(name, sizeof name, "%s%s%s", o->lng,
            o->arg != NULL ? " " : "", o->arg != NULL ? o->arg : "");
        fprintf(to, "  %s%s %-18s ", o->shrt != NULL ? o->shrt : "  ",
            o->shrt != NULL ? "," : " ", name);
        // A help text wraps at its newlines, continued under itself.
        for (const char *h = o->help; *h != '\0'; h++) {
            fputc(*h, to);
            if (*h == '\n') {
                fprintf(to, "%25s", "");
            }
        }
        fputc('\n', to);
    }
}

// The option argv[i] spells, or NULL for a non-option. A long name may
// carry its value as --name=VALUE, which *value then points at;
// otherwise *value is NULL and a valued option takes the next argument.
static const struct option_spec *option_match(const char *arg,
    const char **value)
{
    *value = NULL;
    for (size_t k = 0; k < sizeof options / sizeof options[0]; k++) {
        const struct option_spec *o = &options[k];
        if (o->shrt != NULL && strcmp(arg, o->shrt) == 0) {
            return o;
        }
        size_t n = strlen(o->lng);
        if (strncmp(arg, o->lng, n) == 0) {
            if (arg[n] == '\0') {
                return o;
            }
            if (arg[n] == '=') {
                *value = arg + n + 1;
                return o;
            }
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    const char *path = NULL;
    bool census = false;
    bool dedup = false;
    bool constants = false;
    for (int i = 1; i < argc; i++) {
        const char *value;
        const struct option_spec *o = option_match(argv[i], &value);
        if (o == NULL) {
            if (path == NULL && argv[i][0] != '-') {
                path = argv[i];
                continue;
            }
            fprintf(stderr, "%s: unexpected argument '%s'\n", argv[0],
                argv[i]);
            usage(stderr, argv[0]);
            return 2;
        }
        if (o->arg == NULL && value != NULL) {
            fprintf(stderr, "%s: %s takes no value\n", argv[0], o->lng);
            return 2;
        }
        if (o->arg != NULL && value == NULL) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: %s needs a value\n", argv[0], o->lng);
                usage(stderr, argv[0]);
                return 2;
            }
            value = argv[++i];
        }
        switch (o->id) {
        case OPT_VERBOSE:
            g_verbose = true;
            break;
        case OPT_ALL_BYTES:
            // Scan every byte of every code section, including the
            // bytes the symbol table places outside any function.
            g_scan_all = true;
            break;
        case OPT_FUNCTION:
            // Lint just the one function: every site spelling NAME.
            g_func = value;
            break;
        case OPT_BTI:
            // Also verify the ELF binary's BTI landing pads.
            g_bti = true;
            break;
        case OPT_ISA:
            census = true;
            break;
        case OPT_DUPLICATES:
            // Report duplicate code: which functions are copies of
            // one another, and which findings repeat across copies.
            dedup = true;
            break;
        case OPT_CONSTANTS:
            // Report the constants built by MOVZ/MOVN + MOVK chains,
            // and those a function builds more than once.
            constants = true;
            break;
        case OPT_JSON:
            // The findings as one JSON document on stdout, in place
            // of the human report (see json_finding).
            g_json = true;
            break;
        case OPT_ASSUME:
            // Enable ISA-extension-gated checks; suggestions may then
            // use instructions the target must support. pauth also
            // arms automatically on arm64e slices (see scan_macho),
            // whose ABI mandates FEAT_PAuth; the rest stay opt-in.
            if (strcmp(value, "cssc") == 0) {
                g_features |= ARMLINT_FEATURE_CSSC;
            } else if (strcmp(value, "lrcpc2") == 0) {
                g_features |= ARMLINT_FEATURE_LRCPC2;
            } else if (strcmp(value, "pauth") == 0) {
                g_features |= ARMLINT_FEATURE_PAUTH;
            } else if (strcmp(value, "lse") == 0) {
                g_features |= ARMLINT_FEATURE_LSE;
            } else if (strcmp(value, "cmpbr") == 0) {
                g_features |= ARMLINT_FEATURE_CMPBR;
            } else if (strcmp(value, "sha3") == 0) {
                g_features |= ARMLINT_FEATURE_SHA3;
            } else if (strcmp(value, "fp16") == 0) {
                g_features |= ARMLINT_FEATURE_FP16;
            } else if (strcmp(value, "v8") == 0) {
                // Not an ISA extension but an input: a V8 JIT dump
                // (v8dump2elf output from a pointer-compressed build).
                // Asserts both of V8's stream invariants at once --
                // x28 is the 4GB-aligned cage base, and every LDR XZR,
                // (literal) word opens a constant pool the scans step
                // over -- since neither is useful alone on such a dump
                // (see ARMLINT_FEATURE_V8).
                g_features |= ARMLINT_FEATURE_V8;
            } else if (strcmp(value, "spidermonkey") == 0) {
                // Likewise an input: a SpiderMonkey JIT dump
                // (smdump2elf output), taken before Ion patches its
                // inline-cache pointers over the all-ones literals
                // they are loaded from (see ARMLINT_FEATURE_SMPATCH).
                g_features |= ARMLINT_FEATURE_SMPATCH;
            } else if (strcmp(value, "aapcs64") == 0) {
                // A fact about the code, like the two above: every
                // call and return in it follows the procedure call
                // standard, so the temporaries x9..x17 die there (see
                // ARMLINT_FEATURE_AAPCS64).
                g_features |= ARMLINT_FEATURE_AAPCS64;
            } else {
                fprintf(stderr, "%s: unknown --assume feature '%s' "
                    "(known: cssc, lrcpc2, pauth, lse, cmpbr, "
                    "sha3, fp16, v8, spidermonkey, aapcs64)\n",
                    argv[0], value);
                return 2;
            }
            break;
        case OPT_ENABLE:
            // Enable opt-in audit checks: review items -- missing
            // hardening, a constant to renumber, an encoding that is
            // suspected wrong -- rather than missed folds. The
            // PAC audit also arms automatically on arm64e slices
            // (see scan_macho); passing it here forces it on any
            // slice, e.g. a plain arm64 binary built with pac-ret.
            if (strcmp(value, "pac") == 0) {
                g_features |= ARMLINT_AUDIT_PAC;
            } else if (strcmp(value, "imm") == 0) {
                g_features |= ARMLINT_AUDIT_IMM;
            } else if (strcmp(value, "const") == 0) {
                g_features |= ARMLINT_AUDIT_CONST;
            } else if (strcmp(value, "correctness") == 0) {
                g_features |= ARMLINT_AUDIT_CORRECTNESS;
            } else {
                fprintf(stderr, "%s: unknown --enable audit '%s' "
                    "(known: pac, imm, const, correctness)\n",
                    argv[0], value);
                return 2;
            }
            break;
        case OPT_SLICE:
            // Which ARM64 slice of a universal binary to scan: "all",
            // a fat_arch index, or a variant name such as arm64e.x1.
            // Checked against the file's slices in scan_fat, and
            // ignored for a thin Mach-O or ELF file, which has one.
            g_slice = value;
            break;
        case OPT_LIBPATH: {
            // Where -b looks for the libraries the binary loads, in
            // order (see report_libraries).
            const char **v = realloc(g_libpath,
                                     (g_nlibpath + 1) * sizeof(*v));
            if (v == NULL) {
                fprintf(stderr, "%s: out of memory\n", argv[0]);
                return 2;
            }
            g_libpath = v;
            g_libpath[g_nlibpath++] = value;
            break;
        }
        case OPT_HELP:
            usage(stdout, argv[0]);
            return 0;
        }
    }
    if (path == NULL) {
        usage(stderr, argv[0]);
        return 2;
    }

    // The library walk reports beside the BTI verification, which
    // reads the same notes.
    if (g_nlibpath > 0 && !g_bti) {
        fprintf(stderr, "%s: --library-path needs --bti\n", argv[0]);
        return 2;
    }
    // --all-bytes widens the scan to every byte and --function narrows
    // it to one function; combining them has no coherent meaning.
    if (g_func != NULL && g_scan_all) {
        fprintf(stderr, "%s: --all-bytes and --function are mutually "
            "exclusive\n", argv[0]);
        return 2;
    }
    // --json owns stdout: --verbose would interleave per-finding text
    // with the document, and the census, --duplicates, --constants and
    // --bti are other reports.
    if (g_json && (g_verbose || census || dedup || constants || g_bti)) {
        fprintf(stderr, "%s: --json cannot be combined with --verbose, "
            "--isa, --duplicates, --constants or --bti\n", argv[0]);
        return 2;
    }
    g_json_path = path;

    // A JIT dump's stubs and calls keep their engine's conventions.
    if ((g_features & ARMLINT_FEATURE_AAPCS64) != 0
            && (g_features & (ARMLINT_FEATURE_V8
                              | ARMLINT_FEATURE_SMPATCH)) != 0) {
        fprintf(stderr, "%s: -m aapcs64 cannot be combined with -m v8 or "
            "-m spidermonkey: JIT code does not follow the procedure "
            "call standard\n", argv[0]);
        return 2;
    }

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        perror(path);
        return 2;
    }

    // The exit status follows the grep convention -- 0 for a clean
    // scan, 1 when any opportunity is found, 2 on a tool failure (a
    // bad invocation, an unreadable or malformed file, an allocation
    // failure) -- so a CI job can tell a dirty scan from a broken run.
    // Every goto-out path below is an error, so failure is the default.
    int rc = 2;
    csh handle = 0;
    bool capstone_open = false;

    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "%s: failed to seek to end of file\n", path);
        goto out;
    }
    long file_size_signed = ftell(f);
    if (file_size_signed < 0) {
        fprintf(stderr, "%s: failed to get file size\n", path);
        goto out;
    }
    uint64_t file_size = (uint64_t)file_size_signed;
    if (file_size < 4) {
        fprintf(stderr, "%s: file too short\n", path);
        goto out;
    }

    uint8_t magic[4];
    if (!read_at(f, 0, magic, sizeof(magic))) {
        fprintf(stderr, "%s: failed to read magic bytes\n", path);
        goto out;
    }

    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle) != CS_ERR_OK) {
        fprintf(stderr, "%s: failed to initialize Capstone\n", path);
        goto out;
    }
    capstone_open = true;
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    // NULL is tolerated by the summary API (tallying is simply skipped).
    g_summary = armlint_summary_create();

    // The census, by contrast, IS the whole report of a -i run, so a
    // NULL from allocation failure would degrade to printing nothing;
    // fail hard instead.
    if (census) {
        g_census = armlint_census_create();
        if (g_census == NULL) {
            fprintf(stderr, "%s: failed to allocate the ISA census\n", path);
            goto out;
        }
    }

    // Likewise the duplicate-code report. In lint mode the summary
    // hands it every finding, to be told apart from its repeats.
    if (dedup) {
        g_dedup = armlint_dedup_create();
        if (g_dedup == NULL) {
            fprintf(stderr, "%s: failed to allocate the duplicate-code "
                "tables\n", path);
            goto out;
        }
        if (!census) {
            armlint_summary_set_dedup(g_summary, g_dedup);
        }
    }

    // And the constant report.
    if (constants) {
        g_constants = armlint_constants_create();
        if (g_constants == NULL) {
            fprintf(stderr, "%s: failed to allocate the constant tables\n",
                path);
            goto out;
        }
    }

    int errors = -1;
    bool is_elf = memcmp(magic, ELFMAG, SELFMAG) == 0;
    if (is_elf) {
        errors = scan_elf(f, path, file_size, handle);
    } else {
        // Mach-O magic is stored host-endian (always little on ARM64);
        // fat magic is stored big-endian on disk so the kernel can
        // distinguish them from a byte-swapped Mach-O.
        uint32_t m_le = (uint32_t)magic[0] | ((uint32_t)magic[1] << 8)
            | ((uint32_t)magic[2] << 16) | ((uint32_t)magic[3] << 24);
        uint32_t m_be = ((uint32_t)magic[0] << 24) | ((uint32_t)magic[1] << 16)
            | ((uint32_t)magic[2] << 8) | (uint32_t)magic[3];
        if (m_le == MH_MAGIC_64) {
            errors = scan_macho(f, path, 0, file_size, handle);
        } else if (m_be == FAT_MAGIC) {
            errors = scan_fat(f, path, false, file_size, handle);
        } else if (m_be == FAT_MAGIC_64) {
            errors = scan_fat(f, path, true, file_size, handle);
        } else {
            fprintf(stderr,
                "%s: unsupported file format (magic %02x %02x %02x %02x)\n",
                path, magic[0], magic[1], magic[2], magic[3]);
        }
    }

    if (errors < 0) {
        goto out;
    }
    if (g_func != NULL && g_func_sites == 0) {
        fprintf(stderr, "%s: no function symbol named '%s'\n", path, g_func);
        goto out;
    }
    // The BTI pass is separate from the peephole scan -- its findings
    // are faults located by virtual address, not encoding
    // opportunities located by section offset -- so it reports its
    // own block, after the scan's, and only shares the exit status.
    // Mach-O has no BTI: arm64e's branch protection is pointer
    // authentication, which the -a pac audit judges.
    int bti_errors = 0;
    if (g_bti && !is_elf) {
        fprintf(stderr, "%s: -b applies to ELF binaries\n", path);
        goto out;
    }
    if (census) {
        armlint_census_print(g_census, g_verbose);
        if (g_func != NULL) {
            printf("  scan restricted to function '%s': %zu site%s, "
                "%" PRIu64 " bytes\n", g_func, g_func_sites,
                g_func_sites == 1 ? "" : "s", g_func_bytes);
        }
        if (g_dedup != NULL || g_constants != NULL) {
            printf("\n");
        }
        armlint_dedup_print(g_dedup, g_verbose);
        armlint_constants_print(g_constants, g_verbose);
        if (g_bti) {
            bti_errors = check_elf_bti(f, path, file_size, g_verbose);
            if (bti_errors < 0) {
                goto out;
            }
        }
        rc = bti_errors != 0;
    } else if (g_json) {
        // The totals close the document because the scan only knows
        // them now. A file with no code still gets a complete document
        // with an empty array.
        json_begin();
        printf("\n  ],\n");
        // What narrowed the scan, so that a restricted scan is not
        // read as a clean sweep of the whole file.
        if (g_func != NULL) {
            printf("  \"restriction\": {\"function\": ");
            json_string(g_func);
            printf(", \"sites\": %zu, \"bytes\": %" PRIu64 "},\n",
                g_func_sites, g_func_bytes);
        } else if (g_restrict_symbols != 0) {
            printf("  \"restriction\": {\"symbols\": %zu},\n",
                g_restrict_symbols);
        }
        if (g_relocated_words != 0) {
            printf("  \"relocated\": %zu,\n", g_relocated_words);
        }
        printf("  \"instructions\": %zu,\n"
               "  \"skipped\": %zu,\n"
               "  \"opportunities\": %d\n}\n",
            armlint_summary_instructions(g_summary),
            armlint_summary_skipped(g_summary), errors);
        rc = errors != 0;
    } else {
        armlint_summary_print(g_summary);
        armlint_dedup_print(g_dedup, g_verbose);
        armlint_constants_print(g_constants, g_verbose);
        if (g_bti) {
            bti_errors = check_elf_bti(f, path, file_size, g_verbose);
            if (bti_errors < 0) {
                goto out;
            }
            printf("\n");
        }
        if (g_func != NULL) {
            printf("scan restricted to function '%s': %zu site%s, "
                "%" PRIu64 " bytes\n", g_func, g_func_sites,
                g_func_sites == 1 ? "" : "s", g_func_bytes);
        } else if (g_restrict_symbols != 0) {
            printf("scan restricted to %zu function symbol%s "
                "(-A scans every byte)\n", g_restrict_symbols,
                g_restrict_symbols == 1 ? "" : "s");
        }
        // What the relocations took out, stated rather than left to be
        // inferred from the skipped bytes they add to.
        if (g_relocated_words != 0) {
            printf("%zu relocated word%s excluded (%zu of the bytes skipped "
                "above): %s until the link\n", g_relocated_words,
                g_relocated_words == 1 ? "" : "s", g_relocated_words * 4,
                g_relocated_words == 1 ? "its field is a placeholder"
                                       : "their fields are placeholders");
        }
        printf("%d optimization opportunities in %zu instructions\n",
            errors, armlint_summary_instructions(g_summary));
        rc = errors != 0 || bti_errors != 0;
    }

out:
    armlint_census_destroy(g_census);
    free(g_unwind_rows);
    armlint_summary_destroy(g_summary);
    armlint_dedup_destroy(g_dedup);
    armlint_constants_destroy(g_constants);
    if (capstone_open) {
        cs_close(&handle);
    }
    fclose(f);
    return rc;
}
