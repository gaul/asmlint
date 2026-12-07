#!/usr/bin/env bash
#
# Driver test for the ELF scan scope and reporting: the default
# restriction to the symbol table's function ranges and its -A
# override, the skipped-bytes line, and the exit codes. Fixtures are
# assembled at run time for an explicit ELF triple, which needs no
# sysroot or cross libc and so works on every host (the same argument
# run_fixtures.sh makes), and the checks grep the human report and
# parse the --json document. Exit status: 0 passed, 1 a check failed,
# 2 the test could not run (no armlint binary, no clang able to
# assemble AArch64 ELF).

set -eu

cd "$(dirname "$0")/.."
ROOT="$(pwd)"

if [ ! -x "$ROOT/armlint" ]; then
    echo "armlint binary not found at $ROOT/armlint; run 'make armlint' first" >&2
    exit 2
fi

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

CC_FLAGS=(--target=aarch64-linux-gnu)

FAIL=0
fail() {
    echo "  FAIL    $1"
    FAIL=1
}

# assemble <name>: fixtures/<name>.s from the heredocs below into
# $T/<name>.o, or exit 2 -- an assembler that cannot build the
# fixtures is an environment error, not a test result.
assemble() {
    if ! clang "${CC_FLAGS[@]}" -c -o "$T/$1.o" "$T/$1.s" 2>"$T/cc.err"; then
        echo "driver_test: clang ${CC_FLAGS[*]} -c cannot assemble $1.s" >&2
        sed 's/^/      /' "$T/cc.err" >&2
        exit 2
    fi
}

# run <expected_rc> <args...>: run the driver from $T on a relative
# path, capture stdout and stderr separately, and check the exit code.
run() {
    local expected=$1
    shift
    set +e
    (cd "$T" && "$ROOT/armlint" "$@") >"$T/out" 2>"$T/err"
    local rc=$?
    set -e
    if [ "$rc" -ne "$expected" ]; then
        fail "armlint $* exited $rc, expected $expected"
    fi
}

expect() {   # expect <pattern> [description]: stdout must match
    grep -qE -- "$1" "$T/out" || fail "missing '${2:-$1}' in output of last run"
}

reject() {   # reject <pattern> [description]: stdout must not match
    grep -qE -- "$1" "$T/out" && fail "unexpected '${2:-$1}' in output of last run"
    return 0
}

expect_err() {   # expect_err <pattern>: stderr must match
    grep -qE -- "$1" "$T/err" || fail "missing '$1' on stderr of last run"
}

# One sized function symbol holding a finding (the same-operand CSEL,
# whose rewrite is unconditional), and the same finding again OUTSIDE
# its range: the default symbol-restricted scan masks the trailing
# words (they count as skipped, not as instructions) and -A does not.
cat >"$T/sized.s" <<'EOF'
    .text
    .globl f
    .type f, %function
f:
    csel x1, x2, x2, eq
    ret
    .size f, . - f
    csel x1, x2, x2, eq
    ret
EOF

# The same code under untyped labels: the table places no function,
# so nothing is excluded and the scan is the full sweep.
cat >"$T/untyped.s" <<'EOF'
    .text
    .globl f
f:
    csel x1, x2, x2, eq
    ret
g:
    csel x1, x2, x2, eq
    ret
EOF

assemble sized
assemble untyped

echo "symbol-range restriction:"
run 1 sized.o
expect '^       1  CSEL same-operand identity$' "one finding inside the function"
expect '^8 bytes skipped unlinted' "the excluded words in the skipped line"
expect '^scan restricted to 1 function symbol \(-A scans every byte\)$'
expect '^1 optimization opportunities in 2 instructions$'

run 1 -A sized.o
expect '^       2  CSEL same-operand identity$' "-A reaches the finding outside the function"
reject 'skipped unlinted' "-A skips nothing"
reject 'scan restricted' "-A prints no restriction"
expect '^2 optimization opportunities in 4 instructions$'

run 1 untyped.o
expect '^       2  CSEL same-operand identity$' "untyped labels restrict nothing"
reject 'scan restricted'

# The census is a description of the file and never restricts.
run 0 -i sized.o
expect '^ISA census: 4 instructions, 0 undecodable words skipped$'

# --json carries the restriction and the skipped count.
run 1 --json sized.o
expect '"restriction": \{"symbols": 1\},'
expect '"skipped": 8,'
expect '"opportunities": 1$'
run 1 --json -A sized.o
reject '"restriction"'
expect '"skipped": 0,'

# The verbose finding keeps its annotation under the restriction.
run 1 -v sized.o
expect 'CSEL same-operand identity at offset: 0x0 <f>:'

# -f NAME: two sized functions with one finding each, and a third
# finding in g only; "lint just g" sees g's two and nothing of f.
cat >"$T/two.s" <<'EOF'
    .text
    .globl f
    .type f, %function
f:
    csel x1, x2, x2, eq
    ret
    .size f, . - f
    .globl g
    .type g, %function
g:
    csel x3, x4, x4, eq
    mov x0, x0
    ret
    .size g, . - g
EOF
assemble two

echo "-f single-function scan:"
run 1 -f g two.o
expect '^       1  CSEL same-operand identity$'
expect '^       1  redundant MOV to self$'
expect "^scan restricted to function 'g': 1 site, 12 bytes$"
expect '^2 optimization opportunities in 3 instructions$'
reject 'scan restricted to 2 function symbols' "-f replaces the symbol restriction"
run 1 -f f two.o
expect '^1 optimization opportunities in 2 instructions$'
reject 'redundant MOV to self' "f does not hold g's finding"
run 1 -v -f g two.o
expect 'redundant MOV to self at offset: 0xc <g\+0x4>:'

run 1 --json -f g two.o
expect '"restriction": \{"function": "g", "sites": 1, "bytes": 12\},'
expect '"opportunities": 2$'

# The census under -f scans the function's slice alone, as a slice
# rather than through the mask: nothing reads as undecodable.
run 0 -i -f g two.o
expect '^ISA census: 3 instructions, 0 undecodable words skipped$'
expect "^  scan restricted to function 'g': 1 site, 12 bytes$"

# A name matching nowhere is a tool failure, and --json then leaves
# stdout empty rather than a document restricted to nothing.
run 2 -f nosuch two.o
expect_err "no function symbol named 'nosuch'"
run 2 --json -f nosuch two.o
[ -s "$T/out" ] && fail "--json -f nosuch wrote to stdout"
run 2 -A -f g two.o
expect_err 'mutually exclusive'

# Every option has a long name, which spells the same run as its
# letter, with the value as the next argument or joined by '='.
for pair in -v:--verbose -A:--all-bytes -i:--isa -d:--duplicates \
        -c:--constants -b:--bti '-f g:--function g' '-f g:--function=g' \
        '-m cssc:--assume cssc' '-m cssc:--assume=cssc' \
        '-a imm:--enable imm' '-a imm:--enable=imm' \
        '-s all:--slice all' '-s all:--slice=all'; do
    short=${pair%%:*}
    long=${pair#*:}
    set +e
    (cd "$T" && "$ROOT/armlint" $short two.o) >"$T/short.out" 2>&1
    rc_short=$?
    (cd "$T" && "$ROOT/armlint" $long two.o) >"$T/long.out" 2>&1
    rc_long=$?
    set -e
    if [ "$rc_short" -ne "$rc_long" ] || \
            ! cmp -s "$T/short.out" "$T/long.out"; then
        fail "'$long' does not spell the same run as '$short'"
    fi
done

# --help prints the option table and exits 0; a usage error prints it
# on stderr and exits 2; an unknown value names the known ones.
run 0 --help
expect '^  -c, --constants'
run 0 -h
expect 'usage:'
run 2
expect_err 'usage:'
run 2 --bogus two.o
expect_err "unexpected argument '--bogus'"
run 2 -m nosuch two.o
expect_err 'unknown --assume feature'
run 2 -m aapcs64 -m v8 two.o
expect_err 'cannot be combined'
run 2 -m spidermonkey -m aapcs64 two.o
expect_err 'cannot be combined'
run 2 --enable nosuch two.o
expect_err 'unknown --enable audit'
run 2 --verbose=1 two.o
expect_err 'takes no value'
run 2 --function
expect_err 'needs a value'

# The by-function table: g holds two findings, f one, and under -A
# the words past sized.o's one function land in no range.
echo "by-function table:"
run 1 two.o
expect '^Optimization opportunities by function:$'
expect '^       2  g$'
expect '^       1  f$'
reject 'outside every function range'
run 1 -A sized.o
expect '^       1  f$'
expect '^       1  outside every function range$'
# Only the global label anchors: a local untyped ELF label is an
# inner jump target, not a function, so f's unsized reach covers both.
run 1 untyped.o
expect '^       2  f$'
reject '  g$'
run 1 -f g two.o
expect '^       2  g$'
reject '^       1  f$' "-f tallies only the scanned function"
run 1 --json two.o
reject 'by function' "the table stays out of the document"

# Mach-O carries no symbol sizes, so -f reaches to the next anchor:
# the same functions under plain labels, assembled for arm64 Mach-O.
if [ "$(uname -s)" = "Darwin" ]; then
    grep -v '\.type\|\.size' "$T/two.s" >"$T/two_macho.s"
    if clang -arch arm64 -c -o "$T/two_macho.o" "$T/two_macho.s" 2>/dev/null; then
        run 1 -f g two_macho.o
        expect "^scan restricted to function 'g': 1 site, 12 bytes$"
        expect '^2 optimization opportunities in 3 instructions$'
        run 1 -f f two_macho.o
        expect '^1 optimization opportunities in 2 instructions$'
    fi
fi

# A relocatable object's relocated words hold placeholders -- an ADD of
# :lo12:sym reads as an ADD of #0, two ADRPs of different symbols as
# one page 0, a call as a branch to itself -- so the scan masks them:
# no finding reads one, none spans one (the copy of x27 must not pair
# with the ADD after the call), and the summary says how many went.
# The census counts them as the instructions they are.
cat >"$T/reloc.s" <<'EOF'
    .text
    .globl f
    .type f, %function
f:
    adrp x0, sym1
    add  x0, x0, :lo12:sym1
    adrp x1, sym2
    adrp x1, sym3
    ldr  x2, [x1, :lo12:sym3]
    mov  x3, x27
    bl   ext
    add  w3, w3, #1
    csel x4, x5, x5, eq
    ret
    .size f, . - f
    .data
sym1: .quad 0
sym2: .quad 0
sym3: .quad 0
EOF
assemble reloc

echo "relocated words:"
run 1 reloc.o
expect '^6 relocated words excluded \(24 of the bytes skipped above\): their fields are placeholders until the link$'
expect '^       1  CSEL same-operand identity$'
expect '^1 optimization opportunities in 4 instructions$'
reject 'ADD/SUB #0' "the :lo12: placeholder read as #0"
reject 'already holds' "the page-0 placeholders read as one page"
reject 'original source' "the copy paired across the masked call"
run 1 --json reloc.o
expect '^  "relocated": 6,$'
run 0 -i reloc.o
expect '^ISA census: 10 instructions, 0 undecodable words skipped$'
run 1 sized.o
reject 'relocated words? excluded' "a relocation-free object masks nothing"

# The census's canary count in a linked Mach-O program, whose calls to
# __stack_chk_fail go through a __stubs entry the indirect symbol
# table names: f's buffer earns a canary, the other three functions
# none, and clang tests with CMP.
if [ "$(uname -s)" = "Darwin" ]; then
    cat >"$T/ssp.c" <<'EOF'
void g(char *);
__attribute__((noinline)) int f(int n)
{ char buf[64]; g(buf); return buf[n]; }
__attribute__((noinline)) int h(int n) { return n + 1; }
__attribute__((noinline)) void g(char *p) { p[0] = 1; }
int main(int argc, char **argv) { (void)argv; return f(argc) + h(argc); }
EOF
    if clang -arch arm64 -O1 -fstack-protector-strong -o "$T/ssp_macho" \
            "$T/ssp.c" 2>/dev/null; then
        echo "census on a linked Mach-O program:"
        run 0 -i ssp_macho
        expect "^  stack protector: 1 of 4 functions call __stack_chk_fail, 0 behind GCC's canary test and 1 behind clang's$"
    fi
fi

# -b on a relocatable object: its global functions and the ones a
# non-branch relocation takes the address of must have pads when its
# note declares BTI, and the last line says which bits a link with it
# loses. obj_bti.o declares all three, and its static g, whose address
# f takes, has a pad, as f does; h, never reached indirectly, owes
# none. obj_miss.o declares BTI alone and has two functions without:
# global f and g, which a data word points at. obj_nonote.o has pads
# but no note. obj_empty.o is zstd's empty huf_decompress_amd64.S: no
# code, a note without GCS. two.o has neither pads nor note.
note() {    # note <bits>: a GNU property note declaring <bits>
    printf '    .section .note.gnu.property,"a"\n    .p2align 3\n'
    printf '    .long 4, 16, 5\n    .asciz "GNU"\n'
    printf '    .long 0xc0000000, 4, %s, 0\n' "$1"
}
{ note 7; cat <<'EOF'
    .text
    .globl f
    .type f, %function
f:  bti c
    adrp x0, g
    add x0, x0, :lo12:g
    ret
    .type g, %function
g:  bti c
    ret
    .type h, %function
h:  ret
EOF
} >"$T/obj_bti.s"
{ note 1; cat <<'EOF'
    .text
    .globl f
    .type f, %function
f:  ret
    .type g, %function
g:  ret
    .data
    .quad g
EOF
} >"$T/obj_miss.s"
cat >"$T/obj_nonote.s" <<'EOF'
    .text
    .globl f
    .type f, %function
f:  bti c
    ret
EOF
note 3 >"$T/obj_empty.s"
for o in obj_bti obj_miss obj_nonote obj_empty; do
    assemble $o
done

echo "-b on relocatable objects:"
run 0 -b obj_bti.o
expect '^BTI: relocatable object; BTI property note present; all 2 functions an indirect branch may reach begin with a BTI c$'
expect '^Link: the property note declares BTI, PAC and GCS; linking this object clears none of them$'
run 1 -b obj_miss.o
expect '^indirect branch target missing BTI c: \.text\+0x0 <f> \(global function\)$'
expect '^indirect branch target missing BTI c: \.text\+0x4 <g> \(address taken\)$'
expect '^BTI: relocatable object; BTI property note present; 2 of 2 functions an indirect branch may reach lack a BTI c'
expect '^Link: the property note declares BTI; a binary this object is linked into loses PAC and GCS$'
run 1 -b obj_nonote.o
expect '^BTI: relocatable object; no BTI in the property note, but 1 of 1 functions an indirect branch may reach begin with a BTI c'
expect '^Link: no AArch64 property note; a binary this object is linked into loses BTI, PAC and GCS$'
run 0 -b obj_empty.o
expect '^BTI: relocatable object; no function an indirect branch may reach, nothing to check$'
expect '^Link: the property note declares BTI and PAC; a binary this object is linked into loses GCS$'
run 1 -b two.o
expect '^BTI: relocatable object; no BTI in the property note and no BTI landing pads; not built for BTI$'

# -b on a linked binary: the evidence it reads there (the entry point,
# init arrays, dynamic symbols, relocations) exists only after the
# link, and no host here is
# assumed to link AArch64 ELF, so a minimal shared object is written
# directly. mkelf.py lays out one function per evidence class, each a
# landing pad (or none) followed by RET, and the metadata that
# evidences it: e_entry with a PT_INTERP, an .init_array slot, a
# GLOB_DAT and a JUMP_SLOT relocation against exported symbols, an
# IRELATIVE resolver, a RELATIVE pointer to a sized function and one
# to a bare label (address-taken only, which must not count), a
# packed RELR slot, and a GNU property note when asked for. The pad
# letters are c, j, jc, p (paciasp) and n (none). Options after the
# pads: extra=N adds N more functions without a pad, go a
# .go.buildinfo section, strip drops .symtab for an .eh_frame with
# one FDE per function (the bare label has none) or, with fdes=N, for
# the first N, ssp imports __stack_chk_fail through a BTI-padded PLT
# entry and adds f_ssp, which calls it behind GCC's canary test,
# needed=A,B, runpath=P and soname=S write a .dynamic with those
# DT_NEEDED, DT_RUNPATH and DT_SONAME entries, machine=N sets
# e_machine, and static drops the PT_INTERP (the program header that
# remains is a PT_NULL).
cat >"$T/mkelf.py" <<'EOF'
import struct, sys

out, note = sys.argv[1], sys.argv[2]
pads = sys.argv[3].split(",")   # entry,init,export,got,plt,ifunc,rel,label,relr
opts = sys.argv[4:]
extra = sum(int(o[6:]) for o in opts if o.startswith("extra="))
go, strip, ssp = "go" in opts, "strip" in opts, "ssp" in opts
static = "static" in opts
fdes = next((int(o[5:]) for o in opts if o.startswith("fdes=")), None)
needed = next((o[7:].split(",") for o in opts if o.startswith("needed=")), [])
runpath = next((o[8:] for o in opts if o.startswith("runpath=")), None)
soname = next((o[7:] for o in opts if o.startswith("soname=")), None)
machine = next((int(o[8:]) for o in opts if o.startswith("machine=")), 183)
PAD = {"c": 0xd503245f, "j": 0xd503249f, "jc": 0xd50324df,
       "p": 0xd503233f, "n": 0xd503201f}
RET = 0xd65f03c0
BASE = 0x10000
SSP_LEN = 40    # f_ssp's ten words
names = ["f_entry", "f_init", "f_export", "f_got", "f_plt", "f_ifunc",
         "f_rel", "f_label", "f_relr"] + ["f_x%d" % i for i in range(extra)]
pads += ["n"] * extra
funcs = [n for n in names if n != "f_label"]
exported = (("f_export", 2), ("f_got", 2), ("f_plt", 2), ("f_ifunc", 10))
imports = ("__stack_chk_fail",) if ssp else ()
size = {n: 8 for n in names}
if ssp:
    names.append("f_ssp")
    funcs.append("f_ssp")
    size["f_ssp"] = SSP_LEN
fde_funcs = funcs if fdes is None else funcs[:fdes]

# Sections in file order: (name, type, flags, size, link, info, align,
# entsize). Sizes are fixed up front so one layout pass gives every
# address; the payloads are built afterwards from those addresses.
secs = []
def add(name, typ, flags, size, link=0, info=0, align=4, entsize=0):
    secs.append([name, typ, flags, size, link, info, align, entsize])
    return len(secs)   # 1-based: 0 is the null section

def table(strings):
    blob = b"\0"
    offs = {}
    for n in strings:
        offs[n] = len(blob)
        blob += n.encode() + b"\0"
    return blob, offs

interp = b"/lib/ld-linux-aarch64.so.1\0"
dynstr, dyn_off = table([n for n, _ in exported] + list(imports) + needed
                        + ([runpath] if runpath else [])
                        + ([soname] if soname else []))
strtab, str_off = table(names)
s_interp = add(".interp", 1, 2, len(interp), align=1)
s_text = add(".text", 1, 6, sum(size[n] for n in names))
if ssp:
    s_plt = add(".plt", 1, 6, 20, align=16)
    s_gotplt = add(".got.plt", 1, 3, 8, align=8)
s_dynsym = add(".dynsym", 11, 2, 24 * (1 + len(exported) + len(imports)),
               info=1, align=8, entsize=24)
s_dynstr = add(".dynstr", 3, 2, len(dynstr), align=1)
secs[s_dynsym - 1][4] = s_dynstr
s_data = add(".data.rel.ro", 1, 3, 24, align=8)
s_init = add(".init_array", 14, 3, 8, align=8, entsize=8)
s_rela = add(".rela.dyn", 4, 2, (5 + len(imports)) * 24, link=s_dynsym,
             align=8, entsize=24)
s_relr = add(".relr.dyn", 19, 2, 8, align=8, entsize=8)
ndyn = len(needed) + (runpath is not None) + (soname is not None) + 1
s_dynamic = add(".dynamic", 6, 3, 16 * ndyn, link=s_dynstr, align=8,
                entsize=16)
notedata = b""
if note != "none":
    desc = struct.pack("<IIII", 0xc0000000, 4, int(note, 0), 0)
    notedata = struct.pack("<III", 4, len(desc), 5) + b"GNU\0" + desc
    s_note = add(".note.gnu.property", 7, 2, len(notedata), align=8)
if go:
    s_go = add(".go.buildinfo", 1, 3, 16, align=16)
if strip:
    # One CIE ("zR", FDE pointers pcrel|sdata4) and a 20-byte FDE per
    # function, then the zero terminator.
    s_eh = add(".eh_frame", 1, 2, 20 + 20 * len(fde_funcs) + 4, align=8)
else:
    s_symtab = add(".symtab", 2, 0, 24 * (1 + len(names)), info=1, align=8,
                   entsize=24)
    s_strtab = add(".strtab", 3, 0, len(strtab), align=1)
    secs[s_symtab - 1][4] = s_strtab
shstr, sh_off = table([sec[0] for sec in secs] + [".shstrtab"])
s_shstrtab = add(".shstrtab", 3, 0, len(shstr), align=1)

# Layout: ELF header, one program header, the sections in order, each
# aligned; an allocated section's address is BASE + its file offset.
off = 64 + 56
layout = []
for sec in secs:
    off = (off + sec[6] - 1) // sec[6] * sec[6]
    layout.append(off)
    off += sec[3]
shoff = (off + 7) // 8 * 8
def vaddr(i):
    return BASE + layout[i - 1]

text_addr = vaddr(s_text)
addr = {}
at = text_addr
for n in names:
    addr[n] = at
    at += size[n]
data_addr = vaddr(s_data)
got_slot, plt_slot = data_addr + 8, data_addr + 16

def sym(name_off, bind, typ, shndx, value, size):
    return struct.pack("<IBBHQQ", name_off, (bind << 4) | typ, 0, shndx,
                       value, size)
def rela(where, typ, symi, addend):
    return struct.pack("<QQq", where, (symi << 32) | typ, addend)
dindex = {n: i + 1 for i, (n, _) in enumerate(exported)}
text = b"".join(struct.pack("<II", PAD[p], RET) for p in pads)
imported = b""
import_relas = b""
if ssp:
    # f_ssp: paciasp; stp x29, x30, [sp, #-16]!; mov x29, sp;
    # subs x1, x1, x2; mov x2, #0; b.ne <bl>; ldp x29, x30, [sp], #16;
    # autiasp; ret; bl <the PLT entry>. The entry: bti c; adrp x16 and
    # ldr x17 of the .got.plt slot; add x16; br x17.
    plt, slot = vaddr(s_plt), vaddr(s_gotplt)
    bl = 0x94000000 | (((plt - (addr["f_ssp"] + 36)) >> 2) & 0x3ffffff)
    text += struct.pack("<10I", 0xd503233f, 0xa9bf7bfd, 0x910003fd,
                        0xeb020021, 0xd2800002, 0x54000081, 0xa8c17bfd,
                        0xd50323bf, RET, bl)
    page = ((slot >> 12) - ((plt + 4) >> 12)) & 0x1fffff
    lo12 = slot & 0xfff
    plt_words = struct.pack("<5I", 0xd503245f,
                            0x90000010 | (page & 3) << 29 | (page >> 2) << 5,
                            0xf9400211 | (lo12 // 8) << 10,
                            0x91000210 | lo12 << 10, 0xd61f0220)
    imported = sym(dyn_off["__stack_chk_fail"], 1, 2, 0, 0, 0)
    import_relas = rela(slot, 1026, 1 + len(exported), 0)
payload = {
    s_interp: interp,
    s_text: text,
    s_dynsym: sym(0, 0, 0, 0, 0, 0) + b"".join(
        sym(dyn_off[n], 1, t, s_text, addr[n], 8) for n, t in exported)
        + imported,
    s_dynstr: dynstr,
    s_data: struct.pack("<QQQ", addr["f_relr"], 0, 0),
    s_init: struct.pack("<Q", addr["f_init"]),
    s_rela: (rela(got_slot, 1025, dindex["f_got"], 0)
             + rela(plt_slot, 1026, dindex["f_plt"], 0)
             + rela(got_slot, 1032, 0, addr["f_ifunc"])
             + rela(got_slot, 1027, 0, addr["f_rel"])
             + rela(got_slot, 1027, 0, addr["f_label"]) + import_relas),
    s_relr: struct.pack("<Q", data_addr),
    s_dynamic: b"".join(struct.pack("<qQ", 1, dyn_off[n]) for n in needed)
        + (struct.pack("<qQ", 29, dyn_off[runpath]) if runpath else b"")
        + (struct.pack("<qQ", 14, dyn_off[soname]) if soname else b"")
        + struct.pack("<qQ", 0, 0),
    s_shstrtab: shstr,
}
if ssp:
    payload[s_plt] = plt_words
    payload[s_gotplt] = b"\0" * 8
if notedata:
    payload[s_note] = notedata
if go:
    payload[s_go] = b"\0" * 16
if strip:
    eh = vaddr(s_eh)
    blob = struct.pack("<II", 16, 0) + bytes([1]) + b"zR\0" + bytes(
        [4, 0x78, 30, 1, 0x1b, 0x0c, 31, 0])
    for k, n in enumerate(fde_funcs):
        here = 20 + 20 * k
        blob += struct.pack("<IIiiB", 16, here + 4, addr[n] - (eh + here + 8),
                            size[n], 0) + b"\0" * 3
    payload[s_eh] = blob + b"\0" * 4
else:
    payload[s_symtab] = sym(0, 0, 0, 0, 0, 0) + b"".join(
        sym(str_off[n], 1, 0 if n == "f_label" else 2, s_text, addr[n],
            size[n])
        for n in names)
    payload[s_strtab] = strtab

body = bytearray(shoff)
for i, sec in enumerate(secs):
    data = payload[i + 1]
    assert len(data) == sec[3], sec[0]
    body[layout[i]:layout[i] + len(data)] = data
shdrs = struct.pack("<IIQQQQIIQQ", *([0] * 10))
for i, sec in enumerate(secs):
    name, typ, flags, size, link, info, align, entsize = sec
    shdrs += struct.pack("<IIQQQQIIQQ", sh_off[name], typ, flags,
                         vaddr(i + 1) if flags & 2 else 0, layout[i], size,
                         link, info, align, entsize)
ehdr = (b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
        + struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, addr["f_entry"], 64, shoff,
                      0, 64, 56, 1, 64, len(secs) + 1, s_shstrtab))
phdr = struct.pack("<IIQQQQQQ", 0 if static else 3, 4, layout[s_interp - 1],
                   vaddr(s_interp),
                   vaddr(s_interp), len(interp), len(interp), 1)
body[0:64 + 56] = ehdr + phdr
open(out, "wb").write(bytes(body) + shdrs)
EOF

if command -v python3 >/dev/null 2>&1; then
    echo "-b BTI landing pads:"
    mkelf() {   # mkelf <name> <note bits|none> <pads> [options]
        python3 "$T/mkelf.py" "$T/$1" "$2" "$3" "${@:4}" \
            || fail "mkelf $1 failed"
    }
    # Declared and padded: every evidenced target lands on a BTI c, a
    # BTI jc, or a PACIASP; the bare label's pointer is not evidence.
    mkelf good.so 0x3 c,c,p,jc,c,c,c,n,c
    run 0 -b good.so
    expect '^BTI: BTI property note present; all 8 indirect branch targets land on a BTI c$'
    expect '^PAC: pac-ret declared alongside BTI$'
    reject 'f_label'
    # Declared, two misses: the GOT target has no pad, the PLT target a
    # BTI j, the wrong flavour for a call. Printed without -v.
    mkelf bad.so 0x1 c,c,c,n,j,c,c,n,c
    run 1 -b bad.so
    expect 'indirect branch target missing BTI c: 0x[0-9a-f]+ <f_got> \(GOT relocation\)'
    expect 'indirect branch target has BTI j, which admits no call: 0x[0-9a-f]+ <f_plt> \(PLT relocation\)'
    expect '^BTI: BTI property note present; 2 of 8 indirect branch targets lack a BTI c, some carrying a BTI j'
    expect '^PAC: no pac-ret in the property note despite BTI'
    # Padded but undeclared: the note the link lost.
    mkelf lost.so none c,c,c,c,c,c,c,n,c
    run 1 -b lost.so
    expect '^BTI: no BTI in the property note, but 8 of 8 indirect branch targets begin with a BTI c \(BTI annotation lost at link\?\)$'
    expect '^PAC: no pac-ret in the property note$'
    # Pads at the startup targets alone -- the entry point and the init
    # array, as crt1.o and crtbegin.o bring them to a Rust program --
    # and at 2 of 38 functions: not a BTI binary, and no finding. The
    # same from the FDEs of a stripped object, and from a Go program
    # however many of its (C) functions have pads.
    mkelf sparse.so none c,c,n,n,n,n,n,n,n extra=30
    run 0 -b sparse.so
    expect '^BTI: no BTI in the property note; 2 of 8 indirect branch targets begin with a BTI c, but only 2 of 38 functions do -- startup or runtime objects built for BTI, linked into code that was not; not a BTI binary$'
    reject '^PAC:'
    mkelf sparse_stripped.so none c,c,n,n,n,n,n,n,n extra=30 strip
    run 0 -b sparse_stripped.so
    expect 'but only 2 of 38 functions do'
    mkelf go.so none c,c,c,c,c,c,c,n,c go
    run 0 -b go.so
    expect '^BTI: no BTI in the property note; 8 of 8 indirect branch targets begin with a BTI c, in the C linked into a Go program, whose own code has none \(Go emits no landing pads\); not a BTI binary$'
    # Neither: not a BTI binary, nothing to hold it to.
    mkelf none.so none n,n,n,n,n,n,n,n,n
    run 0 -b none.so
    expect '^BTI: no BTI in the property note and no BTI landing pads; not a BTI binary$'
    # pac-ret alone, with GCS: reported, never a finding.
    mkelf pac.so 0x6 n,n,n,n,n,n,n,n,n
    run 0 -b pac.so
    expect '^PAC: pac-ret declared without BTI'
    expect '^GCS: guarded control stack declared$'
    # The block prints after the scan's summary and shares the exit
    # status with it; the census takes -b too.
    run 1 -b -i bad.so
    expect '^ISA census:'
    expect '^BTI: BTI property note present; 2 of 8'
    # The census counts a stripped binary's functions by its FDEs, not
    # its four exports: two of the ten sign (paciasp at the entry and
    # init functions).
    mkelf pac_stripped.so none p,p,n,n,n,n,n,n,n extra=2 strip
    run 0 -i pac_stripped.so
    expect '^  function boundaries: the FDEs of .eh_frame, covering 90.9% of the code$'
    expect '^  pac-ret coverage: 2 of 10 functions sign the return address$'
    # FDEs for 2 of 38 functions cover 5% of the code: no sample of its
    # functions. The census says so in place of the per-function lines,
    # and -b weighs the pads against the exports instead, which have
    # none here -- where the two FDEs, both padded, would have read as a
    # lost note.
    mkelf fde_sparse.so none c,c,n,n,n,n,n,n,n extra=30 strip fdes=2
    run 0 -i fde_sparse.so
    expect '^  function boundaries: the FDEs of .eh_frame, covering 5.1% of the code, too little to count functions by$'
    reject 'pac-ret coverage|frame records|stack protector'
    run 0 -b fde_sparse.so
    expect 'but only 0 of 4 functions do -- .*; not a BTI binary$'
    # The hardening fingerprint: f_ssp calls __stack_chk_fail through
    # its BTI-padded PLT entry, decoded from the entry's own ADRP and
    # LDR of the GOT slot its JUMP_SLOT relocation names, behind GCC's
    # test, and alone sets up a frame record and makes a call. The same
    # from the FDEs of the stripped build; the 9 functions of the
    # symbol-table build count the bare label.
    mkelf ssp.so 0x3 c,c,c,c,c,c,c,n,c ssp
    run 0 -i ssp.so
    expect '^  frame records: 1 of 10 functions set x29 from sp, 1 of the 1 that make calls$'
    expect "^  stack protector: 1 of 10 functions call __stack_chk_fail, 1 behind GCC's canary test and 0 behind clang's$"
    reject 'shadow call stack'
    mkelf ssp_stripped.so 0x3 c,c,c,c,c,c,c,n,c ssp strip
    run 0 -i ssp_stripped.so
    expect "^  stack protector: 1 of 9 functions call __stack_chk_fail, 1 behind GCC's"
    # Without the import there is nothing to call: a resolved 0.
    run 0 -i good.so
    expect '^  stack protector: 0 of 9 functions call __stack_chk_fail$'
    # -L: the objects the loader maps beside the program, breadth-first
    # from its DT_NEEDED and interpreter. libgcs.so finds libdeep.so
    # through its $ORIGIN run path; the first libdep.so under the path
    # is an x86-64 file, which the search skips as ld.so does; and
    # libmissing.so is nowhere. libdep.so (BTI and PAC) and libdeep.so
    # (BTI alone) keep GCS off, and every object has BTI.
    mkdir -p "$T/libs/sub" "$T/other"
    mkelf libs/ld-linux-aarch64.so.1 0x7 n,n,n,n,n,n,n,n,n
    mkelf libs/libgcs.so 0x7 n,n,n,n,n,n,n,n,n needed=libdeep.so \
        'runpath=$ORIGIN/sub'
    mkelf libs/sub/libdeep.so 0x1 n,n,n,n,n,n,n,n,n
    mkelf libs/libdep.so 0x3 n,n,n,n,n,n,n,n,n
    mkelf other/libdep.so 0x7 n,n,n,n,n,n,n,n,n machine=62
    mkelf prog.so 0x7 c,c,c,c,c,c,c,n,c \
        needed=libgcs.so,libdep.so,libmissing.so
    run 0 -b -L other -L libs prog.so
    expect '^Libraries: 5 loaded, not all found under the library path; missing: libmissing.so$'
    expect '^GCS: 2 of the 5 objects found, itself included, lack the GCS marker, which keeps GCS off for a process that maps them: libdep.so, libdeep.so$'
    expect '^BTI: all 5 objects found, itself included, carry the BTI marker$'
    run 0 -b -v --library-path=other --library-path libs prog.so
    expect '^  libdep.so => libs/libdep.so \(BTI, PAC\)$'
    expect '^  libdeep.so => libs/sub/libdeep.so \(BTI\)$'
    expect '^  libmissing.so => not found$'
    # A name answers to the object it is the DT_SONAME of, the
    # program's own included, as in ld.so: libcyc.so.1 and libback.so
    # need each other, so -L on libcyc.so.1 lists libback.so once and
    # not itself again, and libback.so's need for libalias.so.2, the
    # soname of the libalias.so the program loaded first, is that
    # library and not a missing one.
    mkelf libs/libcyc.so.1 0x7 c,c,c,c,c,c,c,n,c soname=libcyc.so.1 \
        needed=libalias.so,libback.so
    mkelf libs/libback.so 0x7 n,n,n,n,n,n,n,n,n soname=libback.so \
        needed=libcyc.so.1,libalias.so.2
    mkelf libs/libalias.so 0x2 n,n,n,n,n,n,n,n,n soname=libalias.so.2
    run 0 -b -v -L libs libs/libcyc.so.1
    expect '^Libraries: 3 loaded, all found under the library path$'
    reject '^  libcyc\.so\.1 =>'
    reject '^  libalias\.so\.2 =>'
    # The lines agree in number: one object lacks, and an object that
    # is the only one found, or the only one at all, is that.
    expect '^GCS: 1 of the 4 objects, itself included, lacks the GCS marker, which keeps GCS off for a process that maps it: libalias\.so$'
    expect '^BTI: 1 of the 4 objects, itself included, lacks the BTI marker and is mapped without PROT_BTI: libalias\.so$'
    run 0 -b -L other libs/libcyc.so.1
    expect '^Libraries: 3 loaded, none found under the library path; missing: ld-linux-aarch64\.so\.1, libalias\.so, libback\.so$'
    expect '^GCS: the only object found, itself, carries the GCS marker$'
    expect '^BTI: the only object found, itself, carries the BTI marker$'
    mkelf static.so 0x3 c,c,c,c,c,c,c,n,c static
    run 0 -b -L libs static.so
    expect '^Libraries: none loaded$'
    expect '^GCS: the only object, itself, lacks the GCS marker, which keeps GCS off for a process that maps it$'
    expect '^BTI: the only object, itself, carries the BTI marker$'
    run 0 -b prog.so
    reject '^Libraries'
    run 2 -L libs prog.so
    expect_err 'needs --bti'
    # Refusals: --json.
    run 2 --json -b good.so
    expect_err 'cannot be combined'
    if [ "$(uname -s)" = "Darwin" ]; then
        run 2 -b two_macho.o
        expect_err 'applies to ELF binaries'
    fi
else
    echo "driver_test: no python3, skipping the -b checks" >&2
fi

# -a correctness reads the unwind tables of a linked binary and
# compares them with the code at each call. Like -b, that needs a
# linked ELF, so mkunw.py writes one: a .text of one function,
#   stp x29, x30, [sp, #-32]! ; mov x29, sp ; cbz x0, +8 ; nop ;
#   blr x8 ; ldp x29, x30, [sp], #32 ; ret
# and an .eh_frame with a CIE (CFA = sp, x30 the return register) and
# its FDE. The options change what the FDE says: cfa=N the CFA offset
# after the push (32 is right), ra=N the factored offset of x30's slot
# (3, for CFA - 24, is right), fp=N the same for x29's (4 is right),
# expr=N x30's slot as the expression
# DW_OP_breg31 N (8 is right), signed a DW_CFA_AARCH64_negate_ra_state
# the code has no PACIASP for, late the whole prologue described only
# after the call (an unwind table that is simply wrong there), and
# sync the epilogue left undescribed (wrong only where nothing calls).
cat >"$T/mkunw.py" <<'EOF'
import struct, sys

out, opts = sys.argv[1], sys.argv[2:]
def opt(name, default):
    return next((int(o[len(name) + 1:]) for o in opts
                 if o.startswith(name + "=")), default)
cfa, ra, expr = opt("cfa", 32), opt("ra", 3), opt("expr", None)
fp = opt("fp", 4)
words = [0xa9be7bfd, 0x910003fd, 0xb4000040, 0xd503201f, 0xd63f0100,
         0xa8c27bfd, 0xd65f03c0]
text = b"".join(struct.pack("<I", w) for w in words)
BASE = 0x10000
text_off = 0x100
eh_off = 0x200
cie = struct.pack("<II", 16, 0) + bytes([1]) + b"zR\0" + bytes(
    [4, 0x78, 30, 1, 0x1b, 0x0c, 31, 0])
push = bytes([0x0e, cfa, 0x9d, fp])
push += bytes([0x10, 30, 2, 0x8f, expr]) if expr is not None \
    else bytes([0x9e, ra])
if "signed" in opts:
    push += bytes([0x2d])
if "late" in opts:
    insns = bytes([0x45]) + push            # advance 5 instructions
else:
    insns = bytes([0x41]) + push            # advance past the push
if "sync" not in opts and "late" not in opts:
    insns += bytes([0x45, 0x0e, 0, 0xdd, 0xde])     # after the pop
insns += b"\0" * (-(8 + 1 + len(insns)) % 4)
fde = struct.pack("<IIiiB", 4 + 8 + 1 + len(insns), 24,
                  BASE + text_off - (BASE + eh_off + 20 + 8), len(text),
                  0) + insns
eh = cie + fde + b"\0" * 4
shstr = b"\0.text\0.eh_frame\0.shstrtab\0"
shstr_off = eh_off + len(eh)
shoff = (shstr_off + len(shstr) + 7) // 8 * 8
body = bytearray(shoff)
body[text_off:text_off + len(text)] = text
body[eh_off:eh_off + len(eh)] = eh
body[shstr_off:shstr_off + len(shstr)] = shstr
def shdr(name, typ, flags, addr, off, size, align):
    return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, 0,
                       0, align, 0)
shdrs = (shdr(0, 0, 0, 0, 0, 0, 0)
         + shdr(1, 1, 6, BASE + text_off, text_off, len(text), 4)
         + shdr(7, 1, 2, BASE + eh_off, eh_off, len(eh), 8)
         + shdr(17, 3, 0, 0, shstr_off, len(shstr), 1))
ehdr = (b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
        + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, BASE + text_off, 0, shoff,
                      0, 64, 56, 0, 64, 4, 3))
body[0:64] = ehdr
open(out, "wb").write(bytes(body) + shdrs)
EOF

if command -v python3 >/dev/null 2>&1; then
    echo "-a correctness unwind tables:"
    mkunw() {   # mkunw <name> [options]
        python3 "$T/mkunw.py" "$T/$1" "${@:2}" || fail "mkunw $1 failed"
    }
    # A table that matches the code, and one that leaves the epilogue
    # undescribed: nothing calls from there, so nothing is reported.
    mkunw unw_good.so
    run 0 -a correctness unw_good.so
    reject 'unwind information'
    mkunw unw_sync.so sync
    run 0 -a correctness unw_sync.so
    reject 'unwind information'
    # Without the audit the tables are not read.
    mkunw unw_cfa.so cfa=16
    run 0 unw_cfa.so
    reject 'unwind information'
    # The frame 16 bytes too small at the call.
    run 1 -v -a correctness unw_cfa.so
    expect '^unwind information places the frame where the code does not at offset: 0x10 .*: at this call the table has the CFA at sp\+16, and the code has sp at entry at sp\+32 '
    # The prologue described only after the call.
    mkunw unw_late.so late
    run 1 -v -a correctness unw_late.so
    expect 'at this call the table has the CFA at sp\+0, and the code has sp at entry at sp\+32 '
    # x30 in the wrong slot, by a CFA offset and by an sp-relative
    # expression; the right expression is clean.
    mkunw unw_ra.so ra=1
    run 1 -v -a correctness unw_ra.so
    expect '^unwind information finds the return address where the code did not store it at offset: 0x10 .*: the table has x30 at CFA-8, the code stored it at CFA-24 '
    mkunw unw_expr.so expr=24
    run 1 -v -a correctness unw_expr.so
    expect 'the table has x30 at CFA-8 \(given as an offset from sp\), the code stored it at CFA-24 '
    mkunw unw_expr_ok.so expr=8
    run 0 -a correctness unw_expr_ok.so
    reject 'unwind information'
    # x29, which the function goes on to write, in the wrong slot.
    mkunw unw_fp.so fp=2
    run 1 -v -a correctness unw_fp.so
    expect '^unwind information finds a callee-saved register where the code did not store it at offset: 0x10 .*: the table has x29 at CFA-16, the code saved it at CFA-32 '
    # Signed in the table, never signed in the code.
    mkunw unw_signed.so signed
    run 1 -v -a correctness unw_signed.so
    expect '^unwind information and the code disagree on whether the return address is signed at offset: 0x10 .*: at this call the table has x30 signed and the code has it unsigned '
else
    echo "driver_test: no python3, skipping the unwind table checks" >&2
fi

if [ "$FAIL" -eq 0 ]; then
    echo "driver: passed"
    exit 0
fi
echo "driver: failed"
exit 1
