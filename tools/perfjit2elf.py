#!/usr/bin/env python3
"""Convert a perf jitdump into ELF objects for armlint, with its samples.

A JIT that supports `perf record` writes every code object it emits to
a jit-<pid>.dump file (V8 and node --perf-prof, HotSpot through
libperf-jvmti.so, LLVM's JITLink): a JIT_CODE_LOAD record with the
code's address, name and bytes, and a JIT_CODE_MOVE when it relocates.
This script reassembles those into the ELF ET_REL images armlint
scans:

  * one SHF_EXECINSTR section and STT_FUNC symbol per code object, the
    symbol named as the JIT named it;
  * laid out back to back from 0x10000000 rather than at the JIT's
    addresses. A JIT reuses the memory of code it discards, so two
    objects of one dump can share an address, and a profile needs each
    address to name one instruction.

With --samples it also attributes a profile. The samples are lines of
`perf script -F time,ip --ns` (other fields may precede the time); the
recording needs `perf record -k mono`, which is what puts its
timestamps on the jitdump's clock. Each sample lands on the object
that was live at its address at its time, and --weights writes the
result for tools/weigh_findings.py:

  total 522976          every sample read, in JIT code or not
  0x10000a08 1294       samples on the instruction at that address

Only the sampled objects are written then (--all keeps the rest):
a long run emits tens of thousands of objects and samples a fraction.

  perf record -k mono -e cycles:u d8 --perf-prof bench.js
  perf script -F time,ip --ns > samples.txt
  tools/perfjit2elf.py jit-1234.dump --samples samples.txt \\
      -o jit.elf --weights jit.weights
  ./armlint -m v8 --json jit.elf > findings.json
  tools/weigh_findings.py findings.json jit.weights

Usage: perfjit2elf.py JITDUMP [--samples FILE] [--weights OUT] [--all]
                      [-o OUT.elf] [--max-sections N] [--map FILE]
       perfjit2elf.py --selftest
"""

import argparse
import bisect
import collections
import os
import re
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jitelf  # noqa: E402

JITDUMP_MAGIC = 0x4A695444
JIT_CODE_LOAD, JIT_CODE_MOVE = 0, 1
EM_AARCH64 = 183
BASE_ADDR = 0x10000000

CodeObject = collections.namedtuple('CodeObject', 'name addr code time')
# A JIT_CODE_MOVE: the object at OLD is at NEW from TIME on.
Move = collections.namedtuple('Move', 'old new time')

# The time field of a perf script line, "979043.498228751:".
TIME_RE = re.compile(r'(?:^|\s)(\d+)\.(\d+):')
HEX_RE = re.compile(r'^[0-9a-f]+$')


def parse_jitdump(data):
    """Return the dump's code objects and moves, in file order."""
    if len(data) < 40:
        raise ValueError('shorter than a jitdump header')
    magic, _version, header_size, elf_mach = struct.unpack_from('<IIII', data)
    if magic != JITDUMP_MAGIC:
        if struct.unpack_from('>I', data)[0] == JITDUMP_MAGIC:
            raise ValueError('a big-endian jitdump')
        raise ValueError('not a jitdump (magic 0x%08x)' % magic)
    if elf_mach != EM_AARCH64:
        raise ValueError('not AArch64 code (e_machine %u)' % elf_mach)

    objects, moves = [], []
    pos = header_size
    while pos + 16 <= len(data):
        record, size, time = struct.unpack_from('<IIQ', data, pos)
        if size < 16 or pos + size > len(data):
            break   # a record the JIT was killed while writing
        body = pos + 16
        if record == JIT_CODE_LOAD:
            addr, code_size = struct.unpack_from('<QQ', data, body + 16)
            name_end = data.index(b'\0', body + 40)
            name = data[body + 40:name_end].decode('utf-8', 'replace')
            code = data[name_end + 1:name_end + 1 + code_size]
            objects.append(CodeObject(name, addr, code, time))
        elif record == JIT_CODE_MOVE:
            old, new = struct.unpack_from('<QQ', data, body + 16)
            moves.append(Move(old, new, time))
        pos += size
    return objects, moves


def parse_samples(lines):
    """Yield (time in ns, ip) for each perf script line with both."""
    for line in lines:
        m = TIME_RE.search(line)
        if m is None:
            continue
        fields = line[m.end():].split()
        if not fields or HEX_RE.match(fields[0]) is None:
            continue
        nanos = (m.group(2) + '000000000')[:9]
        yield int(m.group(1)) * 1000000000 + int(nanos), int(fields[0], 16)


class LiveCode:
    """The code objects live at one moment, by address."""

    def __init__(self):
        self.starts = []    # sorted
        self.spans = {}     # start -> (end, object index)

    def remove(self, start):
        del self.spans[start]
        del self.starts[bisect.bisect_left(self.starts, start)]

    def insert(self, start, size, index):
        end = start + size
        # New code evicts whatever its bytes overwrite.
        i = bisect.bisect_left(self.starts, start)
        if i > 0 and self.spans[self.starts[i - 1]][0] > start:
            i -= 1
        while i < len(self.starts) and self.starts[i] < end:
            self.remove(self.starts[i])
        bisect.insort(self.starts, start)
        self.spans[start] = (end, index)

    def move(self, old, new):
        span = self.spans.get(old)
        if span is None:
            return
        self.remove(old)
        self.insert(new, span[0] - old, span[1])

    def find(self, ip):
        i = bisect.bisect_right(self.starts, ip) - 1
        if i < 0:
            return None
        start = self.starts[i]
        end, index = self.spans[start]
        return (index, ip - start) if ip < end else None


def attribute(objects, moves, samples):
    """Return ({object index: Counter of offsets}, samples read)."""
    events = [(o.time, 0, i) for i, o in enumerate(objects)]
    events += [(m.time, 1, i) for i, m in enumerate(moves)]
    events.sort()
    live = LiveCode()
    hits = collections.defaultdict(collections.Counter)
    total = 0
    e = 0
    for time, ip in sorted(samples):
        while e < len(events) and events[e][0] <= time:
            _, kind, i = events[e]
            e += 1
            if kind == 0:
                live.insert(objects[i].addr, len(objects[i].code), i)
            else:
                live.move(moves[i].old, moves[i].new)
        total += 1
        found = live.find(ip)
        if found is not None:
            hits[found[0]][found[1] & ~3] += 1
    return hits, total


def layout(objects, keep):
    """Return (chunks, {object index: laid-out address}) for KEEP."""
    chunks, addrs = [], {}
    seen = {}
    addr = BASE_ADDR
    for i in keep:
        o = objects[i]
        name = jitelf.unique_name(
            seen, jitelf.SANITIZE_RE.sub('_', o.name) or 'code')
        chunks.append(jitelf.Chunk(name, addr, bytearray(o.code)))
        addrs[i] = addr
        addr += jitelf.align4(len(o.code)) + 16
    return chunks, addrs


def write_weights(path, hits, addrs, total):
    with open(path, 'w') as f:
        f.write('total %d\n' % total)
        for i in sorted(hits, key=addrs.get):
            for offset, count in sorted(hits[i].items()):
                f.write('0x%x %d\n' % (addrs[i] + offset, count))


def selftest():
    def record(kind, time, body):
        return struct.pack('<IIQ', kind, 16 + len(body), time) + body

    def load(time, addr, name, code):
        return record(JIT_CODE_LOAD, time, struct.pack(
            '<IIQQQQ', 1, 1, addr, addr, len(code), 0)
            + name.encode() + b'\0' + code)

    nop, ret = b'\x1f\x20\x03\xd5', b'\xc0\x03\x5f\xd6'
    dump = struct.pack('<IIIIIIQQ', JITDUMP_MAGIC, 1, 40, EM_AARCH64, 0, 1,
                       0, 0)
    dump += load(100, 0x1000, 'JS:*first a.js:1:1', nop + ret)
    # The second reuses the first's memory, then moves.
    dump += load(200, 0x1000, 'JS:*second a.js:2:1', nop + nop + ret)
    dump += record(JIT_CODE_MOVE, 300, struct.pack(
        '<IIQQQQQ', 1, 1, 0x2000, 0x1000, 0x2000, 12, 0))
    dump += load(400, 0x3000, 'Builtin:unsampled', ret)
    dump += b'\0' * 7   # a record cut short
    objects, moves = parse_jitdump(dump)
    assert [o.name for o in objects] == [
        'JS:*first a.js:1:1', 'JS:*second a.js:2:1', 'Builtin:unsampled']
    assert moves == [Move(0x1000, 0x2000, 300)]

    samples = list(parse_samples([
        '   d8 1234 0.000000050:      1000\n',      # before any code
        '0.000000150: 1004 extra\n',                # first + 4
        ' 1234 0.000000250:  1000\n',               # second + 0
        '0.000000250: 1009\n',                      # second + 8, unaligned
        '0.00000035: 2004\n',                       # second + 4, moved
        '0.000000350: 1000\n',                      # its old address
        '0.000000450: ffffd06fcf2ad53c\n',          # the kernel
        'no time here\n',
    ]))
    assert samples[0] == (50, 0x1000) and samples[4] == (350, 0x2004)
    hits, total = attribute(objects, moves, samples)
    assert total == 7
    assert hits == {0: {4: 1}, 1: {0: 1, 8: 1, 4: 1}}, hits

    chunks, addrs = layout(objects, sorted(hits))
    assert [(c.name, c.addr) for c in chunks] == [
        ('JS:_first_a.js:1:1', BASE_ADDR),
        ('JS:_second_a.js:2:1', BASE_ADDR + 24)], chunks
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'w')
        write_weights(path, hits, addrs, total)
        assert open(path).read() == (
            'total 7\n0x10000004 1\n0x10000018 1\n0x1000001c 1\n'
            '0x10000020 1\n')
        jitelf.write_elf(chunks, os.path.join(d, 'out.elf'))
        elf = open(os.path.join(d, 'out.elf'), 'rb').read()
        assert elf[:4] == b'\x7fELF' and nop + nop + ret in elf

    for bad in (b'', dump[:40].replace(b'DTiJ', b'JiTD'),
                dump[:12] + struct.pack('<I', 62) + dump[16:]):
        try:
            parse_jitdump(bad)
        except ValueError:
            continue
        raise AssertionError('accepted a bad header')
    print('perfjit2elf selftest: passed')
    return 0


def main():
    if sys.argv[1:] == ['--selftest']:
        return selftest()
    ap = argparse.ArgumentParser(
        description='Convert a perf jitdump into ELF objects for armlint.')
    ap.add_argument('jitdump')
    ap.add_argument('--samples', help='perf script -F time,ip --ns output')
    ap.add_argument('--weights',
                    help='write the samples per address here (needs --samples)')
    ap.add_argument('--all', action='store_true',
                    help='with --samples, also write the unsampled objects')
    jitelf.add_output_args(ap, 'jit.elf')
    args = ap.parse_args()
    if args.weights and not args.samples:
        ap.error('--weights needs --samples')

    with open(args.jitdump, 'rb') as f:
        data = f.read()
    try:
        objects, moves = parse_jitdump(data)
    except ValueError as e:
        print('%s: %s' % (args.jitdump, e), file=sys.stderr)
        return 1

    keep = range(len(objects))
    hits = {}
    if args.samples:
        with open(args.samples, errors='replace') as f:
            hits, total = attribute(objects, moves, parse_samples(f))
        if total == 0:
            print('%s: no samples; expected perf script -F time,ip --ns'
                  % args.samples, file=sys.stderr)
            return 1
        inside = sum(sum(h.values()) for h in hits.values())
        print('%d samples, %d (%.1f%%) in %d of %d code objects'
              % (total, inside, 100.0 * inside / total, len(hits),
                 len(objects)), file=sys.stderr)
        if not args.all:
            keep = sorted(hits)
    chunks, addrs = layout(objects, keep)
    if args.weights:
        write_weights(args.weights, hits, addrs, total)
    return jitelf.write_outputs(chunks, args)


if __name__ == '__main__':
    sys.exit(main())
