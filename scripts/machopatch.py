#!/usr/bin/env python3
"""
PDGuardian crack - symbol-level stub patcher.

Finds the import stub of a symbol (e.g. _SecKeyVerifySignature) in a Mach-O
(fat or thin, classic dyld bind info or chained fixups) and rewrites it to
`mov w0, #1; ret`.  Works on every future build that still imports the symbol.
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

PATCH = struct.pack("<II", 0x52800020, 0xD65F03C0)  # mov w0,#1 ; ret


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def fat_slices(data):
    if data[:4] == b"\xca\xfe\xba\xbe":
        n = struct.unpack_from(">I", data, 4)[0]
        out = []
        for i in range(n):
            cpu, sub, off, size, align = struct.unpack_from(">IIIII", data, 8 + i * 20)
            out.append((cpu, sub, off, size))
        return out
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return [(0, 0, 0, len(data))]
    raise ValueError("not a mach-o")


def _uleb(b, p):
    v = 0
    s = 0
    while True:
        c = b[p]
        p += 1
        v |= (c & 0x7F) << s
        s += 7
        if not (c & 0x80):
            return v, p


class MachO:
    def __init__(self, data, off=0, size=None):
        self.data = data
        self.blob = bytearray(data[off:off + (size or len(data) - off)])
        b = self.blob
        assert u32(b, 0) == 0xFEEDFACF, "not 64-bit mach-o"
        self.segs = {}
        self.secs = {}
        self.chained = None
        self.dyldinfo = None
        self.sig = None
        ncmds = u32(b, 16)
        o = 32
        for _ in range(ncmds):
            c = u32(b, o)
            sz = u32(b, o + 4)
            if c == 0x19:  # LC_SEGMENT_64
                name = b[o + 8:o + 24].rstrip(b"\0").decode()
                vm, vs, fo, fs = u64(b, o + 24), u64(b, o + 32), u64(b, o + 40), u64(b, o + 48)
                self.segs[name] = (vm, vs, fo, fs)
                ns = u32(b, o + 64)
                so = o + 72
                for _i in range(ns):
                    sn = b[so:so + 16].rstrip(b"\0").decode()
                    addr, ssize, foff = u64(b, so + 32), u64(b, so + 40), u32(b, so + 48)
                    self.secs[sn] = (addr, ssize, foff)
                    so += 80
            elif c == 0x80000034:  # LC_DYLD_CHAINED_FIXUPS
                self.chained = (u32(b, o + 8), u32(b, o + 12))
            elif c in (0x22, 0x80000022):  # LC_DYLD_INFO[_ONLY]
                self.dyldinfo = [u32(b, o + 8 + i * 4) for i in range(10)]
            elif c == 0x1D:  # LC_CODE_SIGNATURE
                self.sig = (u32(b, o + 8), u32(b, o + 12))
            o += sz

    def section(self, name):
        return self.secs.get(name)

    def chained_imports(self):
        doff, dsize = self.chained
        hdr = self.blob[doff:doff + dsize]
        _ver, _starts, ioff, soff, count, fmt, _symfmt = struct.unpack_from("<7I", hdr, 0)
        syms = hdr[soff:]
        out = {}
        for i in range(count):
            if fmt in (1, 2):
                v = struct.unpack_from("<I", hdr, ioff + i * 4)[0]
                no, weak = v >> 9, (v >> 8) & 1
            elif fmt == 3:
                v = struct.unpack_from("<Q", hdr, ioff + i * 8)[0]
                no, weak = v >> 32, (v >> 16) & 1
            else:
                raise ValueError("imports_format %d" % fmt)
            end = syms.index(b"\0", no)
            out[i] = syms[no:end].decode()
        return out

    def classic_binds(self):
        """Map (segname, offset) -> symbol from bind + lazy_bind opcodes."""
        b = self.blob
        info = self.dyldinfo
        out = {}
        seg_names = list(self.segs.keys())

        def run(off, size):
            if not size:
                return
            p, end = off, off + size
            seg = None
            sym = None
            offset = 0
            while p < end:
                op = b[p]
                imm = op & 0x0F
                kind = op & 0xF0
                p += 1
                if kind == 0x00:
                    continue
                if kind == 0x10:
                    pass
                elif kind == 0x20:
                    _v, p = _uleb(b, p)
                elif kind == 0x30:
                    pass
                elif kind == 0x40:
                    e = b.index(b"\0", p)
                    sym = b[p:e].decode()
                    p = e + 1
                elif kind == 0x50:
                    pass
                elif kind == 0x60:
                    p += 1  # set addend SLEB (rare, single byte)
                elif kind == 0x70:
                    seg = seg_names[imm] if imm < len(seg_names) else None
                    offset, p = _uleb(b, p)
                elif kind == 0x80:
                    v, p = _uleb(b, p)
                    offset += v
                elif kind == 0x90:
                    if seg and sym:
                        out[(seg, offset)] = sym
                    offset += 8
                elif kind == 0xA0:
                    v, p = _uleb(b, p)
                    if seg and sym:
                        out[(seg, offset)] = sym
                    offset += 8 + v
                elif kind == 0xB0:
                    if seg and sym:
                        out[(seg, offset)] = sym
                    offset += 8 + imm * 8
                elif kind == 0xC0:
                    count, p = _uleb(b, p)
                    skip, p = _uleb(b, p)
                    for _ in range(count):
                        if seg and sym:
                            out[(seg, offset)] = sym
                        offset += 8 + skip

        run(info[2], info[3])
        run(info[6], info[7])
        return out

    def symbol_slots(self, symbol):
        """Return list of virtual addresses of pointer slots bound to symbol."""
        slots = []
        if self.chained:
            imps = self.chained_imports()
            want = {i for i, n in imps.items() if n == symbol}
            if not want:
                return []
            for name, (addr, size, off) in self.secs.items():
                if name not in ("__auth_got", "__got", "__la_symbol_ptr", "__const", "__data", "__auth_ptr"):
                    continue
                for i in range(0, size - 7, 8):
                    v = u64(self.blob, off + i)
                    if not (v >> 63):
                        continue
                    auth = (v >> 62) & 1
                    ordinal = (v & 0xFFFF) if auth else (v & 0xFFFFFF)
                    if ordinal in want:
                        slots.append(addr + i)
        if self.dyldinfo:
            binds = self.classic_binds()
            for (seg, offv), name in binds.items():
                if name == symbol:
                    vm = self.segs[seg][0]
                    slots.append(vm + offv)
        return sorted(set(slots))

    def stub_sites(self, slot_addrs):
        """Find instructions that load one of slot_addrs; return list of (file_off, va)."""
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        found = []
        for secname in ("__stubs", "__auth_stubs"):
            sec = self.secs.get(secname)
            if not sec:
                continue
            addr, size, off = sec
            insns = {i.address: i for i in md.disasm(self.blob[off:off + size], addr)}
            when = insns.get(addr)
            _ = when
            entries = sorted(insns.items())
            for idx, (va, ins) in enumerate(entries):
                slot = None
                if ins.mnemonic == "ldr" and ins.op_str.startswith("x16, #"):
                    try:
                        slot = int(ins.op_str.split("#")[1], 0)
                    except ValueError:
                        slot = None
                elif ins.mnemonic == "adrp":
                    try:
                        reg, page = ins.op_str.split(", ")
                        page = int(page.strip("#"), 0)
                    except ValueError:
                        reg = page = None
                    if page is not None:
                        # look forward for add <reg>,<reg>,#off then ldr x16,[<reg>]
                        cur = reg
                        tgt = None
                        for j in range(1, 4):
                            if idx + j >= len(entries):
                                break
                            nxt = entries[idx + j][1]
                            if nxt.mnemonic == "add" and nxt.op_str.startswith(cur + ", " + cur + ","):
                                try:
                                    lo = int(nxt.op_str.split("#")[1], 0)
                                except ValueError:
                                    lo = 0
                                tgt = page + lo
                            elif nxt.mnemonic == "ldr" and nxt.op_str.startswith("x16, ["):
                                break
                            elif nxt.mnemonic != "add":
                                break
                        slot = tgt
                if slot in slot_addrs:
                    found.append((off + (va - addr), va))
        return found

    def is_patched(self, site_off):
        return self.blob[site_off:site_off + 8] == PATCH

    def patch_sites(self, sites):
        for off, _va in sites:
            self.blob[off:off + 8] = PATCH


def patch_file(path, symbol="_SecKeyVerifySignature", write=True):
    data = bytearray(open(path, "rb").read())
    report = []
    total = 0
    slices = fat_slices(data)
    if len(slices) > 1:
        # When patching a fat binary the slice offsets are absolute; copy out/in.
        for cpu, sub, off, size in slices:
            mo = MachO(bytes(data), off, size)
            slots = mo.symbol_slots(symbol)
            sites = mo.stub_sites(set(slots))
            report.append((cpu, sub, len(slots), [(hex(a), hex(o)) for o, a in sites],
                           [mo.is_patched(o) for o, _ in sites]))
            if sites:
                mo.patch_sites(sites)
                data[off:off + size] = mo.blob
                total += len(sites)
            else:
                total += len(sites)
    else:
        mo = MachO(bytes(data))
        slots = mo.symbol_slots(symbol)
        sites = mo.stub_sites(set(slots))
        report.append((slices[0][0], slices[0][1], len(slots),
                       [(hex(a), hex(o)) for o, a in sites],
                       [mo.is_patched(o) for o, _ in sites]))
        if sites:
            mo.patch_sites(sites)
            data[:] = mo.blob
        total = len(sites)
    if write and total:
        open(path, "wb").write(data)
    return total, report


if __name__ == "__main__":
    path = sys.argv[1]
    symbol = sys.argv[2] if len(sys.argv) > 2 else "_SecKeyVerifySignature"
    n, rep = patch_file(path, symbol, write="--dry" not in sys.argv)
    print("patched stubs:", n)
    for r in rep:
        print("  slice cpu=%#x sub=%d slots=%d sites=%s already=%s" % r)
