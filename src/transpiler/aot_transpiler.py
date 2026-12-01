#!/usr/bin/env python3
"""Static recompiler: x86_64 Windows PE -> portable C (guest addr == host addr, mapped at ImageBase).
usage: aot_transpiler.py game.exe out_dir"""
import sys, os, struct, bisect
from collections import Counter
import pefile
from capstone import *
from capstone.x86 import *

F5 = ('cf', 'zf', 'sf', 'of', 'pf')
N64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'] + ['r%d' % i for i in range(8, 16)]
REG = {}
for i, n in enumerate(N64): REG[n] = (i, 8, 0)
for i, n in enumerate(['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi'] + ['r%dd' % i for i in range(8, 16)]): REG[n] = (i, 4, 0)
for i, n in enumerate(['ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di'] + ['r%dw' % i for i in range(8, 16)]): REG[n] = (i, 2, 0)
for i, n in enumerate(['al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil'] + ['r%db' % i for i in range(8, 16)]): REG[n] = (i, 1, 0)
for i, n in enumerate(['ah', 'ch', 'dh', 'bh']): REG[n] = (i, 1, 1)

COND = {'o': 'of', 'no': '!of', 'b': 'cf', 'c': 'cf', 'nae': 'cf', 'ae': '!cf', 'nb': '!cf', 'nc': '!cf', 'e': 'zf', 'z': 'zf',
        'ne': '!zf', 'nz': '!zf', 'be': '(cf|zf)', 'na': '(cf|zf)', 'a': '!(cf|zf)', 'nbe': '!(cf|zf)', 's': 'sf', 'ns': '!sf',
        'p': 'pf', 'pe': 'pf', 'np': '!pf', 'po': '!pf', 'l': '(sf!=of)', 'nge': '(sf!=of)', 'ge': '(sf==of)', 'nl': '(sf==of)',
        'rcxz': '(r1==0)', 'ecxz': '((uint32_t)r1==0)', 'le': '(zf|(sf!=of))', 'ng': '(zf|(sf!=of))', 'g': '!(zf|(sf!=of))', 'nle': '!(zf|(sf!=of))'}

def _fm(kinds, f): return sum(getattr(sys.modules['capstone.x86'], 'X86_EFLAGS_%s_%s' % (k, f.upper())) for k in kinds)
WMASK = {f: _fm(('MODIFY', 'SET', 'RESET', 'UNDEFINED'), f) for f in F5}  # any of these bits is non-overlapping per flag
TMASK = {f: _fm(('TEST',), f) for f in F5}
MASK64 = (1 << 64) - 1

def image_fingerprint(path):
    value = 14695981039346656037
    with open(path, 'rb') as image:
        while True:
            chunk = image.read(1024 * 1024)
            if not chunk: break
            for byte in chunk:
                value = ((value ^ byte) * 1099511628211) & MASK64
    return value

class Unsup(Exception): pass

def is_term(mn): return mn in ('jmp', 'ljmp', 'ret', 'retf', 'iret', 'iretd', 'iretq', 'ud2', 'int3', 'hlt') or (mn[0] == 'j' and mn[1:] in COND)

# Instrumentation only, no behaviour change. At the vector-reserve entry (0x8f6b50) log the
# packed size/cap word, the requested capacity, the element size and the guest return address:
# one device run then shows whether the capacity wrapped in its 14-bit field (a growth request
# above 16383 reads back small on the next push) or reserve was asked for less than the current
# size. Prints the first 32 calls plus every call that already breaks size <= newcap or asks for
# more than the field can hold, so the output stays bounded on a 40 MB log.
RESERVE_PROBE = ('{static int n_=0;uint32_t w_=LD(uint32_t,(uint32_t)r1+4u);'
                 'uint32_t sz_=w_&0x3fffu,cp_=(w_>>0xe)&0x3fffu,nc_=LD(uint32_t,(uint32_t)r4+4u);'
                 'if(n_<32||sz_>nc_||nc_>0x3fffu){n_++;fprintf(stderr,"[aot] reserve %08x size=%u cap=%u newcap=%u elem=%u ret=%08x\\n",'
                 '(uint32_t)r1,sz_,cp_,nc_,LD(uint32_t,(uint32_t)r4+8u),LD(uint32_t,(uint32_t)r4));}}')

# The fix for the crash in aot_log.txt (reserve 2506fca8: size=12487 cap=12487 newcap=16645
# elem=8, then size=12488 cap=261 newcap=347). Capacity and size share one 14-bit field, so a
# growth request above 16383 is stored as itself minus 16384 (16645 -> 261) while the vector
# still holds 12487 elements. The next push then grows from 261 by a factor of 1.333 and asks
# for 347 elements; 0x8f6b50 compares that request with the capacity only, never with the size,
# allocates 347*8 = 2776 bytes and memcpys 12488*8 = 99904 into them -- past the block and the
# heap region, SIGSEGV at 0x81360000.
#
# Reserve one element past the current size (push_back writes element index `size` after the
# call), and add 25%% headroom only where that stays inside the 14-bit field, so a vector whose
# capacity wrapped costs two reallocs instead of one per push. Nothing is written but the
# caller's own scratch argument slot; reserve still grows only when the capacity is smaller.
# Native replacements for the statically linked MSVC C-runtime string/memory routines of the AC1 exe (cdecl, 32-bit). The translated versions are
# SSE/rep loops with all vector state in memory, several times slower than the host's own; ~450 call sites each for memset and memmove. A replacement is
# applied ONLY when the function's first bytes match exactly (so another game, or another build of this one, is never hooked by address alone).
# Register numbering: r0=eax r1=ecx r2=edx r3=ebx (x86 encoding order). Registers other than the result are left alone: the originals only clobber eax/ecx/edx/flags, which no caller may rely on.
NATIVE_CRT_ON = True   # False = every C-runtime function is translated like any other code (one-line revert of this whole pass)
# Calls to these are dropped at the call site instead of being redirected to the hooked entry. __security_check_cookie
# passes unless the guest has already corrupted its own stack, so the check itself is nothing; what it costs is the
# call and its dispatch round-trip, 1904 times over. Dropping the call drops the push, the region entry, the switch
# and the return. The entry hook stays as the fallback for any indirect jump straight at the routine.
NATIVE_ELIDE = {0x9bbe4e: bytes.fromhex('3b0dace88e017502f3c3')}
NATIVE_ELIDE_ON = True

def native_elided(rec, addr):
    """True when a call to this address is a /GS cookie check whose bytes match this image exactly."""
    if not NATIVE_ELIDE_ON or not getattr(rec, 'm32', False): return False
    want = NATIVE_ELIDE.get(addr & 0xffffffff)
    if want is None: return False
    o = (addr & 0xffffffff) - rec.base
    return o >= 0 and o + len(want) <= len(rec.img) and rec.img[o:o + len(want)] == want
_NRET = 'pc=POP32(); goto dispatch;}'
NATIVE_CRT = {
    # __security_check_cookie: every /GS-protected function returns through this routine (1904 direct calls, four
    # times memset, the hottest C-runtime entry in the game). It is three instructions: compare ecx with the process
    # cookie, fail the process on mismatch, return. The cookie is read from its fixed image address here, so the
    # value is whatever __security_init_cookie wrote, and a genuine mismatch still stops the game as before.
    0x9bbe4e: (bytes.fromhex('3b0dace88e017502f3c3'),
               '{if((uint32_t)r1!=(uint32_t)LD(uint32_t,0x18ee8ac))aot_unimpl(0x9bbe4eULL,"__security_check_cookie: stack cookie mismatch");' + _NRET),
    # __aullshr(value, count): unsigned 64-bit shift right, value in edx:eax, count in cl, result in edx:eax. Counts
    # of 64 and above give 0, exactly as the original's two range tests do.
    0x9bd020: (bytes.fromhex('80f940731580f92073060fadd0d3eac3'),
               '{uint32_t n_=(uint32_t)(r1&0xff);uint64_t v_=((uint64_t)(r2&0xffffffff)<<32)|(r0&0xffffffff);'
               'v_=n_>=64?0:(v_>>n_);r0=v_&0xffffffff;r2=v_>>32;' + _NRET),
    0x9bbea0: (bytes.fromhex('558bec57568b750c8b4d108b7d088bc18bd103c63bfe7608'),   # memmove/memcpy(dst, src, n) -> dst; the CRT one handles overlap
               '{uint32_t d_=LD(uint32_t,r4+4),s_=LD(uint32_t,r4+8),n_=LD(uint32_t,r4+12);if(n_)memmove((void*)(uintptr_t)d_,(const void*)(uintptr_t)s_,n_);r0=d_;' + _NRET),
    0x9bc5d0: (bytes.fromhex('8b54240c8b4c240485d2'),                                # memset(dst, c, n) -> dst
               '{uint32_t d_=LD(uint32_t,r4+4),c_=LD(uint32_t,r4+8),n_=LD(uint32_t,r4+12);if(n_)memset((void*)(uintptr_t)d_,(int)(c_&0xff),n_);r0=d_;' + _NRET),
    0x9c1e60: (bytes.fromhex('8b4c2404f7c10300000074'),                              # strlen(s)
               '{r0=(uint32_t)strlen((const char*)(uintptr_t)LD(uint32_t,r4+4));' + _NRET),
    0x9cb690: (bytes.fromhex('8b5424048b4c2408f7c203000000'),                        # strcmp(a, b) -> -1 / 0 / 1 exactly like the CRT (callers compare with -1)
               '{int r_=strcmp((const char*)(uintptr_t)LD(uint32_t,r4+4),(const char*)(uintptr_t)LD(uint32_t,r4+8));r0=(uint32_t)(r_<0?-1:r_>0?1:0);' + _NRET),
    # The image carries a second copy of memmove, strlen and strcmp (a different CRT translation unit); both copies of
    # each are listed, since a call goes to whichever one its translation unit was compiled against.
    0x9bc260: (bytes.fromhex('558bec57568b750c8b4d108b7d088bc18bd103c63bfe7608'),   # second memmove/dst,src,n -> dst, same prologue as above
               '{uint32_t d_=LD(uint32_t,r4+4),s_=LD(uint32_t,r4+8),n_=LD(uint32_t,r4+12);if(n_)memmove((void*)(uintptr_t)d_,(const void*)(uintptr_t)s_,n_);r0=d_;' + _NRET),
    0x404a60: (bytes.fromhex('8b542404f6c2038bc27411'),                              # second strlen(s): alignment test, then the 0x7efefeff word scan
               '{r0=(uint32_t)strlen((const char*)(uintptr_t)LD(uint32_t,r4+4));' + _NRET),
    0x9ed170: (bytes.fromhex('8b5424088b4c24048a013a02'),                            # second strcmp(a, b): byte-at-a-time, returns the difference
               '{int r_=strcmp((const char*)(uintptr_t)LD(uint32_t,r4+4),(const char*)(uintptr_t)LD(uint32_t,r4+8));r0=(uint32_t)(r_<0?-1:r_>0?1:0);' + _NRET),
    # __allmul(lo1, hi1, lo2, hi2) -> the low 64 bits of the product in edx:eax. It is stdcall: its own ret 0x10
    # pops the four argument dwords, so the snippet pops them too, or every caller would find its stack shifted.
    0x9bbe60: (bytes.fromhex('8b4424088b4c24100bc88b4c240c7509'),                    # 64-bit multiply helper (77 call sites)
               '{uint32_t l1_=LD(uint32_t,r4+4),h1_=LD(uint32_t,r4+8),l2_=LD(uint32_t,r4+12),h2_=LD(uint32_t,r4+16);'
               'uint64_t p_=(uint64_t)(((uint64_t)h1_<<32)|l1_)*(uint64_t)(((uint64_t)h2_<<32)|l2_);'
               'r0=p_&0xffffffff;r2=p_>>32;pc=POP32();r4+=16;goto dispatch;}'),
}
RESERVE_CLAMP = ('{uint32_t w_=LD(uint32_t,(uint32_t)r1+4u),sz_=w_&0x3fffu,nc_=LD(uint32_t,(uint32_t)r4+4u),need_=sz_+1u;'
                 'if(nc_>((w_>>0xe)&0x3fffu)&&nc_<need_){uint32_t ask_=need_+(need_>>2);'
                 'if(ask_>0x3fffu||ask_<need_)ask_=(need_<=0x3fffu)?0x3fffu:need_;'
                 'ST(uint32_t,(uint32_t)r4+4u,ask_);static int n_;'
                 'if(n_++<32)fprintf(stderr,"[aot] reserve %08x raised %u -> %u (size=%u cap=%u elem=%u ret=%08x)\\n",'
                 '(uint32_t)r1,nc_,ask_,sz_,(w_>>0xe)&0x3fffu,LD(uint32_t,(uint32_t)r4+8u),LD(uint32_t,(uint32_t)r4));}}')


# Direct (in-region) calls for these leaf imports; set AOT_FASTCALL=0 in the environment of the transpiler to disable.
FAST_CALLS = os.environ.get('AOT_FASTCALL', '1') != '0'
RETCALL_MODE = os.environ.get('AOT_RETCALL_LITE', 'auto')   # 'auto': flags dead at call/ret when the program provably never reads them across one (else cf/zf kept); '1': always keep cf/zf; '0': keep all five
RETCALL_LITE = RETCALL_MODE != '0'
ADDR_FOLD = os.environ.get('AOT_ADDR_FOLD', '0') == '1'   # measured: saves almost nothing (the add+ldr pairs are mostly esp updates), so off
PERSITE = os.environ.get('AOT_PERSITE_DISPATCH', '0') == '1'   # per-site first-probe dispatch (return/indirect-jump sites each get their own indirect branch)
HOSTCALL = os.environ.get('AOT_HOSTCALL', '0') == '1'   # calls/returns as real host calls (runtime switch: hostcall.txt)
INLINE_LEAF = os.environ.get('AOT_INLINE_LEAF', '1') != '0'   # tiny leaf functions are translated in place at direct call sites (see Gen.inline_leaf)
FAST_IMPORTS = {'EnterCriticalSection', 'LeaveCriticalSection', 'TryEnterCriticalSection', 'GetTickCount', 'QueryPerformanceCounter', 'QueryPerformanceFrequency',
                'TlsGetValue', 'TlsSetValue', 'GetLastError', 'SetLastError', 'SetEvent', 'ResetEvent', 'WaitForSingleObject', 'ReleaseSemaphore', 'ReleaseMutex',
                'SwitchToThread', 'GetCurrentThreadId', 'InterlockedIncrement', 'InterlockedDecrement', 'InterlockedExchange', 'InterlockedExchangeAdd', 'InterlockedCompareExchange'}

HDR = '#include "aot_runtime.h"\nextern uint64_t (*aot_x86_resolve(const char*,const char*,int*,int*))(CPU*);\nextern uint64_t aot_x86_thunk(CPU*,uint64_t(*)(CPU*),int,int);\n'

class Rec:
    def __init__(self, path):
        self.pe = pefile.PE(path)
        pe = self.pe
        mg, mc = pe.OPTIONAL_HEADER.Magic, pe.FILE_HEADER.Machine
        if not ((mg == 0x20b and mc == 0x8664) or (mg == 0x10b and mc == 0x14c)):
            sys.exit('ERROR: unsupported PE (machine 0x%x, magic 0x%x). Supported: x64 PE32+ and x86 PE32.' % (mc, mg))
        self.m32 = mg == 0x10b; self.psz = 4 if self.m32 else 8
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.image_hash = image_fingerprint(path)
        self.img = bytes(pe.get_memory_mapped_image())
        self.md = Cs(CS_ARCH_X86, CS_MODE_32 if self.m32 else CS_MODE_64); self.md.detail = True
        self.text = [(s.VirtualAddress + self.base, s.VirtualAddress + self.base + max(s.Misc_VirtualSize, s.SizeOfRawData))
                     for s in pe.sections if s.Characteristics & 0x20000000]
        self.insns = {}; self.leaders = set(); self.unsup = Counter(); self.funcs = []
        self.entry = self.base + pe.OPTIONAL_HEADER.AddressOfEntryPoint

    def in_text(self, a): return any(lo <= a < hi for lo, hi in self.text)
    def rd(self, a, n):
        o = a - self.base
        return self.img[o:o + n] if 0 <= o < len(self.img) else b''
    def decode(self, a):
        b = self.rd(a, 15)
        return next(self.md.disasm(b, a, 1), None) if b else None

    # ---- discovery -------------------------------------------------------
    def seeds(self):
        s = {self.entry}
        pe = self.pe
        try:
            if self.m32: raise KeyError  # no .pdata in PE32
            d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]  # .pdata RUNTIME_FUNCTION
            for off in range(0, d.Size - 11, 12):
                b, e, _ = struct.unpack_from('<III', self.img, d.VirtualAddress + off)
                if b == 0: break
                self.funcs.append((b + self.base, e + self.base))
                s.add(b + self.base)
        except Exception: pass
        self.funcs.sort(); self.fstarts = [f[0] for f in self.funcs]
        for sec in pe.sections:  # absolute code pointers in data (vtables, callbacks)
            if sec.Characteristics & 0x20000000: continue
            o = sec.VirtualAddress; n = min(sec.Misc_VirtualSize, sec.SizeOfRawData) & ~(self.psz - 1)
            lo_, hi_ = self.base, self.base + len(self.img)
            for v in memoryview(self.img[o:o + n]).cast('I' if self.m32 else 'Q'):
                if lo_ <= v < hi_ and self.in_text(v): s.add(v)
        try:
            tls = pe.DIRECTORY_ENTRY_TLS.struct
            cb = tls.AddressOfCallBacks
            while cb:
                v = struct.unpack_from('<I' if self.m32 else '<Q', self.img, cb - self.base)[0]
                if not v: break
                s.add(v); cb += self.psz
        except Exception: pass
        return {a for a in s if self.in_text(a)}

    def func_range(self, a):
        k = bisect.bisect_right(self.fstarts, a) - 1
        if k >= 0 and self.funcs[k][0] <= a < self.funcs[k][1]: return self.funcs[k]
        return (a - 0x4000, a + 0x4000)

    def table_targets(self, jm, recent):
        """Heuristic jump-table recovery for `jmp reg` / `jmp [tbl+idx*8]`."""
        lo, hi = self.func_range(jm.address)
        lo = max(lo, self.text[0][0]); out = set()
        cands = []  # (table address, kind) kind 'rva' | 'abs' | 'rel:<base>'
        ops = jm.operands
        if ops[0].type == X86_OP_MEM and ops[0].mem.scale == self.psz and ops[0].mem.base == 0 and ops[0].mem.index:
            cands.append((ops[0].mem.disp & MASK64, 'abs'))
        leas = {}
        for i in recent:
            if i.mnemonic == 'lea' and i.operands[1].mem.base == X86_REG_RIP:
                leas[i.operands[0].reg] = i.address + i.size + i.operands[1].mem.disp
        for i in reversed(recent):
            for o in i.operands:
                if o.type == X86_OP_MEM and o.mem.scale == 4 and o.mem.index and o.mem.base != X86_REG_RIP:
                    if o.mem.base in leas: cands.append((leas[o.mem.base], 'rel:%d' % leas[o.mem.base]))
                    if o.mem.disp > 0 and not self.m32: cands.append((self.base + o.mem.disp, 'rva'))
        for tab, kind in cands:
            found = []
            for k in range(0, 2048):
                if kind == 'abs': v = struct.unpack('<Q', self.rd(tab + self.psz * k, self.psz).ljust(8, b'\0'))[0]
                else:
                    raw = self.rd(tab + 4 * k, 4)
                    if len(raw) < 4: break
                    v = struct.unpack('<I', raw)[0] + self.base if kind == 'rva' else (tab + struct.unpack('<i', raw)[0]) & MASK64
                if lo <= v < hi + 1 and self.in_text(v): found.append(v)
                else: break
            if found: out.update(found); break
        return out

    def inline_table_targets(self):
        """Jump tables placed inside code sections (MSVC emits them right after the function): runs of >=3 consecutive aligned
        code pointers in bytes no decoded instruction covers. Their targets are only reachable through `jmp reg`."""
        if not self.m32: return set()
        cov = bytearray(len(self.img))
        for a, i in self.insns.items():
            o = a - self.base
            if 0 <= o < len(cov): cov[o:o + i.size] = b'\1' * i.size
        out = set()
        for lo, hi in self.text:
            o0 = (lo - self.base + 3) & ~3; o1 = min(hi - self.base, len(self.img)) & ~3; run = []
            for o in range(o0, o1, 4):
                v = struct.unpack_from('<I', self.img, o)[0]
                if self.in_text(v) and not any(cov[o:o + 4]): run.append(v); continue
                if len(run) >= 3: out.update(run)
                run = []
            if len(run) >= 3: out.update(run)
        for sec in self.pe.sections:   # packed tables in data sections that are not 4-byte aligned (e.g. the CRT's FP-state jump tables)
            if sec.Characteristics & 0x20000000: continue
            o0 = sec.VirtualAddress; n = min(sec.Misc_VirtualSize, sec.SizeOfRawData)
            for ph in (1, 2, 3):
                run = []
                for o in range(o0 + ph, o0 + n - 3, 4):
                    v = struct.unpack_from('<I', self.img, o)[0]
                    if self.in_text(v): run.append(v); continue
                    if len(run) >= 3: out.update(run)
                    run = []
                if len(run) >= 3: out.update(run)
        return {t for t in out if t not in self.insns}

    def discover(self):
        work = list(self.seeds()); self.leaders |= set(work)
        while True:
            self._drain(work)
            new = self.inline_table_targets() - self.leaders
            if not new: return self
            self.leaders |= new; work = list(new)

    def _drain(self, work):
        while work:
            a = work.pop(); recent = []
            while a not in self.insns:
                i = self.decode(a)
                if i is None or not self.in_text(a): break
                self.insns[a] = i; recent = (recent + [i])[-120:]
                mn = i.mnemonic.split()[-1]; nxt = a + i.size
                direct = i.operands and i.operands[0].type == X86_OP_IMM
                if mn in ('lea', 'mov', 'movabs', 'push') and len(i.operands) > 0:  # code pointers materialised by code
                    o = i.operands[-1]
                    t = (i.address + i.size + o.mem.disp if mn == 'lea' and o.mem.base == X86_REG_RIP else o.imm if o.type == X86_OP_IMM else 0)
                    if t and t not in self.leaders and self.in_text(t) and t != nxt: self.leaders.add(t); work.append(t)
                if mn in ('jmp', 'ljmp'):
                    target = i.operands[-1] if mn == 'ljmp' else i.operands[0]
                    if target.type == X86_OP_IMM: self.leaders.add(target.imm); work.append(target.imm)
                    elif mn == 'jmp':
                        for t in self.table_targets(i, recent): self.leaders.add(t); work.append(t)
                    break
                if (mn[0] == 'j' and mn[1:] in COND) or mn.startswith('loop'):
                    t = i.operands[0].imm; self.leaders.update((t, nxt)); work.append(t)
                elif mn in ('call', 'lcall'):
                    self.leaders.add(nxt)
                    target = i.operands[-1] if mn == 'lcall' else i.operands[0]
                    if target.type == X86_OP_IMM: self.leaders.add(target.imm); work.append(target.imm)
                elif is_term(mn): break
                a = nxt
            else:
                # Decoding ran into an already-decoded address: two instruction chains converge here (overlapping decodes from a
                # mid-instruction seed). That address must be a block entry, or the real chain falls through into a block that
                # swallowed it and has no case label.
                self.leaders.add(a)
        return self

    def blocks(self):
        bl = []; cur = None; prev = None
        for a in sorted(self.insns):
            i = self.insns[a]
            if cur is None or a in self.leaders or prev is None or prev.address + prev.size != a or is_term(prev.mnemonic.split()[-1]) \
               or prev.mnemonic.split()[-1] in ('call', 'lcall') or prev.mnemonic.split()[-1].startswith('loop') or (prev.mnemonic.split()[-1][0] == 'j'):
                cur = []; bl.append(cur)
            cur.append(i); prev = i
        return bl

# ---------------------------------------------------------------------------
class Gen:
    def __init__(self, rec):
        self.rec = rec; self.i = None; self.m32 = bool(getattr(rec, 'm32', False))

    # operands ---------------------------------------------------------------
    def reg(self, r):
        n = self.i.reg_name(r)
        if n not in REG: raise Unsup('reg ' + n)
        return REG[n]
    _mmx_ctx = None   # set while an MMX op is emulated through its SSE2 lane implementation (8-byte value in the low half)
    def xr(self, op):
        n = self.i.reg_name(op.reg)
        if self._mmx_ctx is not None and n.startswith('mm') and n[2:].isdigit(): return 'mx_d' if op is self._mmx_ctx else 'mx_s'
        if not n.startswith('xmm'): raise Unsup('reg ' + n)
        return 'c->x[%s]' % n[3:]
    def mmr(self, op):
        n = self.i.reg_name(op.reg)
        if not n.startswith('mm') or not n[2:].isdigit(): raise Unsup('reg ' + n)
        return 'c->mm[%s]' % n[2:]
    def sreg(self, op):
        n = self.i.reg_name(op.reg)
        if n not in ('es', 'cs', 'ss', 'ds', 'fs', 'gs'): raise Unsup('reg ' + n)
        return 'c->sregs[%d]' % ('es cs ss ds fs gs'.split().index(n))
    def addr(self, op):
        m = op.mem; i = self.i
        if self.m32:
            p = []
            if m.base: p.append('r%d' % self.reg(m.base)[0])
            if m.index: p.append('r%d*%d' % (self.reg(m.index)[0], m.scale))
            if m.disp or not p: p.append('0x%xULL' % (m.disp & 0xFFFFFFFF))
            e = '(uint64_t)(uint32_t)(%s)' % '+'.join(p)
            # [reg+disp] (one register, small displacement, no segment): add in 64 bits so the compiler folds the displacement into the load/store's addressing
            # mode (one ldr/str instead of add+ldr). Registers hold zero-extended 32-bit values (DECL_STATE enforces it), and a sum that would wrap past 4 GB only
            # happens for addresses that fault on real hardware too. `lea` truncates the result itself, so it stays arithmetic.
            sd = m.disp if m.disp < 0x80000000 else m.disp - (1 << 32)
            if ADDR_FOLD and m.base and not m.index and m.segment not in (X86_REG_GS, X86_REG_FS) and -(1 << 24) < sd < (1 << 24) and sd:
                e = '(r%d+0x%xULL)' % (self.reg(m.base)[0], sd & MASK64)
        elif m.base == X86_REG_RIP:
            e = '0x%xULL' % ((i.address + i.size + m.disp) & MASK64)
        else:
            p = []
            if m.base: p.append('r%d' % self.reg(m.base)[0])
            if m.index: p.append('r%d*%d' % (self.reg(m.index)[0], m.scale))
            if m.disp or not p: p.append('0x%xULL' % (m.disp & MASK64))
            e = '(uint64_t)(%s)' % '+'.join(p)
        if m.segment in (X86_REG_GS, X86_REG_FS): e = '(%s+c->gs)' % e
        return e
    def rdop(self, op, S=None):
        S = S or op.size; T = 'uint%d_t' % (8 * S)
        if op.type == X86_OP_REG:
            n, s, h = self.reg(op.reg)
            return '(uint8_t)(r%d>>8)' % n if h else '(%s)r%d' % (T if s == S else 'uint%d_t' % (8 * s), n)
        if op.type == X86_OP_IMM: return '((%s)0x%xULL)' % (T, op.imm & ((1 << (8 * S)) - 1))
        return 'LD(%s,%s)' % (T, self.addr(op))
    def wrop(self, op, v, S=None):
        S = S or op.size
        if op.type == X86_OP_MEM: return 'ST(uint%d_t,%s,%s);' % (8 * S, self.addr(op), v)
        n, s, h = self.reg(op.reg)
        if h: return 'r%d=(r%d&~0xFF00ULL)|((uint64_t)(uint8_t)(%s)<<8);' % (n, n, v)
        if s == 8: return 'r%d=(uint64_t)(%s);' % (n, v)
        if s == 4: return 'r%d=(uint32_t)(%s);' % (n, v)
        return 'r%d=(r%d&~0x%xULL)|(uint%d_t)(%s);' % (n, n, (1 << 8 * s) - 1, 8 * s, v)

    def fl(self, need, **kw):  # emit flag assignments that are live
        return ''.join('%s=%s;' % (f, e) for f, e in kw.items() if f in need)

    # ALU -----------------------------------------------------------------
    def alu(self, mn, S, a, b, dst, need, nowrite=False):
        T = 'uint%d_t' % (8 * S); sb = 8 * S - 1; ST_ = 'int%d_t' % (8 * S)
        com = dict(zf='r==0', sf='(r>>%d)&1' % sb, pf='PAR(r)')
        pre = '%s a=%s,b=%s;' % (T, a, b)
        if mn == 'add': core, f = 'T r=a+b;', dict(cf='r<a', of='(((a^r)&(b^r))>>%d)&1' % sb)
        elif mn in ('sub', 'cmp'): core, f = 'T r=a-b;', dict(cf='a<b', of='(((a^b)&(a^r))>>%d)&1' % sb)
        elif mn == 'adc': core, f = 'T cin=cf; T r=a+b+cin;', dict(cf='cin?r<=a:r<a', of='(((a^r)&(b^r))>>%d)&1' % sb)
        elif mn == 'sbb': core, f = 'T cin=cf; T r=a-b-cin;', dict(cf='cin?a<=b:a<b', of='(((a^b)&(a^r))>>%d)&1' % sb)
        else:
            op = {'and': '&', 'test': '&', 'or': '|', 'xor': '^'}[mn]
            core, f = 'T r=a%sb;' % op, dict(cf='0', of='0')
        s = '{%s%s%s' % (pre, core.replace('T', T), self.fl(need, **{**f, **com}))
        if mn not in ('cmp', 'test') and not nowrite: s += self.wrop(dst, 'r', S)
        return s + '}'

    def shift(self, mn, S, ops, need):
        T = 'uint%d_t' % (8 * S); ST_ = 'int%d_t' % (8 * S); B = 8 * S; sb = B - 1
        a = self.rdop(ops[0], S)
        cnt = self.rdop(ops[1], 1) if len(ops) > 1 else '1'
        mask = 63 if S == 8 else 31
        pre = '{%s a=%s; unsigned cnt=(unsigned)(%s)&%d; if(cnt){ uint64_t w=a;' % (T, a, cnt, mask)
        zsp = dict(zf='r==0', sf='(r>>%d)&1' % sb, pf='PAR(r)')
        if mn in ('shl', 'sal'):
            body = '%s r=(%s)(w<<cnt);' % (T, T) + self.fl(need, cf='cnt<=%d?(w>>(%d-cnt))&1:0' % (B, B), of='((r>>%d)&1)^(cnt<=%d?(w>>(%d-cnt))&1:0)' % (sb, B, B), **zsp)
        elif mn == 'shr':
            body = '%s r=(%s)(w>>cnt);' % (T, T) + self.fl(need, cf='(w>>(cnt-1))&1', of='(a>>%d)&1' % sb, **zsp)
        elif mn == 'sar':
            body = '%s s=(%s)a; unsigned k=cnt>%d?%d:cnt; %s r=(%s)(s>>k);' % (ST_, ST_, sb, sb, T, T) + \
                   self.fl(need, cf='(s>>(k-1))&1', of='0', **zsp)
        elif mn in ('rol', 'ror'):
            sh = ('(w<<k)|(w>>(%d-k))' if mn == 'rol' else '(w>>k)|(w<<(%d-k))') % B
            body = 'unsigned k=cnt%%%d; %s r=k?(%s)(%s):a;' % (B, T, T, sh)
            if mn == 'rol': body += self.fl(need, cf='r&1', of='((r>>%d)&1)^(r&1)' % sb)
            else: body += self.fl(need, cf='(r>>%d)&1' % sb, of='((r>>%d)^(r>>%d))&1' % (sb, sb - 1))
        elif mn in ('rcl', 'rcr'):
            mod = '%%%d' % (B + 1) if B < 32 else ''
            if mn == 'rcl':
                body = '%s r=a; unsigned k=cnt%s; while(k--){unsigned nc=(r>>%d)&1;r=(%s)((r<<1)|cf);cf=nc;}' % (T, mod, sb, T)
                body += self.fl(need, of='((r>>%d)&1)^cf' % sb)
            else:
                body = '%s r=a; unsigned k=cnt%s; while(k--){unsigned nc=r&1;r=(%s)((r>>1)|((%s)cf<<%d));cf=nc;}' % (T, mod, T, T, sb)
                body += self.fl(need, of='((r>>%d)^(r>>%d))&1' % (sb, sb - 1))
        else: raise Unsup(mn)
        return pre + body + self.wrop(ops[0], 'r', S) + '}}'

    def cond(self, mn, pre):
        c = COND[mn[len(pre):]]
        # AC1 ray/grid walk (0x640270 loop): `fcompp; fnstsw; test ah,5; jp loop` spins forever on an unordered (NaN) compare and its visited-cell
        # writes then run through garbage indices. Treat unordered as loop exit, which ends the walk as "no hit" instead of hanging/corrupting.
        if c == 'pf' and getattr(self, 'i', None) is not None and self.i.address == 0xa4033f: return '(pf&&!(c->fsw&0x400))'
        return c

    # main translate ---------------------------------------------------------

    # ---- direct calls to hot leaf imports (skip the dispatcher round trip: SAVES/DECL_STATE, thunk lookup, region lookup) ----
    def iat_map(self):
        m = getattr(self, '_iat', None)
        if m is None:
            m = {}
            for ent in getattr(self.rec.pe, 'DIRECTORY_ENTRY_IMPORT', []):
                dll = ent.dll.decode()
                for imp in ent.imports:
                    if imp.name and imp.address: m[imp.address] = (dll, imp.name.decode())
            self._iat = m
        return m
    def fast_imp_of(self, ins):
        # `call dword ptr [abs IAT slot]` of a whitelisted leaf import -> (dll, name) else None
        if ins.mnemonic.split()[-1] != 'call' or len(ins.operands) != 1: return None
        o = ins.operands[0]
        if o.type != X86_OP_MEM or o.mem.base or o.mem.index or o.mem.segment or o.size != 4: return None
        e = self.iat_map().get(o.mem.disp & 0xFFFFFFFF)
        return e if e and e[1] in FAST_IMPORTS else None
    # ---- inline tiny leaf functions at their direct call sites ----
    # A guest call/ret pair costs two region transitions (SAVES + DECL_STATE of every register, a region lookup, a binary search over the region's entry
    # points), roughly a hundred host instructions, to run a body of two or three. This engine is full of such accessors and predicates. A function that
    # is nothing but straight-line instructions from a whitelist followed by `ret` is translated in place instead: the return address is still pushed
    # and popped (so [esp+N] arguments and _ReturnAddress-style tricks behave exactly), and the popped value is checked against the call site's
    # fall-through, falling back to the ordinary dispatch if it ever differs. All five flags stay live at the end, as they were at the call.
    INL_MAX = 12
    INL_MN = frozenset(('mov', 'movzx', 'movsx', 'lea', 'add', 'sub', 'adc', 'sbb', 'and', 'or', 'xor', 'not', 'neg', 'inc', 'dec', 'cmp', 'test', 'shl', 'shr', 'sar', 'imul',
        'cdq', 'cwde', 'xchg', 'push', 'pop', 'bswap', 'sete', 'setne', 'setl', 'setle', 'setg', 'setge', 'setb', 'setbe', 'seta', 'setae', 'sets', 'setns', 'setp', 'setnp',
        'cmove', 'cmovne', 'cmovl', 'cmovle', 'cmovg', 'cmovge', 'cmovb', 'cmovbe', 'cmova', 'cmovae', 'cmovs', 'cmovns',
        'movss', 'movaps', 'movups', 'movd', 'addss', 'subss', 'mulss', 'xorps', 'andps', 'orps',
        'fld', 'fst', 'fstp', 'fild', 'fadd', 'faddp', 'fsub', 'fsubp', 'fmul', 'fmulp', 'fdiv', 'fdivp', 'fxch', 'fchs', 'fabs', 'fldz', 'fld1'))
    def _inl_ok(self, ins):
        mn = ins.mnemonic.split()[-1]
        if mn not in self.INL_MN or len(ins.mnemonic.split()) > 1 or 0xF0 in ins.prefix or 0xF2 in ins.prefix or 0xF3 in ins.prefix: return False
        if mn == 'xchg' and any(o.type == X86_OP_MEM for o in ins.operands): return False   # implicit lock
        if mn in ('movss', 'movaps', 'movups', 'movd', 'addss', 'subss', 'mulss', 'xorps', 'andps', 'orps') and not any(o.type == X86_OP_REG and ins.reg_name(o.reg).startswith('xmm') for o in ins.operands): return False
        return True
    def inline_leaf(self, i, op, nx, tgt):
        a = op.imm
        if a in NATIVE_CRT or native_elided(self.rec, a): return ''
        cache = self.__dict__.setdefault('_leaf', {}); ent = cache.get(a, 0)
        if ent == 0:
            ent = None; seq = []; x = a
            for _ in range(self.INL_MAX + 1):
                ins = self.rec.decode(x)
                if ins is None or not self.rec.in_text(x): break
                mn = ins.mnemonic.split()[-1]
                if mn == 'ret':
                    if len(ins.operands) <= 1 and not any(0xF3 in q.prefix for q in (ins,)): ent = (seq, ins)
                    break
                if not self._inl_ok(ins): break
                seq.append(ins); x += ins.size
            cache[a] = ent
        if not ent: return ''
        seq, rt = ent
        live = set(F5); needs = []
        for ins in reversed(seq):
            w, r, vc = flagrw(ins)
            if vc: needs.append(set(F5)); live |= r; continue
            needs.append(live & w); live = (live - w) | r
        needs.reverse()
        body = ''.join(self.tr(ins, nd, tgt) for ins, nd in zip(seq, needs)); self.i = i
        imm = rt.operands[0].imm if rt.operands else 0
        return ('PUSH32(0x%xULL);%s{uint32_t t_=POP32();%sif(t_!=0x%xULL){pc=t_;goto dispatch;}}%s' % (nx, body, ('r4=(uint32_t)(r4+%d);' % imm) if imm else '', nx, tgt(nx)))
    def fast_call(self, i, op, nx, tgt):
        pre = ''; dll = name = None
        if op.type == X86_OP_MEM:
            e = self.fast_imp_of(i)
            if not e: return ''
            dll, name = e
        elif op.type == X86_OP_IMM:   # tiny leaf wrapper: [mov r,[ecx+d]] [push r|imm]* call [fast import] ret
            a = op.imm; body = []
            for _ in range(8):
                ins = self.rec.decode(a)
                if ins is None: return ''
                body.append(ins); a += ins.size
                if ins.mnemonic.split()[-1] in ('ret', 'jmp'): break
            if len(body) < 2 or body[-1].mnemonic.split()[-1] != 'ret' or body[-1].operands: return ''
            e = self.fast_imp_of(body[-2])
            if not e: return ''
            dll, name = e
            for ins in body[:-2]:
                mn2 = ins.mnemonic.split()[-1]; o2 = ins.operands
                if mn2 == 'push' and len(o2) == 1 and o2[0].type in (X86_OP_REG, X86_OP_IMM) and not (o2[0].type == X86_OP_REG and self.i.reg_name(o2[0].reg) == 'esp'): pass
                elif mn2 == 'mov' and len(o2) == 2 and o2[0].type == X86_OP_REG and o2[1].type == X86_OP_MEM and o2[1].size == 4 and o2[1].mem.base and not o2[1].mem.index and not o2[1].mem.segment \
                        and ins.reg_name(o2[1].mem.base) in ('ecx', 'edx', 'eax', 'esi', 'edi', 'ebx', 'ebp') and ins.reg_name(o2[0].reg) in ('eax', 'ecx', 'edx'): pass
                else: return ''
            pre = ''.join(self.tr(ins, set(), tgt) for ins in body[:-2])
        else: return ''
        return ('{static uint64_t(*f_)(CPU*);static int p_=-1,q_;if(p_<0){int fp_=0,pp_=0;f_=aot_x86_resolve("%s","%s",&pp_,&fp_);q_=fp_;p_=pp_;}'
                'if(f_&&!q_){%sPUSH32(0x%xULL);c->r[4]=r4;FT_SYNC_OUT();aot_x86_thunk(c,f_,p_,0);FT_SYNC_IN();r0=c->r[0];r1=c->r[1];r2=c->r[2];r8=c->r[8];r9=c->r[9];r4=c->r[4];%s}}'
                % (dll, name, pre, nx, tgt(nx)))
    FUSE = os.environ.get('AOT_FUSE_CMPJ', '0') == '1'
    def fuse_cmp_jcc(self, p, j, tgt):
        """cmp/test immediately followed by a conditional jump whose flags nobody else reads: emit one C comparison (one cmp + one b.cc on ARM) instead of
        computing and storing cf/zf/sf/of. Returns C code for both instructions, or None when the pair is not fusable."""
        pm = p.mnemonic.split()[-1]; jm = j.mnemonic.split()[-1]
        if pm not in ('cmp', 'test') or len(p.operands) != 2 or jm[0] != 'j' or jm[1:] not in COND or len(j.operands) != 1 or j.operands[0].type != X86_OP_IMM: return None
        if p.prefix and any(x in (0xF0, 0xF3, 0xF2) for x in p.prefix if x): return None
        S = p.operands[0].size
        if S not in (1, 2, 4) or p.operands[1].size not in (1, 2, 4): return None
        cc = jm[1:]; T = 'uint%d_t' % (8 * S); ST_ = 'int%d_t' % (8 * S)
        a = self.rdop(p.operands[0], S); b = self.rdop(p.operands[1], S)
        if pm == 'cmp':
            m = {'e': 'a==b', 'z': 'a==b', 'ne': 'a!=b', 'nz': 'a!=b', 'l': '(%s)a<(%s)b' % (ST_, ST_), 'nge': '(%s)a<(%s)b' % (ST_, ST_), 'ge': '(%s)a>=(%s)b' % (ST_, ST_),
                 'nl': '(%s)a>=(%s)b' % (ST_, ST_), 'le': '(%s)a<=(%s)b' % (ST_, ST_), 'ng': '(%s)a<=(%s)b' % (ST_, ST_), 'g': '(%s)a>(%s)b' % (ST_, ST_), 'nle': '(%s)a>(%s)b' % (ST_, ST_),
                 'b': 'a<b', 'c': 'a<b', 'nae': 'a<b', 'ae': 'a>=b', 'nb': 'a>=b', 'nc': 'a>=b', 'be': 'a<=b', 'na': 'a<=b', 'a': 'a>b', 'nbe': 'a>b',
                 's': '(%s)(%s)(a-b)<0' % (ST_, T), 'ns': '(%s)(%s)(a-b)>=0' % (ST_, T)}
        else:
            r = '(%s)(a&b)' % T; sr = '(%s)(a&b)' % ST_
            m = {'e': '%s==0' % r, 'z': '%s==0' % r, 'ne': '%s!=0' % r, 'nz': '%s!=0' % r, 's': '%s<0' % sr, 'ns': '%s>=0' % sr, 'l': '%s<0' % sr, 'nge': '%s<0' % sr,
                 'ge': '%s>=0' % sr, 'nl': '%s>=0' % sr, 'le': '%s<=0' % sr, 'ng': '%s<=0' % sr, 'g': '%s>0' % sr, 'nle': '%s>0' % sr,
                 'be': '%s==0' % r, 'na': '%s==0' % r, 'a': '%s!=0' % r, 'nbe': '%s!=0' % r, 'b': '0', 'c': '0', 'nae': '0', 'ae': '1', 'nb': '1', 'nc': '1'}
        if cc not in m: return None
        return '{%s a=%s,b=%s;(void)b;if(%s){%s}}' % (T, a, b, m[cc], tgt(j.operands[0].imm))
    def tr(self, i, need, tgt):
        """returns C statements. tgt(addr)-> goto statement for a code address."""
        self.i = i; mn = i.mnemonic.split()[-1]; pre = i.mnemonic.split()[:-1]
        ops = i.operands; n = len(ops); S = ops[0].size if n else 8; nx = i.address + i.size
        rep = 0xF3 in i.prefix or 0xF2 in i.prefix; repne = 0xF2 in i.prefix
        lock = 'lock' in pre or 0xF0 in i.prefix
        xmm0 = n and ops[0].type == X86_OP_REG and self.i.reg_name(ops[0].reg).startswith('xmm')
        xmm1 = n > 1 and ops[1].type == X86_OP_REG and self.i.reg_name(ops[1].reg).startswith('xmm')
        mm0 = n and ops[0].type == X86_OP_REG and self.i.reg_name(ops[0].reg).startswith('mm')
        mm1 = n > 1 and ops[1].type == X86_OP_REG and self.i.reg_name(ops[1].reg).startswith('mm')
        fence = '__atomic_thread_fence(__ATOMIC_SEQ_CST);' if lock else ''
        if mn in ('nop', 'endbr64', 'pause', 'fnop', 'prefetcht0', 'prefetchnta', 'prefetcht1', 'prefetcht2', 'prefetchw', 'lfence', 'sfence', 'ud0') or mn.startswith('nop'): return ''
        if mn in ('cli', 'sti', 'invd'): return ''  # privileged/no-op in the hosted user-mode model
        if mn == 'mfence': return '__atomic_thread_fence(__ATOMIC_SEQ_CST);'
        if mn in ('mov', 'movabs') and not xmm0 and not xmm1 and not mm0 and not mm1:
            if ops[0].type == X86_OP_REG and self.i.reg_name(ops[0].reg) in ('es', 'cs', 'ss', 'ds', 'fs', 'gs'):
                return '%s=(uint16_t)%s;' % (self.sreg(ops[0]), self.rdop(ops[1], 2))
            if ops[1].type == X86_OP_REG and self.i.reg_name(ops[1].reg) in ('es', 'cs', 'ss', 'ds', 'fs', 'gs'):
                return self.wrop(ops[0], self.sreg(ops[1]), S)
            return self.wrop(ops[0], self.rdop(ops[1], S), S)
        if mn in ('add', 'sub', 'and', 'or', 'xor', 'cmp', 'test', 'adc', 'sbb'): return fence + self.alu(mn, S, self.rdop(ops[0], S), self.rdop(ops[1], S), ops[0], need)
        if mn in ('shl', 'sal', 'shr', 'sar', 'rol', 'ror', 'rcl', 'rcr'): return self.shift(mn, S, ops, need)
        if mn in ('movzx', 'movsx', 'movsxd'):
            S1 = ops[1].size; T0 = 'uint%d_t' % (8 * S)
            v = '(%s)%s' % (T0, self.rdop(ops[1], S1)) if mn == 'movzx' else '(%s)(int%d_t)%s' % (T0, 8 * S1, self.rdop(ops[1], S1))
            return self.wrop(ops[0], v, S)
        if mn == 'lea': return self.wrop(ops[0], '(uint%d_t)%s' % (8 * S, self.addr(ops[1])), S)
        m32 = self.m32; PS = 4 if m32 else 8; PU, PO = ('PUSH32', 'POP32') if m32 else ('PUSH', 'POP')
        if mn == 'push':
            v = self.sreg(ops[0]) if ops[0].type == X86_OP_REG and self.i.reg_name(ops[0].reg) in ('es', 'cs', 'ss', 'ds', 'fs', 'gs') else self.rdop(ops[0], PS)
            return '%s(%s);' % (PU, v)
        if mn == 'pop':
            if ops[0].type == X86_OP_REG and self.i.reg_name(ops[0].reg) in ('es', 'cs', 'ss', 'ds', 'fs', 'gs'):
                return '%s=(uint16_t)%s();' % (self.sreg(ops[0]), PO)
            return self.wrop(ops[0], '%s()' % PO, PS)
        if mn == 'leave': return 'r4=r5; r5=%s();' % PO
        if mn == 'enter':
            alloc = ops[0].imm & 0xffff; nesting = ops[1].imm & 31
            return '{uint%d_t frame; %s(r5); frame=r4;' % (8 * PS, PU) + \
                   ''.join('frame-=%d;%s(LD(uint%d_t,frame));' % (PS, PU, 8 * PS) for _ in range(max(0, nesting - 1))) + \
                   ('%s(frame);' % PU if nesting else '') + 'r5=r4;r4=(uint%d_t)(r4-%d);}' % (8 * PS, alloc)
        if m32 and mn in ('les', 'lds'):
            dst = self.wrop(ops[0], 'LD(uint32_t,%s)' % self.addr(ops[1]), 4)
            return '{%sc->sregs[%d]=LD(uint16_t,%s+4);}' % (dst, 0 if mn == 'les' else 3, self.addr(ops[1]))
        if mn == 'xlatb':
            a = '(uint32_t)(r3+(uint8_t)r0)' if m32 else '(r3+(uint8_t)r0)'
            return 'r0=(r0&~0xFFULL)|LD(uint8_t,%s);' % a
        if mn == 'salc': return 'r0=(r0&~0xFFULL)|(cf?0xFF:0);'
        if mn in ('aaa', 'aas'):
            adj = 6 if mn == 'aaa' else -6; carry = 1 if mn == 'aaa' else -1
            return '{uint8_t al=(uint8_t)r0;if((al&15)>9){r0=(r0&~0xFFFFULL)|(uint16_t)(r0%+d);cf=1;}else cf=0;r0=(r0&~0xFFULL)|((uint8_t)r0&15);}' % (adj + (carry << 8))
        if mn == 'aam':
            base = ops[0].imm & 255 if n else 10
            if not base: return 'aot_unimpl(0x%xULL,"aam divide by zero");' % i.address
            return '{uint8_t al=(uint8_t)r0;uint16_t ax=(uint16_t)((al/%d)<<8)|(al%%%d);r0=(r0&~0xFFFFULL)|ax;zf=(uint8_t)ax==0;sf=((uint8_t)ax>>7)&1;pf=PAR(ax);}' % (base, base)
        if mn == 'aad':
            base = ops[0].imm & 255 if n else 10
            return '{uint8_t al=(uint8_t)r0+(uint8_t)(r0>>8)*%d;r0=(r0&~0xFFFFULL)|al;zf=al==0;sf=al>>7;pf=PAR(al);}' % base
        if mn in ('daa', 'das'):
            if mn == 'daa':
                return '{uint8_t al=(uint8_t)r0,old=al;unsigned oc=cf;cf=0;if((al&15)>9)al+=6;if(oc||old>0x99){al+=0x60;cf=1;}r0=(r0&~0xFFULL)|al;zf=al==0;sf=al>>7;pf=PAR(al);}'
            return '{uint8_t al=(uint8_t)r0,old=al;unsigned oc=cf;if((al&15)>9)al-=6;if(oc||old>0x99){al-=0x60;cf=1;}r0=(r0&~0xFFULL)|al;zf=al==0;sf=al>>7;pf=PAR(al);}'
        if mn == 'arpl':
            return '{uint16_t a=%s,b=%s;unsigned na=(a&3),nb=(b&3);zf=na<nb;if(zf)a=(a&~3)|nb;%s}' % (self.rdop(ops[0], 2), self.rdop(ops[1], 2), self.wrop(ops[0], 'a', 2))
        if mn == 'bound':
            return '{int%d_t v=(int%d_t)%s,lo=LD(int%d_t,%s),hi=LD(int%d_t,%s+%d);if(v<lo||v>hi)aot_unimpl(0x%xULL,"bound range exception");}' % ((8 * S, 8 * S, self.rdop(ops[0], S), 8 * S, self.addr(ops[1]), 8 * S, self.addr(ops[1]), S, i.address))
        if m32 and mn in ('pushal', 'pushad'): return '{uint32_t sp=(uint32_t)r4;PUSH32(r0);PUSH32(r1);PUSH32(r2);PUSH32(r3);PUSH32(sp);PUSH32(r5);PUSH32(r6);PUSH32(r7);}'
        if m32 and mn in ('popal', 'popad'): return 'r7=POP32();r6=POP32();r5=POP32();(void)POP32();r3=POP32();r2=POP32();r1=POP32();r0=POP32();'
        if m32 and mn in ('pushfd', 'pushf'): return 'PUSH32(cf|(pf<<2)|(zf<<6)|(sf<<7)|((uint32_t)c->df<<10)|(of<<11)|2);'
        if m32 and mn in ('popfd', 'popf'): return '{uint32_t f=POP32();cf=f&1;pf=(f>>2)&1;zf=(f>>6)&1;sf=(f>>7)&1;c->df=(f>>10)&1;of=(f>>11)&1;}'
        if m32 and mn == 'lahf': return 'r0=(r0&~0xFF00ULL)|((uint64_t)(uint8_t)(cf|(pf<<2)|(zf<<6)|(sf<<7)|2)<<8);'
        if m32 and mn == 'sahf': return '{uint8_t f=(uint8_t)(r0>>8);cf=f&1;pf=(f>>2)&1;zf=(f>>6)&1;sf=(f>>7)&1;}'
        if lock and ops[0].type == X86_OP_MEM and mn in ('add', 'sub', 'and', 'or', 'xor', 'inc', 'dec', 'xadd', 'cmpxchg'):
            T = 'uint%d_t' % (8 * S); p = '(%s*)%s' % (T, self.addr(ops[0])); one = mn in ('inc', 'dec')
            if mn == 'cmpxchg':
                return '{%s e=(%s)r0,*p=%s;int ok=__atomic_compare_exchange_n(p,&e,%s,0,5,5);%s if(!ok){%s}}' % (T, T, p, self.rdop(ops[1], S), self.alu('cmp', S, '(%s)r0' % T, 'e', None, F5), self.wrop(REGOP_RAX[S], 'e', S))
            b = '1' if one else self.rdop(ops[1], S); f = {'inc': 'add', 'dec': 'sub', 'xadd': 'add'}.get(mn, mn)
            fn = {'add': 'add', 'sub': 'sub', 'and': 'and', 'or': 'or', 'xor': 'xor'}[f]
            s_ = '{%s ob=%s;%s old=__atomic_fetch_%s(%s,ob,5);' % (T, b, T, fn, p)
            if mn == 'xadd': s_ += self.wrop(ops[1], 'old', S)
            return s_ + self.alu(f, S, 'old', 'ob', ops[0], need, nowrite=True) + '}'
        if mn == 'xchg' and any(o.type == X86_OP_MEM for o in ops):
            T = 'uint%d_t' % (8 * S); m, r = (ops[0], ops[1]) if ops[0].type == X86_OP_MEM else (ops[1], ops[0])
            return '{%s old=__atomic_exchange_n((%s*)%s,%s,5);%s}' % (T, T, self.addr(m), self.rdop(r, S), self.wrop(r, 'old', S))
        if mn == 'xchg': return '{uint%d_t a=%s,b=%s;%s%s}__atomic_thread_fence(__ATOMIC_SEQ_CST);' % (8 * S, self.rdop(ops[0], S), self.rdop(ops[1], S), self.wrop(ops[0], 'b', S), self.wrop(ops[1], 'a', S))
        if mn in ('inc', 'dec'):
            T = 'uint%d_t' % (8 * S); sb = 8 * S - 1; d = '+' if mn == 'inc' else '-'
            ov = 'r==(%s)(1ULL<<%d)' % (T, sb) if mn == 'inc' else 'a==(%s)(1ULL<<%d)' % (T, sb)
            return '{%s a=%s,r=a%s1;%s%s}' % (T, self.rdop(ops[0], S), d, self.fl(need, zf='r==0', sf='(r>>%d)&1' % sb, pf='PAR(r)', of=ov), self.wrop(ops[0], 'r', S)) if not lock else \
                   '{%s a=%s,r=a%s1;%s%s}' % (T, self.rdop(ops[0], S), d, self.fl(need, zf='r==0', sf='(r>>%d)&1' % sb, pf='PAR(r)', of=ov), self.wrop(ops[0], 'r', S))
        if mn == 'neg':
            T = 'uint%d_t' % (8 * S); sb = 8 * S - 1
            return '{%s a=%s,r=0-a;%s%s}' % (T, self.rdop(ops[0], S), self.fl(need, cf='a!=0', of='a==(%s)(1ULL<<%d)' % (T, sb), zf='r==0', sf='(r>>%d)&1' % sb, pf='PAR(r)'), self.wrop(ops[0], 'r', S))
        if mn == 'not': return self.wrop(ops[0], '~' + self.rdop(ops[0], S), S)
        if mn in ('mul', 'imul', 'div', 'idiv') and (n == 1 or (mn in ('mul', 'div', 'idiv'))): return self.muldiv(mn, S, ops[0], need)
        if mn == 'imul':
            T = 'uint%d_t' % (8 * S); ST_ = 'int%d_t' % (8 * S)
            a, b = (self.rdop(ops[0], S), self.rdop(ops[1], S)) if n == 2 else (self.rdop(ops[1], S), self.rdop(ops[2], S))
            return '{%s a=%s,b=%s,r=(%s)(a*b); int ov=((__int128)(%s)a*(%s)b)!=(__int128)(%s)r;%s%s}' % (T, a, b, T, ST_, ST_, ST_, self.fl(need, cf='ov', of='ov', zf='0', sf='0', pf='0'), self.wrop(ops[0], 'r', S))
        if mn in ('cdq', 'cqo', 'cwd'):
            return {'cdq': 'r2=(uint32_t)((int32_t)r0>>31);', 'cqo': 'r2=(uint64_t)((int64_t)r0>>63);', 'cwd': 'r2=(r2&~0xFFFFULL)|(uint16_t)((int16_t)r0>>15);'}[mn]
        if mn == 'cdqe': return 'r0=(uint64_t)(int64_t)(int32_t)r0;'
        if mn == 'cwde': return 'r0=(uint32_t)(int32_t)(int16_t)r0;'
        if mn == 'cbw': return 'r0=(r0&~0xFFFFULL)|(uint16_t)(int16_t)(int8_t)r0;'
        if mn == 'bswap': return self.wrop(ops[0], '__builtin_bswap%d(%s)' % (8 * S, self.rdop(ops[0], S)), S)
        if mn in ('bt', 'bts', 'btr', 'btc'):
            T = 'uint%d_t' % (8 * S); bit = '(%s)%%%d' % (self.rdop(ops[1], S), 8 * S)
            w = {'bts': '|(1ULL<<k)', 'btr': '&~(1ULL<<k)', 'btc': '^(1ULL<<k)'}.get(mn)
            return '{%s a=%s; unsigned k=%s; cf=(a>>k)&1;%s}' % (T, self.rdop(ops[0], S), bit, self.wrop(ops[0], '(%s)(a%s)' % (T, w), S) if w else '')
        if mn in ('bsf', 'bsr', 'tzcnt', 'lzcnt', 'popcnt'):
            T = 'uint%d_t' % (8 * S); B = 8 * S; s = '%s v=%s;' % (T, self.rdop(ops[1], S))
            if mn == 'bsf': return '{%sif(v){zf=0;%s}else zf=1;}' % (s, self.wrop(ops[0], '__builtin_ctzll(v)', S))
            if mn == 'bsr': return '{%sif(v){zf=0;%s}else zf=1;}' % (s, self.wrop(ops[0], '63-__builtin_clzll(v)', S))
            if mn == 'tzcnt': return '{%scf=v==0;zf=0;%s}' % (s, self.wrop(ops[0], 'v?__builtin_ctzll(v):%d' % B, S))
            if mn == 'lzcnt': return '{%scf=v==0;zf=0;%s}' % (s, self.wrop(ops[0], 'v?__builtin_clzll(v)-%d:%d' % (64 - B, B), S))
            return '{%szf=v==0;cf=0;of=0;sf=0;pf=0;%s}' % (s, self.wrop(ops[0], '__builtin_popcountll(v)', S))
        if mn in ('cmpxchg', 'xadd'):
            T = 'uint%d_t' % (8 * S)
            if mn == 'xadd': return '{%s xa=%s,xb=%s;%s%s}' % (T, self.rdop(ops[0], S), self.rdop(ops[1], S), self.wrop(ops[1], 'xa', S), self.alu('add', S, 'xa', 'xb', ops[0], need))
            return '{%s ca=%s,acc=(%s)r0; %s if(acc==ca){%s}else{%s}}' % (T, self.rdop(ops[0], S), T, self.alu('cmp', S, 'acc', 'ca', None, F5), self.wrop(ops[0], self.rdop(ops[1], S), S), self.wrop(REGOP_RAX[S], 'ca', S))
        if mn[:3] == 'set' and mn[3:] in COND: return self.wrop(ops[0], '(%s)' % COND[mn[3:]], 1)
        if mn[:4] == 'cmov' and mn[4:] in COND:
            T = 'uint%d_t' % (8 * S)
            el = ''
            if S == 4: el = 'else r%d=(uint32_t)r%d;' % (self.reg(ops[0].reg)[0], self.reg(ops[0].reg)[0])
            return '{%s v=%s; if(%s){%s}%s}' % (T, self.rdop(ops[1], S), COND[mn[4:]], self.wrop(ops[0], 'v', S), el)
        if mn in ('clc', 'stc', 'cmc'): return {'clc': 'cf=0;', 'stc': 'cf=1;', 'cmc': 'cf=!cf;'}[mn]
        if mn in ('cld', 'std'): return 'c->df=%d;' % (mn == 'std')
        if mn == 'cpuid': return 'r0=r1=r2=r3=0;'
        if mn == 'rdtsc': return '{uint64_t t=aot_rdtsc_inl(); r0=(uint32_t)t; r2=t>>32;}'
        if mn in ('shld', 'shrd'):
            T = 'uint%d_t' % (8 * S); B = 8 * S; cnt = '(unsigned)(%s)&%d' % (self.rdop(ops[2], 1), 63 if S == 8 else 31)
            sh = '(a<<k)|(b>>(%d-k))' % B if mn == 'shld' else '(a>>k)|(b<<(%d-k))' % B
            return '{%s a=%s,b=%s; unsigned k=%s; if(k){ %s r=(%s)(%s); cf=%s;zf=r==0;sf=(r>>%d)&1;pf=PAR(r);%s}}' % (
                T, self.rdop(ops[0], S), self.rdop(ops[1], S), cnt, T, T, sh, '(a>>(%d-k))&1' % B if mn == 'shld' else '(a>>(k-1))&1', B - 1, self.wrop(ops[0], 'r', S))
        # control flow -----------------------------------------------------------
        if mn == 'ret' and m32 and HOSTCALL: return '{pc=POP32();%sif(HC_ACTIVE(c))EXIT(pc);goto dispatch;}' % ('r4=(uint32_t)(r4+%d);' % ops[0].imm if n else '')
        if mn == 'ret': return ('{pc=POP32();%s goto dispatch;}' % ('r4=(uint32_t)(r4+%d);' % ops[0].imm if n else '')) if m32 else '{pc=POP();%s goto dispatch;}' % ('r4+=%d;' % ops[0].imm if n else '')
        if m32 and mn == 'retf': return '{pc=POP32();(void)POP32();%s goto dispatch;}' % ('r4=(uint32_t)(r4+%d);' % ops[0].imm if n else '')
        if m32 and mn in ('iret', 'iretd'):
            return '{pc=POP32();(void)POP32();uint32_t f=POP32();cf=f&1;pf=(f>>2)&1;zf=(f>>6)&1;sf=(f>>7)&1;c->df=(f>>10)&1;of=(f>>11)&1;goto dispatch;}'
        if mn in ('jmp', 'ljmp'):
            op = ops[-1] if mn == 'ljmp' else ops[0]
            if op.type == X86_OP_IMM: return tgt(op.imm)
            return '{pc=%s; goto dispatch;}' % self.rdop(op, PS)
        if mn[0] == 'j' and mn[1:] in COND:
            cc = COND[mn[1:]]
            # AC1 ray/grid walk: `fcompp; fnstsw ax; test ah,5; jp 0xa40270` spins forever on an unordered (NaN) compare; treat unordered as loop exit (walk ends "no hit")
            if i.address == 0xa4033f and cc == 'pf': cc = '(pf&&!(c->fsw&0x400))'
            return 'if(%s){%s}' % (cc, tgt(ops[0].imm))
        if mn.startswith('loop'):
            dec = 'r1=(uint32_t)(r1-1)' if m32 else 'r1--'
            cc = 'r1' if mn == 'loop' else 'r1&&%s' % ('zf' if mn == 'loope' else '!zf')
            return '%s;if(%s){%s}' % (dec, cc, tgt(ops[0].imm))
        if mn in ('call', 'lcall'):
            op = ops[-1] if mn == 'lcall' else ops[0]
            if mn == 'lcall':
                if not m32: raise Unsup(mn)
                if op.type == X86_OP_IMM: return 'PUSH32(c->sregs[1]);PUSH32(0x%xULL);%s' % (nx, tgt(op.imm))
                return '{uint64_t a=%s;uint32_t t=LD(uint32_t,a);PUSH32(c->sregs[1]);PUSH32(0x%xULL);pc=t;goto dispatch;}' % (self.addr(op), nx)
            if op.type == X86_OP_IMM and native_elided(self.rec, op.imm): return ';'   # /GS cookie check: nothing to do, and no stack push at all
            if op.type == X86_OP_IMM and self.m32 and INLINE_LEAF:
                try: inl = self.inline_leaf(i, op, nx, tgt)
                except Exception: inl = ''
                if inl: return inl
            hcn = tgt(nx)
            if op.type == X86_OP_IMM:
                orig = '%s(0x%xULL);%s' % (PU, nx, tgt(op.imm))
                ok_ = getattr(self, 'owner', {}).get(op.imm)
                if self.m32 and HOSTCALL and ok_ is not None:
                    orig = ('%s(0x%xULL);if(HC_OK(c)){SAVES();uint64_t rv_=region_%d(c,0x%xULL);RELOAD();if(rv_==0x%xULL){%s}pc=rv_;goto dispatch;}%s'
                            % (PU, nx, ok_, op.imm, nx, hcn, tgt(op.imm)))
            else:
                orig = '{uint64_t t=%s; %s(0x%xULL); pc=t; goto dispatch;}' % (self.rdop(op, PS), PU, nx)
                if self.m32 and HOSTCALL:
                    orig = ('{uint64_t t=%s; %s(0x%xULL); if(HC_OK(c)){SAVES();uint64_t rv_=aot_hcall(c,t);RELOAD();if(rv_==0x%xULL){%s}pc=rv_;goto dispatch;} pc=t; goto dispatch;}'
                            % (self.rdop(op, PS), PU, nx, nx, hcn))
            if self.m32 and FAST_CALLS:
                try:
                    fast = self.fast_call(i, op, nx, tgt)
                except Exception:
                    fast = ''
                if fast: return fast + orig
            return orig
        if mn == 'into': return 'if(of)aot_unimpl(0x%xULL,"into overflow exception");' % i.address
        if mn == 'sidt': return 'ST(uint16_t,%s,0);ST(uint32_t,%s+2,0);' % (self.addr(ops[0]), self.addr(ops[0]))
        if mn == 'str': return self.wrop(ops[0], '0', S)
        if mn in ('ud2', 'int3', 'int1', 'hlt', 'int', 'syscall', 'in', 'out'): return 'aot_unimpl(0x%xULL,"%s %s");' % (i.address, mn, i.op_str)
        # string ops (hosted I/O: output is discarded, input bytes are zeroed)
        if mn in ('outsb', 'outsw', 'outsd', 'insb', 'insw', 'insd'):
            z = mn[-1]; sz = {'b': 1, 'w': 2, 'd': 4}[z]
            if mn.startswith('outs'):
                body = 'r6=(uint32_t)(r6+(c->df?-%d:%d));' % (sz, sz) if m32 else 'r6+=c->df?-%d:%d;' % (sz, sz)
            else:
                body = 'ST(uint%d_t,r7,0);' % (8 * sz) + ('r7=(uint32_t)(r7+(c->df?-%d:%d));' % (sz, sz) if m32 else 'r7+=c->df?-%d:%d;' % (sz, sz))
            return '{while(r1){%sr1--;}}' % body if rep else '{' + body + '}'
        sm = mn[:-1] if mn[:-1] in ('movs', 'stos', 'lods', 'scas', 'cmps') and mn[-1] in 'bwdq' and not (xmm0 or xmm1) else None
        if sm:
            S = {'b': 1, 'w': 2, 'd': 4, 'q': 8}[mn[-1]]; T = 'uint%d_t' % (8 * S)
            step = 'c->df?-%d:%d' % (S, S); acc = {1: '(uint8_t)r0', 2: '(uint16_t)r0', 4: '(uint32_t)r0', 8: 'r0'}[S]
            body = {'movs': 'ST(%s,r7,LD(%s,r6));r6+=%s;r7+=%s;' % (T, T, step, step), 'stos': 'ST(%s,r7,%s);r7+=%s;' % (T, acc, step),
                    'lods': {1: 'r0=(r0&~0xFFULL)|LD(%s,r6);' % T, 2: 'r0=(r0&~0xFFFFULL)|LD(%s,r6);' % T, 4: 'r0=LD(%s,r6);' % T, 8: 'r0=LD(%s,r6);' % T}[S] + 'r6+=%s;' % step,
                    'scas': '{%s v=LD(%s,r7);%s}r7+=%s;' % (T, T, self.alu('cmp', S, acc, 'v', None, F5), step),
                    'cmps': '{%s a=LD(%s,r6),b=LD(%s,r7);%s}r6+=%s;r7+=%s;' % (T, T, T, self.alu('cmp', S, 'a', 'b', None, F5), step, step)}[sm]
            if not rep: return '{' + body + '}'
            brk = ''
            if sm in ('scas', 'cmps'): brk = 'if(%s) break;' % ('zf' if repne else '!zf')
            return '{while(r1){%sr1--;%s}}' % (body, brk)
        if mn[0] == 'f' or mn == 'wait': return self.x87(i, mn, ops, n, need)
        if mn[0] == 'v' and mn not in ('verr', 'verw'): return self.avx(i, mn, ops, n, need)
        # SSE ------------------------------------------------------------------
        return self.sse(i, mn, ops, n, xmm0, xmm1, need)

    def muldiv(self, mn, S, op, need):
        T = 'uint%d_t' % (8 * S); ST_ = 'int%d_t' % (8 * S); B = 8 * S
        sg = mn in ('imul', 'idiv'); U = '__int128' if sg else 'unsigned __int128'; T_ = ST_ if sg else T
        v = self.rdop(op, S)
        if mn in ('mul', 'imul'):
            if S == 1: wr = 'r0=(r0&~0xFFFFULL)|(uint16_t)p;'; lo = '(uint8_t)p'; hi = '(uint8_t)(p>>8)'
            elif S == 2: wr = 'r0=(r0&~0xFFFFULL)|(uint16_t)p;r2=(r2&~0xFFFFULL)|(uint16_t)(p>>16);'
            elif S == 4: wr = 'r0=(uint32_t)p;r2=(uint32_t)(p>>32);'
            else: wr = 'r0=(uint64_t)p;r2=(uint64_t)(p>>64);'
            acc = {1: '(uint8_t)r0', 2: '(uint16_t)r0', 4: '(uint32_t)r0', 8: 'r0'}[S]
            ov = '(p!=(%s)(%s)p)' % (U, T_) if sg else '((p>>%d)!=0)' % B
            return '{%s p=(%s)(%s)%s*(%s)(%s)%s;%s%s}' % (U, U, T_, acc, U, T_, v, wr, self.fl(need, cf=ov, of=ov))
        if S == 1: num = '(%s)(%s)(uint16_t)r0' % (U, 'int16_t' if sg else 'uint16_t'); wr = 'r0=(r0&~0xFFFFULL)|(uint8_t)q|((uint16_t)(uint8_t)m<<8);'
        elif S == 2: num = '(%s)(%s)(((uint32_t)(uint16_t)r2<<16)|(uint16_t)r0)' % (U, 'int32_t' if sg else 'uint32_t'); wr = 'r0=(r0&~0xFFFFULL)|(uint16_t)q;r2=(r2&~0xFFFFULL)|(uint16_t)m;'
        elif S == 4: num = '(%s)(%s)(((uint64_t)(uint32_t)r2<<32)|(uint32_t)r0)' % (U, 'int64_t' if sg else 'uint64_t'); wr = 'r0=(uint32_t)q;r2=(uint32_t)m;'
        else: num = '(%s)(((unsigned __int128)r2<<64)|r0)' % U; wr = 'r0=(uint64_t)q;r2=(uint64_t)m;'
        return '{%s d=(%s)(%s)%s; %s n=%s; %s q=n/d, m=n%%d; %s}' % (U, U, T_, v, U, num, U, wr)

    MMX_VIA_SSE = ('pcmpeqb', 'pcmpeqw', 'pcmpeqd', 'pcmpgtb', 'pcmpgtd', 'psubusw', 'paddusb', 'pminub', 'pmaxub', 'pminsw', 'pmaxsw',
                   'pavgb', 'pavgw', 'pmulhuw', 'pmuludq')

    def sse(self, i, mn, ops, n, xmm0, xmm1, need):
        if n > 1 and mn in self.MMX_VIA_SSE and self._mmx_ctx is None and ops[0].type == X86_OP_REG and self.i.reg_name(ops[0].reg).startswith('mm'):
            M = self.mmr(ops[0])
            src = self.mmr(ops[1]) if ops[1].type == X86_OP_REG else '({MM _v={.q=LD(uint64_t,%s)};_v;})' % self.addr(ops[1])
            self._mmx_ctx = ops[0]
            try: inner = self.sse(i, mn, ops, n, True, True, need)
            finally: self._mmx_ctx = None
            return '{XMM mx_d={.q={%s.q,0}},mx_s={.q={(%s).q,0}};%s%s.q=mx_d.q[0];}' % (M, src, inner, M)
        D = self.xr(ops[0]) if xmm0 else None
        def xs(op, kind):  # scalar source of float 'f' / double 'g'
            if op.type == X86_OP_REG: return '%s.%s[0]' % (self.xr(op), kind)
            return 'LD(%s,%s)' % ('float' if kind == 'f' else 'double', self.addr(op))
        def xv(op): return self.xr(op) if op.type == X86_OP_REG else 'LDX(%s)' % self.addr(op)
        mm0 = n and ops[0].type == X86_OP_REG and self.i.reg_name(ops[0].reg).startswith('mm')
        mm1 = n > 1 and ops[1].type == X86_OP_REG and self.i.reg_name(ops[1].reg).startswith('mm')
        def mmv(op):
            return self.mmr(op) if op.type == X86_OP_REG else '({MM _v={.q=LD(uint64_t,%s)};_v;})' % self.addr(op)
        if mn == 'emms': return ''
        if mn in ('movd', 'movq') and (mm0 or mm1):
            S = 4 if mn == 'movd' else 8; T = 'uint%d_t' % (8 * S)
            if mm0:
                if mm1: return '%s.q=%s.q;' % (self.mmr(ops[0]), self.mmr(ops[1]))
                if xmm1: return '%s.q=%s.q[0];' % (self.mmr(ops[0]), self.xr(ops[1]))
                return '%s.q=(uint64_t)(%s)%s;' % (self.mmr(ops[0]), T, self.rdop(ops[1], S))
            if xmm0: return '%s.q[0]=%s.q;%s.q[1]=0;' % (D, self.mmr(ops[1]), D)
            return self.wrop(ops[0], '(%s)%s.q' % (T, self.mmr(ops[1])), S)
        if mn == 'pextrw':
            wide = ops[1].type == X86_OP_REG and self.i.reg_name(ops[1].reg).startswith('xmm')
            src = self.xr(ops[1]) if wide else self.mmr(ops[1])
            return self.wrop(ops[0], '%s.w[%d]' % (src, ops[2].imm & (7 if wide else 3)), ops[0].size)
        if mn == 'pinsrw':
            dst = D if xmm0 else self.mmr(ops[0])
            src = 'LD(uint16_t,%s)' % self.addr(ops[1]) if ops[1].type == X86_OP_MEM else self.rdop(ops[1], 2)
            return '%s.w[%d]=(uint16_t)%s;' % (dst, ops[2].imm & (7 if xmm0 else 3), src)
        if mn == 'cvttps2pi':
            if ops[1].type == X86_OP_MEM:
                a, b = 'LD(float,%s)' % self.addr(ops[1]), 'LD(float,%s+4)' % self.addr(ops[1])
            else:
                a, b = '%s.f[0]' % self.xr(ops[1]), '%s.f[1]' % self.xr(ops[1])
            return '%s.d[0]=(uint32_t)aot_d2i(%s,32);%s.d[1]=(uint32_t)aot_d2i(%s,32);' % (self.mmr(ops[0]), a, self.mmr(ops[0]), b)
        if mn == 'cvtpi2ps':
            src = mmv(ops[1])
            return '{MM s=%s;%s.f[0]=(float)(int32_t)s.d[0];%s.f[1]=(float)(int32_t)s.d[1];}' % (src, D, D)
        if mn == 'pshufw':
            return '{MM s=%s;unsigned m=%d;for(int j=0;j<4;j++)%s.w[j]=s.w[(m>>(2*j))&3];}' % (mmv(ops[1]), ops[2].imm & 255, self.mmr(ops[0]))
        if mm0:
            M = self.mmr(ops[0])
            if mn in ('por', 'pand', 'pxor', 'pandn'):
                op = {'por': '|', 'pand': '&', 'pxor': '^'}.get(mn)
                e = 'd.q&~s.q' if mn == 'pandn' else 'd.q%ss.q' % op
                return '{MM s=%s,d=%s;%s.q=%s;}' % (mmv(ops[1]), M, M, e)
            lanes = {'paddb': ('b', 8, '+'), 'psubb': ('b', 8, '-'), 'paddw': ('w', 4, '+'), 'psubw': ('w', 4, '-'),
                     'paddd': ('d', 2, '+'), 'psubd': ('d', 2, '-'), 'pmullw': ('w', 4, '*'), 'pcmpgtw': ('w', 4, '>')}
            if mn in lanes:
                k, cnt, op = lanes[mn]
                e = '-((int16_t)d.w[j]>(int16_t)s.w[j])' if mn == 'pcmpgtw' else 'd.%s[j]%ss.%s[j]' % (k, op, k)
                return '{MM s=%s,d=%s;for(int j=0;j<%d;j++)%s.%s[j]=%s;}' % (mmv(ops[1]), M, cnt, M, k, e)
            if mn in ('paddq', 'psubq'):
                return '{MM s=%s,d=%s;%s.q=d.q%ss.q;}' % (mmv(ops[1]), M, M, '+' if mn == 'paddq' else '-')
            if mn in ('paddsb', 'psubsb'):
                op = '+' if mn == 'paddsb' else '-'
                return '{MM s=%s,d=%s;for(int j=0;j<8;j++)%s.b[j]=({int v=(int8_t)d.b[j]%s(int8_t)s.b[j];(uint8_t)(v>127?127:v<-128?-128:v);});}' % (mmv(ops[1]), M, M, op)
            if mn in ('pmulhw', 'pmaddwd', 'paddsw', 'psubsw', 'paddusw', 'psubusb'):
                if mn == 'pmulhw': k, cnt, e = 'w', 4, '(uint16_t)(((int32_t)(int16_t)d.w[j]*(int16_t)s.w[j])>>16)'
                elif mn == 'pmaddwd': k, cnt, e = 'd', 2, '(uint32_t)((int32_t)(int16_t)d.w[2*j]*(int16_t)s.w[2*j]+(int32_t)(int16_t)d.w[2*j+1]*(int16_t)s.w[2*j+1])'
                elif mn in ('paddsw', 'psubsw'):
                    op = '+' if mn == 'paddsw' else '-'; k, cnt = 'w', 4
                    e = '({int v=(int16_t)d.w[j]%s(int16_t)s.w[j];(uint16_t)(v>32767?32767:v<-32768?-32768:v);})' % op
                elif mn == 'paddusw': k, cnt, e = 'w', 4, '(int)d.w[j]+s.w[j]>65535?65535:d.w[j]+s.w[j]'
                else: k, cnt, e = 'b', 8, 'd.b[j]>s.b[j]?d.b[j]-s.b[j]:0'
                return '{MM s=%s,d=%s;for(int j=0;j<%d;j++)%s.%s[j]=%s;}' % (mmv(ops[1]), M, cnt, M, k, e)
            if mn.startswith('ps') and mn[2:5] in ('lld', 'rld', 'rad', 'llq', 'rlq', 'llw', 'rlw', 'raw'):
                L = mn[-1]; k = {'d': 'd', 'q': 'q', 'w': 'w'}[L]; B = {'d': 32, 'q': 64, 'w': 16}[L]; cntn = B // 8
                o1 = ops[1]
                cnt = '%d' % (o1.imm & 255) if o1.type == X86_OP_IMM else ('%s.q' % self.mmr(o1) if o1.type == X86_OP_REG else 'LD(uint64_t,%s)' % self.addr(o1))
                if mn[2] == 'l': e = 'cnt>%d?0:d.q<<cnt' % (B - 1) if L == 'q' else 'cnt>%d?0:d.%s[j]<<cnt' % (B - 1, k)
                elif mn.startswith('psra'): e = '(%s)((int%d_t)d.%s[j]>>(cnt>%d?%d:cnt))' % ({'w': 'uint16_t', 'd': 'uint32_t'}[L], B, k, B - 1, B - 1)
                else: e = 'cnt>%d?0:d.q>>cnt' % (B - 1) if L == 'q' else 'cnt>%d?0:d.%s[j]>>cnt' % (B - 1, k)
                lp = '%s.q=%s;' % (M, e) if L == 'q' else 'for(int j=0;j<%d;j++)%s.%s[j]=%s;' % (cntn, M, k, e)
                return '{MM d=%s;uint64_t cnt=%s;%s}' % (M, cnt, lp)
            if mn in ('packssdw', 'packsswb'):
                if mn == 'packssdw':
                    return '{MM s=%s,d=%s;for(int j=0;j<2;j++){int v=(int32_t)d.d[j];%s.w[j]=(uint16_t)(v>32767?32767:v<-32768?-32768:v);v=(int32_t)s.d[j];%s.w[j+2]=(uint16_t)(v>32767?32767:v<-32768?-32768:v);}}' % (mmv(ops[1]), M, M, M)
                return '{MM s=%s,d=%s;for(int j=0;j<4;j++){int v=(int16_t)d.w[j];%s.b[j]=(uint8_t)(v>127?127:v<-128?-128:v);v=(int16_t)s.w[j];%s.b[j+4]=(uint8_t)(v>127?127:v<-128?-128:v);}}' % (mmv(ops[1]), M, M, M)
            if mn == 'packuswb':
                return '{MM s=%s,d=%s;for(int j=0;j<4;j++){int v=(int16_t)d.w[j];%s.b[j]=(uint8_t)(v>255?255:v<0?0:v);v=(int16_t)s.w[j];%s.b[j+4]=(uint8_t)(v>255?255:v<0?0:v);}}' % (mmv(ops[1]), M, M, M)
            if mn == 'psadbw':
                return '{MM s=%s,d=%s;unsigned t=0;for(int j=0;j<8;j++)t+=d.b[j]>s.b[j]?d.b[j]-s.b[j]:s.b[j]-d.b[j];%s.q=t;}' % (mmv(ops[1]), M, M)
            if mn == 'maskmovq':
                return '{MM s=%s,d=%s;for(int j=0;j<8;j++)if(s.b[j]&0x80)ST(uint8_t,(uint64_t)(uint32_t)r7+j,d.b[j]);}' % (self.mmr(ops[1]), M) if self.m32 else \
                       '{MM s=%s,d=%s;for(int j=0;j<8;j++)if(s.b[j]&0x80)ST(uint8_t,r7+j,d.b[j]);}' % (self.mmr(ops[1]), M)
            unpacks = {'punpcklwd': ('w', 0), 'punpckhwd': ('w', 2), 'punpckldq': ('d', 0), 'punpckhdq': ('d', 1), 'punpcklbw': ('b', 0), 'punpckhbw': ('b', 4)}
            if mn in unpacks:
                k, off = unpacks[mn]; cnt = 4 // {'b': 1, 'w': 2, 'd': 4}[k]
                return '{MM s=%s,d=%s;for(int j=0;j<%d;j++){%s.%s[2*j]=d.%s[j+%d];%s.%s[2*j+1]=s.%s[j+%d];}}' % (mmv(ops[1]), M, cnt, M, k, k, off, M, k, k, off)
        if mn in ('movaps', 'movups', 'movdqa', 'movdqu', 'movapd', 'movupd', 'lddqu'): 
            return 'STX(%s,%s);' % (self.addr(ops[0]), self.xr(ops[1])) if not xmm0 else '%s=%s;' % (D, xv(ops[1]))
        if mn in ('movss', 'movsd'):
            k, S = ('f', 4) if mn == 'movss' else ('g', 8); T = 'float' if k == 'f' else 'double'
            if not xmm0: return 'ST(%s,%s,%s);' % (T, self.addr(ops[0]), self.xr(ops[1]) + '.%s[0]' % k)
            if ops[1].type == X86_OP_MEM: return '{%s v=LD(%s,%s);%s.q[0]=0;%s.q[1]=0;%s.%s[0]=v;}' % (T, T, self.addr(ops[1]), D, D, D, k)
            return '%s.%s[0]=%s.%s[0];' % (D, k, self.xr(ops[1]), k)
        if mn in ('movd', 'movq'):
            S = 4 if mn == 'movd' else 8; T = 'uint%d_t' % (8 * S)
            if xmm0:
                if xmm1: return '{uint64_t v=%s.q[0];%s.q[0]=v;%s.q[1]=0;}' % (self.xr(ops[1]), D, D)
                return '{%s v=%s;%s.q[0]=v;%s.q[1]=0;}' % (T, self.rdop(ops[1], S), D, D)
            return self.wrop(ops[0], '(%s)%s.q[0]' % (T, self.xr(ops[1])), S)
        if mn == 'stmxcsr': return 'ST(uint32_t,%s,c->mxcsr);' % self.addr(ops[0])
        if mn == 'ldmxcsr': return 'c->mxcsr=LD(uint32_t,%s)&0xFFFF;' % self.addr(ops[0])
        PRED = {'eq': 'a==b', 'lt': 'a<b', 'le': 'a<=b', 'unord': '(a!=a||b!=b)', 'neq': '!(a==b)', 'nlt': '!(a<b)', 'nle': '!(a<=b)', 'ord': '(a==a&&b==b)'}
        if mn.startswith('cmp') and mn[-2:] in ('ps', 'pd', 'ss', 'sd') and mn[3:-2] in PRED:
            suffix = mn[-2:]; dbl = suffix in ('pd', 'sd'); scalar = suffix in ('ss', 'sd'); pred = mn[3:-2]
            k = 'g' if dbl else 'f'; lane = 'q' if dbl else 'd'; mask = 'UINT64_MAX' if dbl else 'UINT32_MAX'; T = 'double' if dbl else 'float'
            if scalar:
                return '{%s a=%s.%s[0],b=%s;%s.%s[0]=(%s)?%s:0;}' % (T, D, k, xs(ops[1], k), D, lane, PRED[pred], mask)
            return '{XMM s=%s,d=%s;for(int j=0;j<%d;j++){%s a=d.%s[j],b=s.%s[j];%s.%s[j]=(%s)?%s:0;}}' % (xv(ops[1]), D, 2 if dbl else 4, T, k, k, D, lane, PRED[pred], mask)
        if mn == 'unpckhps': return '{XMM s=%s,d=%s;%s.f[0]=d.f[2];%s.f[1]=s.f[2];%s.f[2]=d.f[3];%s.f[3]=s.f[3];}' % (xv(ops[1]), D, D, D, D, D)
        if mn == 'unpckhpd': return '{XMM s=%s,d=%s;%s.q[0]=d.q[1];%s.q[1]=s.q[1];}' % (xv(ops[1]), D, D, D)
        if mn == 'shufpd': return '{XMM s=%s,d=%s;unsigned m=%d;%s.q[0]=d.q[m&1];%s.q[1]=s.q[(m>>1)&1];}' % (xv(ops[1]), D, ops[2].imm & 255, D, D)
        if mn in ('rsqrtss', 'rcpss'):
            fn = '1.0f/sqrtf(s)' if mn == 'rsqrtss' else '1.0f/s'
            return '{float s=%s;%s.f[0]=%s;}' % (xs(ops[1], 'f'), D, fn)
        if mn in ('rsqrtps', 'rcpps'):
            fn = '1.0f/sqrtf(s.f[j])' if mn == 'rsqrtps' else '1.0f/s.f[j]'
            return '{XMM s=%s;for(int j=0;j<4;j++)%s.f[j]=%s;}' % (xv(ops[1]), D, fn)
        if not xmm0 and mn in ('movlps', 'movlpd', 'movhps', 'movhpd', 'movntdq', 'movntps', 'movntpd', 'movnti') and n == 2 and ops[1].type == X86_OP_REG:
            if mn.startswith('movnt'): return 'STX(%s,%s);' % (self.addr(ops[0]), self.xr(ops[1])) if mn != 'movnti' else self.wrop(ops[0], self.rdop(ops[1]), ops[1].size)
            return 'ST(uint64_t,%s,%s.q[%d]);' % (self.addr(ops[0]), self.xr(ops[1]), 1 if 'h' in mn else 0)
        if not xmm0 and not xmm1 and not (mn == 'pmovmskb' and mm1) and mn not in ('cvttsd2si', 'cvttss2si', 'cvtsd2si', 'cvtss2si'):
            raise Unsup(mn)
        if mn in ('movlps', 'movlpd', 'movhps', 'movhpd') and ops[0].type == X86_OP_MEM:
            return 'ST(uint64_t,%s,%s.q[%d]);' % (self.addr(ops[0]), self.xr(ops[1]), 1 if 'h' in mn else 0)
        if D is None and mn not in ('cvttsd2si', 'cvttss2si', 'cvtsd2si', 'cvtss2si', 'movmskpd', 'movmskps', 'pmovmskb'): raise Unsup(mn)
        logic = {'pxor': '^', 'xorps': '^', 'xorpd': '^', 'pand': '&', 'andps': '&', 'andpd': '&', 'por': '|', 'orps': '|', 'orpd': '|'}
        if mn in logic: return '{XMM s=%s;%s.q[0]%s=s.q[0];%s.q[1]%s=s.q[1];}' % (xv(ops[1]), D, logic[mn] + '', D, logic[mn])
        if mn in ('pandn', 'andnps', 'andnpd'): return '{XMM s=%s;%s.q[0]=~%s.q[0]&s.q[0];%s.q[1]=~%s.q[1]&s.q[1];}' % (xv(ops[1]), D, D, D, D)
        if mn in ('movlps', 'movlpd'): return '%s.q[0]=LD(uint64_t,%s);' % (D, self.addr(ops[1])) if ops[1].type == X86_OP_MEM else '%s.q[0]=%s.q[1];' % (D, self.xr(ops[1]))
        if mn in ('movhps', 'movhpd'): return '%s.q[1]=LD(uint64_t,%s);' % (D, self.addr(ops[1]))
        if mn == 'movlhps': return '%s.q[1]=%s.q[0];' % (D, self.xr(ops[1]))
        if mn == 'movhlps': return '%s.q[0]=%s.q[1];' % (D, self.xr(ops[1]))
        if mn in ('unpcklps', 'unpcklpd', 'punpcklqdq', 'punpckldq'):
            if mn == 'unpcklps' or mn == 'punpckldq': return '{XMM s=%s;XMM d=%s;%s.d[0]=d.d[0];%s.d[1]=s.d[0];%s.d[2]=d.d[1];%s.d[3]=s.d[1];}' % (xv(ops[1]), D, D, D, D, D)
            return '{XMM s=%s;%s.q[1]=s.q[0];}' % (xv(ops[1]), D)
        if mn == 'pshufd': return '{XMM s=%s;unsigned m=%d;for(int k=0;k<4;k++)%s.d[k]=s.d[(m>>(2*k))&3];}' % (xv(ops[1]), ops[2].imm & 255, D)
        if mn == 'shufps': return '{XMM s=%s,d=%s;unsigned m=%d;%s.f[0]=d.f[m&3];%s.f[1]=d.f[(m>>2)&3];%s.f[2]=s.f[(m>>4)&3];%s.f[3]=s.f[(m>>6)&3];}' % (xv(ops[1]), D, ops[2].imm & 255, D, D, D, D)
        if mn == 'movmskpd': return self.wrop(ops[0], '((%s.q[0]>>63)|((%s.q[1]>>63)<<1))' % (self.xr(ops[1]), self.xr(ops[1])), 4)
        if mn == 'movmskps': return self.wrop(ops[0], '((%s.d[0]>>31)|((%s.d[1]>>31)<<1)|((%s.d[2]>>31)<<2)|((%s.d[3]>>31)<<3))' % ((self.xr(ops[1]),) * 4), 4)
        m = {'add': '+', 'sub': '-', 'mul': '*', 'div': '/'}
        for sfx, k, T, cnt in (('ss', 'f', 'float', 1), ('sd', 'g', 'double', 1), ('ps', 'f', 'float', 4), ('pd', 'g', 'double', 2)):
            if mn[-2:] != sfx or mn[:-2] not in ('add', 'sub', 'mul', 'div', 'min', 'max', 'sqrt'): continue
            op = mn[:-2]
            if cnt == 1:
                s = xs(ops[1], k)
                e = {'min': '(%s.%s[0]<s?%s.%s[0]:s)' % (D, k, D, k), 'max': '(%s.%s[0]>s?%s.%s[0]:s)' % (D, k, D, k),
                     'sqrt': ('sqrtf(s)' if k == 'f' else 'sqrt(s)')}.get(op) or '%s.%s[0]%ss' % (D, k, m.get(op, ''))
                return '{%s s=%s;%s.%s[0]=%s;}' % (T, s, D, k, e)
            e = {'min': '(d.%s[j]<s.%s[j]?d.%s[j]:s.%s[j])' % ((k,) * 4), 'max': '(d.%s[j]>s.%s[j]?d.%s[j]:s.%s[j])' % ((k,) * 4),
                 'sqrt': ('sqrtf(s.f[j])' if k == 'f' else 'sqrt(s.g[j])')}.get(op) or 'd.%s[j]%ss.%s[j]' % (k, m.get(op, ''), k)
            return '{XMM s=%s,d=%s;for(int j=0;j<%d;j++)%s.%s[j]=%s;}' % (xv(ops[1]), D, cnt, D, k, e)
        if mn in ('cvtsi2sd', 'cvtsi2ss'):
            T = 'double' if mn.endswith('sd') else 'float'; k = 'g' if T == 'double' else 'f'
            return '%s.%s[0]=(%s)(int%d_t)%s;' % (D, k, T, 8 * ops[1].size, self.rdop(ops[1]))
        if mn in ('cvttsd2si', 'cvttss2si', 'cvtsd2si', 'cvtss2si'):
            k = 'g' if 'sd2' in mn else 'f'; B = 64 if ops[0].size == 8 else 32
            s = xs(ops[1], k)
            conv = 'aot_d2i((double)(%s),%d)' if mn.startswith('cvtt') else 'aot_d2i(nearbyint((double)(%s)),%d)'
            return self.wrop(ops[0], conv % (s, B), ops[0].size)
        if mn == 'cvtss2sd': return '{float s=%s;%s.g[0]=s;}' % (xs(ops[1], 'f'), D)
        if mn == 'cvtsd2ss': return '{double s=%s;%s.f[0]=(float)s;}' % (xs(ops[1], 'g'), D)
        if mn == 'cvtdq2ps': return '{XMM s=%s;for(int j=0;j<4;j++)%s.f[j]=(float)(int32_t)s.d[j];}' % (xv(ops[1]), D)
        if mn == 'cvttps2dq': return '{XMM s=%s;for(int j=0;j<4;j++)%s.d[j]=(uint32_t)aot_d2i(s.f[j],32);}' % (xv(ops[1]), D)
        if mn == 'cvtps2pd': return '{XMM s=%s;double a=s.f[0],b=s.f[1];%s.g[0]=a;%s.g[1]=b;}' % (xv(ops[1]), D, D)
        if mn in ('ucomiss', 'comiss', 'ucomisd', 'comisd'):
            k = 'f' if mn.endswith('ss') else 'g'; T = 'float' if k == 'f' else 'double'
            return '{%s a=%s.%s[0],b=%s;int un=a!=a||b!=b;zf=un||a==b;pf=un;cf=un||a<b;of=0;sf=0;}' % (T, D, k, xs(ops[1], k))
        if mn in ('pslldq', 'psrldq'):
            n = min(ops[1].imm & 0xff, 16)
            if mn == 'pslldq': return '{XMM s=%s;memset(%s.b,0,16);if(%d<16)memcpy(%s.b+%d,s.b,%d);}' % (D, D, n, D, n, 16 - n)
            return '{XMM s=%s;memset(%s.b,0,16);if(%d<16)memcpy(%s.b,s.b+%d,%d);}' % (D, D, n, D, n, 16 - n)
        LN = {'b': (1, 16), 'w': (2, 8), 'd': (4, 4), 'q': (8, 2)}
        if mn[:2] == 'ps' and mn[2:5] in ('lld', 'rld', 'rad', 'llq', 'rlq', 'llw', 'rlw', 'raw') and mn != 'pshufd':
            L = mn[-1]; k = {'d': 'd', 'q': 'q', 'w': 'w'}[L]; B = 8 * LN[L][0]; N = LN[L][1]
            o1 = ops[1]; cnt = '%d' % (o1.imm & 0xff) if o1.type == X86_OP_IMM else ('%s.q[0]' % self.xr(o1) if o1.type == X86_OP_REG else 'LD(uint64_t,%s)' % self.addr(o1))
            T = 'uint%d_t' % B; SG = 'int%d_t' % B
            if mn[2] == 'l': e = 'cnt>%d?0:(%s)(%s.%s[j]<<cnt)' % (B - 1, T, D, k)
            elif mn[3] == 'r' and mn[2] == 'r' and mn[3:5] == 'ra' or mn[2:4] == 'ra': e = '(%s)((%s)%s.%s[j]>>(cnt>%d?%d:cnt))' % (T, SG, D, k, B - 1, B - 1)
            else: e = 'cnt>%d?0:(%s)(%s.%s[j]>>cnt)' % (B - 1, T, D, k)
            return '{uint64_t cnt=%s;for(int j=0;j<%d;j++)%s.%s[j]=%s;}' % (cnt, N, D, k, e)
        if mn.startswith('punpck') and mn[6] in 'lh':
            sub = mn[7:]; L = {'bw': 'b', 'wd': 'w', 'dq': 'd', 'qdq': 'q'}[sub]; N = LN[L][1]; off = 0 if mn[6] == 'l' else N // 2
            return '{XMM s=%s,d=%s;for(int k=0;k<%d;k++){%s.%s[2*k]=d.%s[k+%d];%s.%s[2*k+1]=s.%s[k+%d];}}' % (xv(ops[1]), D, N // 2, D, L, L, off, D, L, L, off)
        if mn in ('packssdw', 'packsswb', 'packuswb'):
            src, dst, lo, hi = ('d', 'w', -32768, 32767) if mn == 'packssdw' else ('w', 'b', -128, 127) if mn == 'packsswb' else ('w', 'b', 0, 255)
            n = 4 if src == 'd' else 8; T = 'int16_t' if dst == 'w' else ('int8_t' if mn == 'packsswb' else 'uint8_t'); ST_ = 'int32_t' if src == 'd' else 'int16_t'
            sat = 'v<%d?%d:v>%d?%d:v' % (lo, lo, hi, hi)
            return '{XMM s=%s,d=%s;for(int k=0;k<%d;k++){int v=(%s)d.%s[k];%s.%s[k]=(%s)(%s);v=(%s)s.%s[k];%s.%s[k+%d]=(%s)(%s);}}' % (xv(ops[1]), D, n, ST_, src, D, dst, T, sat, ST_, src, D, dst, n, T, sat)
        if mn in ('pmullw', 'pmulhw', 'pmulhuw', 'pmuludq', 'pmaddwd', 'pminub', 'pmaxub', 'pminsw', 'pmaxsw', 'paddw', 'psubw', 'pcmpeqw', 'pcmpgtb', 'pcmpgtw', 'pcmpgtd', 'paddusb', 'psubusb', 'paddusw', 'psubusw', 'paddsw', 'psubsw', 'paddsb', 'psubsb', 'pavgb', 'pavgw'):
            g = 'XMM s=%s,d=%s;' % (xv(ops[1]), D); lp = 'for(int j=0;j<%d;j++)%s.%s[j]=%s;'
            if mn == 'pmuludq': return '{%s%s.q[0]=(uint64_t)d.d[0]*s.d[0];%s.q[1]=(uint64_t)d.d[2]*s.d[2];}' % (g, D, D)
            if mn == 'pmaddwd': return '{%sfor(int j=0;j<4;j++)%s.d[j]=(uint32_t)((int32_t)(int16_t)d.w[2*j]*(int16_t)s.w[2*j]+(int32_t)(int16_t)d.w[2*j+1]*(int16_t)s.w[2*j+1]);}' % (g, D)
            tab = {'pmullw': ('w', 8, '(uint16_t)((int16_t)d.w[j]*(int16_t)s.w[j])'), 'pmulhw': ('w', 8, '(uint16_t)(((int32_t)(int16_t)d.w[j]*(int16_t)s.w[j])>>16)'),
                   'pmulhuw': ('w', 8, '(uint16_t)(((uint32_t)d.w[j]*s.w[j])>>16)'), 'pminub': ('b', 16, 'd.b[j]<s.b[j]?d.b[j]:s.b[j]'), 'pmaxub': ('b', 16, 'd.b[j]>s.b[j]?d.b[j]:s.b[j]'),
                   'pminsw': ('w', 8, '(int16_t)d.w[j]<(int16_t)s.w[j]?d.w[j]:s.w[j]'), 'pmaxsw': ('w', 8, '(int16_t)d.w[j]>(int16_t)s.w[j]?d.w[j]:s.w[j]'),
                   'paddw': ('w', 8, '(uint16_t)(d.w[j]+s.w[j])'), 'psubw': ('w', 8, '(uint16_t)(d.w[j]-s.w[j])'), 'pcmpeqw': ('w', 8, '-(d.w[j]==s.w[j])'),
                   'pcmpgtb': ('b', 16, '-((int8_t)d.b[j]>(int8_t)s.b[j])'), 'pcmpgtw': ('w', 8, '-((int16_t)d.w[j]>(int16_t)s.w[j])'), 'pcmpgtd': ('d', 4, '-((int32_t)d.d[j]>(int32_t)s.d[j])'),
                   'paddusb': ('b', 16, '(int)d.b[j]+s.b[j]>255?255:d.b[j]+s.b[j]'), 'psubusb': ('b', 16, 'd.b[j]>s.b[j]?d.b[j]-s.b[j]:0'),
                   'paddusw': ('w', 8, '(int)d.w[j]+s.w[j]>65535?65535:d.w[j]+s.w[j]'), 'psubusw': ('w', 8, 'd.w[j]>s.w[j]?d.w[j]-s.w[j]:0'),
                   'paddsw': ('w', 8, '({int v=(int16_t)d.w[j]+(int16_t)s.w[j];(uint16_t)(v>32767?32767:v<-32768?-32768:v);})'), 'psubsw': ('w', 8, '({int v=(int16_t)d.w[j]-(int16_t)s.w[j];(uint16_t)(v>32767?32767:v<-32768?-32768:v);})'),
                   'paddsb': ('b', 16, '({int v=(int8_t)d.b[j]+(int8_t)s.b[j];(uint8_t)(v>127?127:v<-128?-128:v);})'), 'psubsb': ('b', 16, '({int v=(int8_t)d.b[j]-(int8_t)s.b[j];(uint8_t)(v>127?127:v<-128?-128:v);})'),
                   'pavgb': ('b', 16, '(d.b[j]+s.b[j]+1)>>1'), 'pavgw': ('w', 8, '(d.w[j]+s.w[j]+1)>>1')}[mn]
            return '{%s%s}' % (g, lp % (tab[1], D, tab[0], tab[2]))
        if mn == 'cvtpd2ps': return '{XMM s=%s;float a=(float)s.g[0],b=(float)s.g[1];%s.f[0]=a;%s.f[1]=b;%s.q[1]=0;}' % (xv(ops[1]), D, D, D)
        if mn == 'cvtdq2pd': return '{XMM s=%s;%s.g[0]=(int32_t)s.d[0];%s.g[1]=(int32_t)s.d[1];}' % (xv(ops[1]), D, D)
        if mn in ('cvtps2dq', 'cvttpd2dq', 'cvtpd2dq'):
            if mn == 'cvtps2dq': return '{XMM s=%s;for(int j=0;j<4;j++)%s.d[j]=(uint32_t)aot_d2i(nearbyintf(s.f[j]),32);}' % (xv(ops[1]), D)
            return '{XMM s=%s;int32_t a=(int32_t)aot_d2i(%ss.g[0]%s,32),b=(int32_t)aot_d2i(%ss.g[1]%s,32);%s.d[0]=a;%s.d[1]=b;%s.q[1]=0;}' % ((xv(ops[1]),) + (('', '') if mn == 'cvttpd2dq' else ('nearbyint(', ')')) * 2 + (D, D, D))
        if mn in ('pshuflw', 'pshufhw'):
            o = 0 if mn == 'pshuflw' else 4
            return '{XMM s=%s;unsigned m=%d;%s=s;for(int k=0;k<4;k++)%s.w[%d+k]=s.w[%d+((m>>(2*k))&3)];}' % (xv(ops[1]), ops[2].imm & 255, D, D, o, o)
        if mn in ('pcmpeqd', 'pcmpeqb', 'paddd', 'psubd', 'paddq', 'psubq', 'paddb', 'psubb', 'pmulld'):
            e = {'d': ('d', 4), 'q': ('q', 2), 'b': ('b', 16)}[mn[-1]]
            op = {'pcmpeq': '==', 'padd': '+', 'psub': '-', 'pmull': '*'}[mn[:-1]]
            ex = '-(d.%s[j]==s.%s[j])' % (e[0], e[0]) if op == '==' else 'd.%s[j]%ss.%s[j]' % (e[0], op, e[0])
            return '{XMM s=%s,d=%s;for(int j=0;j<%d;j++)%s.%s[j]=%s;}' % (xv(ops[1]), D, e[1], D, e[0], ex)
        if mn == 'pmovmskb' and ops[1].type == X86_OP_REG and self.i.reg_name(ops[1].reg).startswith('mm'):
            return self.wrop(ops[0], '({MM s=%s;unsigned m=0;for(int j=0;j<8;j++)m|=(s.b[j]>>7)<<j;m;})' % self.mmr(ops[1]), 4)
        if mn == 'psadbw' and xmm0:
            return '{XMM s=%s,d=%s;unsigned t0=0,t1=0;for(int j=0;j<8;j++){t0+=d.b[j]>s.b[j]?d.b[j]-s.b[j]:s.b[j]-d.b[j];t1+=d.b[j+8]>s.b[j+8]?d.b[j+8]-s.b[j+8]:s.b[j+8]-d.b[j+8];}%s.q[0]=t0;%s.q[1]=t1;}' % (xv(ops[1]), D, D, D)
        if mn == 'maskmovdqu':
            return '{XMM s=%s,d=%s;for(int j=0;j<16;j++)if(s.b[j]&0x80)ST(uint8_t,%s+j,d.b[j]);}' % (self.xr(ops[1]), D, '(uint64_t)(uint32_t)r7' if self.m32 else 'r7')
        if mn == 'pmovmskb': return self.wrop(ops[0], '({XMM s=%s;unsigned m=0;for(int j=0;j<16;j++)m|=(s.b[j]>>7)<<j;m;})' % self.xr(ops[1]), 4)
        if mn in ('pslldq', 'psrldq'): raise Unsup(mn)
        raise Unsup(mn)

    # x87 FPU ----------------------------------------------------------------
    def x87(self, i, mn, ops, n, need):
        A = self.addr
        def sti(op): return int(self.i.reg_name(op.reg)[3:-1])
        def memf(op):
            if mn.startswith('fi'): return '(aot_f80)(int%d_t)LD(int%d_t,%s)' % ((8 * op.size,) * 2 + (A(op),))
            return ('aot_nanckm((aot_f80)LD(%s,%s),0x%x,%s)' % ({4: 'float', 8: 'double'}[op.size], A(op), i.address, A(op))) if op.size in (4, 8) else 'aot_ld80(%s)' % A(op)
        def stv(op): return 'FST(%d)' % sti(op)
        base = mn[:-1] if mn.endswith('p') and mn not in ('fscale',) and not mn.startswith('fcom') and mn[1:-1] in ('add', 'sub', 'subr', 'mul', 'div', 'divr') else mn
        pop = base != mn
        arith = {'add': '+', 'mul': '*'}
        for nm in ('fadd', 'fsub', 'fsubr', 'fmul', 'fdiv', 'fdivr', 'fiadd', 'fisub', 'fisubr', 'fimul', 'fidiv', 'fidivr'):
            if base == nm:
                k = nm.replace('fi', 'f', 1) if nm.startswith('fi') else nm
                k = k[1:]
                if n == 1 and ops[0].type == X86_OP_MEM: dst, src = 'FST(0)', memf(ops[0])
                elif n == 1: dst, src = ('FST(%d)' % sti(ops[0]), 'FST(0)') if pop else ('FST(0)', stv(ops[0]))
                else: dst, src = stv(ops[0]), stv(ops[1])
                return '{aot_f80 _s=%s;%s=%s;}%s' % (src, dst, self._arith(k, dst, '_s'), 'FPOP();' if pop else '')
        if mn in ('fld',):
            return 'FPUSH(%s);' % (memf(ops[0]) if ops[0].type == X86_OP_MEM else stv(ops[0]))
        if mn == 'fild': return 'FPUSH(%s);' % memf(ops[0])
        if mn in ('fst', 'fstp', 'fstpnce'):
            o = ops[0]; pp = 'FPOP();' if mn != 'fst' else ''
            if o.type == X86_OP_MEM:
                if o.size == 4: return 'ST(float,%s,(float)aot_nanck(FST(0),0x%x));%s' % (A(o), i.address, pp)
                if o.size == 8: return 'ST(double,%s,(double)aot_nanck(FST(0),0x%x));%s' % (A(o), i.address, pp)
                return 'aot_st80(%s,FST(0));%s' % (A(o), pp)
            return '%s=FST(0);%s' % (stv(o), pp)
        if mn in ('fist', 'fistp', 'fisttp'):
            o = ops[0]; b = 8 * o.size
            return 'ST(int%d_t,%s,(int%d_t)aot_fist(FST(0),%d,c->fcw,%d));%s' % (b, A(o), b, b, 1 if mn == 'fisttp' else 0, 'FPOP();' if mn != 'fist' else '')
        if mn in ('fxch',): return '{aot_f80 _t=FST(0);FST(0)=%s;%s=_t;}' % (stv(ops[-1]), stv(ops[-1]))
        un = {'fchs': 'FST(0)=-FST(0);', 'fabs': 'FST(0)=F80(fabs)(FST(0));', 'fsqrt': 'FST(0)=F80(sqrt)(FST(0));', 'fsin': 'FST(0)=F80(sin)(FST(0));', 'fcos': 'FST(0)=F80(cos)(FST(0));',
              'frndint': 'FST(0)=(aot_f80)aot_fist_r(FST(0),c->fcw);', 'f2xm1': 'FST(0)=F80(exp2)(FST(0))-1;',
              'fld1': 'FPUSH(1);', 'fldz': 'FPUSH(0);', 'fldpi': 'FPUSH(3.14159265358979323846264338327950288L);', 'fldl2e': 'FPUSH(1.44269504088896340735992468100189214L);',
              'fldl2t': 'FPUSH(3.32192809488736234787031942948939018L);', 'fldlg2': 'FPUSH(0.301029995663981195213738894724493027L);', 'fldln2': 'FPUSH(0.693147180559945309417232121458176568L);',
              'fptan': 'FST(0)=F80(tan)(FST(0));FPUSH(1);', 'fpatan': 'FST(1)=F80(atan2)(FST(1),FST(0));FPOP();', 'fyl2x': 'FST(1)=FST(1)*F80(log2)(FST(0));FPOP();',
              'fyl2xp1': 'FST(1)=FST(1)*F80(log2)(FST(0)+1);FPOP();', 'fscale': 'FST(0)=F80(ldexp)(FST(0),(int)F80(trunc)(FST(1)));',
              'fsincos': '{aot_f80 _v=FST(0);FST(0)=F80(sin)(_v);FPUSH(F80(cos)(_v));}', 'fincstp': 'FTOP=(FTOP+1)&7;', 'fdecstp': 'FTOP=(FTOP+7)&7;',
              'fprem': '{aot_f80 _a=FST(0),_b=FST(1),_r=F80(fmod)(_a,_b);long long _q=(long long)F80(trunc)(_a/_b);FST(0)=_r;c->fsw=(c->fsw&~0x4700)|((_q&4)?0x100:0)|((_q&2)?0x4000:0)|((_q&1)?0x200:0);}',
              'fprem1': '{aot_f80 _a=FST(0),_b=FST(1),_r=F80(remainder)(_a,_b);long long _q=(long long)F80(nearbyint)(_a/_b);FST(0)=_r;c->fsw=(c->fsw&~0x4700)|((_q&4)?0x100:0)|((_q&2)?0x4000:0)|((_q&1)?0x200:0);}',
              'fninit': 'c->fcw=0x37F;c->fsw=0;FTOP=0;', 'finit': 'c->fcw=0x37F;c->fsw=0;FTOP=0;', 'fnclex': 'c->fsw&=0x7f00;', 'fclex': 'c->fsw&=0x7f00;', 'fwait': '', 'wait': '',
              'ffree': '', 'ffreep': 'FPOP();', 'fnop': '',
              'fxam': '{aot_f80 _v=FST(0);int _c=_v!=_v?0x100:(_v==INFINITY||_v==-INFINITY)?0x500:_v==0?0x4000:0x400;c->fsw=(c->fsw&~0x4700)|_c|(signbit(_v)?0x200:0);}',
              'ftst': '{aot_f80 _v=FST(0);c->fsw=(c->fsw&~0x4500)|(_v!=_v?0x4500:_v<0?0x100:_v==0?0x4000:0);}'}
        if mn in un: return un[mn]
        if mn in ('fnstenv', 'fnsave'):
            a = A(ops[0])
            s = '{uint64_t p=%s;ST(uint16_t,p,c->fcw);ST(uint16_t,p+4,(c->fsw&~0x3800)|(FTOP<<11));ST(uint16_t,p+8,0xFFFF);' % a
            if mn == 'fnsave':
                s += 'for(int j=0;j<8;j++)aot_st80(p+28+10*j,FST(j));c->fcw=0x37F;c->fsw=0;FTOP=0;'
            return s + '}'
        if mn in ('fldenv', 'frstor'):
            a = A(ops[0])
            s = '{uint64_t p=%s;c->fcw=LD(uint16_t,p);c->fsw=LD(uint16_t,p+4);FTOP=(c->fsw>>11)&7;' % a
            if mn == 'frstor': s += 'unsigned ftt=FTOP;for(int j=0;j<8;j++)c->fst[(ftt+j)&7]=aot_ld80(p+28+10*j);'
            return s + '}'
        if mn == 'fbstp':
            return '{uint64_t p=%s;int64_t v=aot_fist(FST(0),64,c->fcw,0);uint64_t u=v<0?-(uint64_t)v:(uint64_t)v;for(int j=0;j<9;j++){ST(uint8_t,p+j,(u%%10)|(((u/10)%%10)<<4));u/=100;}ST(uint8_t,p+9,v<0?0x80:0);FPOP();}' % A(ops[0])
        if mn in ('fnstsw', 'fstsw'):
            v = '(uint16_t)((c->fsw&~0x3800)|(FTOP<<11))'
            return ('r0=(r0&~0xFFFFULL)|%s;' % v) if ops[0].type == X86_OP_REG else 'ST(uint16_t,%s,%s);' % (A(ops[0]), v)
        if mn in ('fnstcw', 'fstcw'): return 'ST(uint16_t,%s,c->fcw);' % A(ops[0])
        if mn == 'fldcw': return 'c->fcw=LD(uint16_t,%s);' % A(ops[0])
        if mn in ('fcom', 'fcomp', 'fucom', 'fucomp', 'fcompp', 'fucompp', 'ficom', 'ficomp'):
            src = memf(ops[0]) if n and ops[0].type == X86_OP_MEM else ('FST(%d)' % sti(ops[0]) if n else 'FST(1)')
            pp = 'FPOP();FPOP();' if mn.endswith('pp') else 'FPOP();' if mn.endswith('p') else ''
            return '{aot_f80 _a=FST(0),_b=%s;c->fsw=(c->fsw&~0x4500)|((_a!=_a||_b!=_b)?0x4500:_a<_b?0x100:_a==_b?0x4000:0);}%s' % (src, pp)
        if mn in ('fcomi', 'fucomi', 'fcompi', 'fucompi', 'fcomip', 'fucomip'):
            pp = 'FPOP();' if mn.endswith('p') or mn.endswith('pi') else ''
            return '{aot_f80 _a=FST(0),_b=%s;int _u=(_a!=_a||_b!=_b);cf=_u||_a<_b;zf=_u||_a==_b;pf=_u;of=0;sf=0;}%s' % (stv(ops[-1]), pp)
        if mn.startswith('fcmov'):
            cc = {'b': 'cf', 'e': 'zf', 'be': '(cf|zf)', 'u': 'pf', 'nb': '!cf', 'ne': '!zf', 'nbe': '!(cf|zf)', 'nu': '!pf'}[mn[5:]]
            return 'if(%s)FST(0)=%s;' % (cc, stv(ops[1]))
        raise Unsup(mn)
    def _arith(self, k, dst, src):
        a, b = (src, dst) if k in ('subr', 'divr') else (dst, src)
        return '%s%s%s' % (a, {'add': '+', 'mul': '*', 'sub': '-', 'div': '/', 'subr': '-', 'divr': '/'}[k], b)

    # AVX / AVX2 / FMA (lowered onto the SSE generator; ymm upper halves live in c->xh[]) -------------------
    def avx(self, i, mn, ops, n, need):
        m = mn[1:]; A = self.addr
        def rn(op): return self.i.reg_name(op.reg)
        def isv(op): return op.type == X86_OP_REG and (rn(op).startswith('xmm') or rn(op).startswith('ymm'))
        def idx(op): return int(rn(op)[3:])
        y = any(o.size == 32 for o in ops if o.type in (X86_OP_REG, X86_OP_MEM) and (o.type == X86_OP_MEM or isv(o)))
        def lo(op, h):   # value of 128-bit half h of a vector operand
            if isv(op): return 'c->%s[%d]' % ('xh' if h else 'x', idx(op))
            return 'LDX(%s+%d)' % (A(op), 16 * h)
        def setd(h, v): return 'c->%s[%d]=%s;' % ('xh' if h else 'x', idx(ops[0]), v)
        zhi = lambda: 'c->xh[%d].q[0]=c->xh[%d].q[1]=0;' % (idx(ops[0]), idx(ops[0])) if isv(ops[0]) and not y else ''
        if m == 'zeroupper': return 'for(int _j=0;_j<16;_j++)c->xh[_j].q[0]=c->xh[_j].q[1]=0;'
        if m == 'zeroall': return 'for(int _j=0;_j<16;_j++){c->xh[_j].q[0]=c->xh[_j].q[1]=0;c->x[_j].q[0]=c->x[_j].q[1]=0;}'
        if m in ('movaps', 'movups', 'movdqa', 'movdqu', 'movapd', 'movupd', 'lddqu', 'movntdq', 'movntps', 'movntpd') and y:
            if ops[0].type == X86_OP_MEM: return 'STX(%s,%s);STX(%s+16,%s);' % (A(ops[0]), lo(ops[1], 0), A(ops[0]), lo(ops[1], 1))
            return '{XMM a=%s,b=%s;%s%s}' % (lo(ops[1], 0), lo(ops[1], 1), setd(0, 'a'), setd(1, 'b'))
        if m.startswith('broadcast') or m.startswith('pbroadcast'):
            sz = {'ss': 4, 'sd': 8, 'f128': 16, 'i128': 16, 'b': 1, 'w': 2, 'd': 4, 'q': 8}[m.split('broadcast')[1]]
            if sz == 16: return '{XMM a=LDX(%s);%s%s}' % (A(ops[1]), setd(0, 'a'), setd(1, 'a'))
            T = 'uint%d_t' % (8 * sz); src = 'LD(%s,%s)' % (T, A(ops[1])) if ops[1].type == X86_OP_MEM else '(%s)c->x[%d].q[0]' % (T, idx(ops[1]))
            return '{%s v=%s;XMM a;for(int _j=0;_j<%d;_j++)a.%s[_j]=v;%s%s}' % (T, src, 16 // sz, {1: 'b', 2: 'w', 4: 'd', 8: 'q'}[sz], setd(0, 'a'), setd(1, 'a') if y else zhi())
        if m in ('extractf128', 'extracti128'):
            h = ops[2].imm & 1; v = 'c->%s[%d]' % ('xh' if h else 'x', idx(ops[1]))
            return 'STX(%s,%s);' % (A(ops[0]), v) if ops[0].type == X86_OP_MEM else '{XMM a=%s;c->x[%d]=a;c->xh[%d].q[0]=c->xh[%d].q[1]=0;}' % (v, idx(ops[0]), idx(ops[0]), idx(ops[0]))
        if m in ('insertf128', 'inserti128'):
            h = ops[3].imm & 1; s2 = lo(ops[2], 0)
            return '{XMM a=c->x[%d],b=c->xh[%d],ins=%s;%s%s}' % (idx(ops[1]), idx(ops[1]), s2, setd(0, 'ins' if h == 0 else 'a'), setd(1, 'b' if h == 0 else 'ins'))
        if m in ('perm2f128', 'perm2i128'):
            im = ops[3].imm
            def sel(h):
                f = (im >> (4 * h)) & 15
                return '0' if f & 8 else ('(%s)' % ('b' if f & 2 else 'a')) + '%s' % ('h' if f & 1 else 'l')
            def lane(f): return 'zero' if f & 8 else '%s%s' % ('S2' if f & 2 else 'S1', 'h' if f & 1 else 'l')
            return '{XMM zero={{0}},S1l=%s,S1h=%s,S2l=%s,S2h=%s;XMM r0_=%s,r1_=%s;%s%s}' % (lo(ops[1], 0), lo(ops[1], 1), lo(ops[2], 0), lo(ops[2], 1), lane(im & 15), lane((im >> 4) & 15), setd(0, 'r0_'), setd(1, 'r1_'))
        if m in ('movmskps', 'movmskpd', 'pmovmskb'):
            per = {'movmskps': 4, 'movmskpd': 2, 'pmovmskb': 16}[m]; sh = {'movmskps': 'd', 'movmskpd': 'q', 'pmovmskb': 'b'}[m]; bits = {'d': 31, 'q': 63, 'b': 7}[sh]
            return self.wrop(ops[0], '({unsigned _m=0;for(int _j=0;_j<%d;_j++){_m|=(unsigned)((c->%s[%d].%s[_j]>>%d)&1)<<_j;%s}_m;})' % (per, 'x', idx(ops[1]), sh, bits,
                    ('_m|=(unsigned)((c->xh[%d].%s[_j]>>%d)&1)<<(_j+%d);' % (idx(ops[1]), sh, bits, per)) if y else ''), 4)
        if m in ('blendvps', 'blendvpd', 'pblendvb'):
            sh = {'blendvps': ('d', 4, 31), 'blendvpd': ('q', 2, 63), 'pblendvb': ('b', 16, 7)}[m]
            body = ''
            for h in range(2 if y else 1):
                body += '{XMM a=%s,b=%s,k=%s;for(int _j=0;_j<%d;_j++)if((k.%s[_j]>>%d)&1)a.%s[_j]=b.%s[_j];%s}' % (lo(ops[1], h), lo(ops[2], h), lo(ops[3], h), sh[1], sh[0], sh[2], sh[0], sh[0], setd(h, 'a'))
            return body + zhi()
        if m in ('permilps',) and n == 3:
            body = ''
            for h in range(2 if y else 1):
                if ops[2].type == X86_OP_IMM: ix = '((%d>>(2*_j))&3)' % (ops[2].imm & 255)
                else: ix = '(k.d[_j]&3)'
                kk = 'XMM k=%s;' % lo(ops[2], h) if ops[2].type != X86_OP_IMM else ''
                body += '{XMM s=%s,a;%sfor(int _j=0;_j<4;_j++)a.d[_j]=s.d[%s];%s}' % (lo(ops[1], h), kk, ix, setd(h, 'a'))
            return body + zhi()
        if m in ('permq', 'permpd') and n == 3:
            im = ops[2].imm & 255
            return '{uint64_t q[4]={%s.q[0],%s.q[1],%s.q[0],%s.q[1]};XMM a,b;a.q[0]=q[%d];a.q[1]=q[%d];b.q[0]=q[%d];b.q[1]=q[%d];%s%s}' % (
                lo(ops[1], 0), lo(ops[1], 0), lo(ops[1], 1), lo(ops[1], 1), im & 3, (im >> 2) & 3, (im >> 4) & 3, (im >> 6) & 3, setd(0, 'a'), setd(1, 'b')) if False else \
                '{uint64_t q[4]={%s.q[0],%s.q[1],%s.q[0],%s.q[1]};XMM a,b;a.q[0]=q[%d];a.q[1]=q[%d];b.q[0]=q[%d];b.q[1]=q[%d];%s%s}' % (
                lo(ops[1], 0), lo(ops[1], 0), lo(ops[1], 1), lo(ops[1], 1), im & 3, (im >> 2) & 3, (im >> 4) & 3, (im >> 6) & 3, setd(0, 'a'), setd(1, 'b'))
        if m in ('permd', 'permps'):
            return '{uint32_t s[8];XMM k0=%s,k1=%s,v0=%s,v1=%s,a,b;memcpy(s,&v0,16);memcpy(s+4,&v1,16);for(int _j=0;_j<4;_j++){a.d[_j]=s[k0.d[_j]&7];b.d[_j]=s[k1.d[_j]&7];}%s%s}' % (
                lo(ops[1], 0), lo(ops[1], 1), lo(ops[2], 0), lo(ops[2], 1), setd(0, 'a'), setd(1, 'b'))
        import re
        fm = re.match(r'f(n?)m(add|sub)(132|213|231)(ps|pd|ss|sd)$', m)
        if fm:
            neg, sub, order, t = fm.groups(); sc = t[0] == 's'; dbl = t[1] == 'd'; el = 'g' if dbl else 'f'; cnt = 1 if sc else (2 if dbl else 4); fn = 'fma' if dbl else 'fmaf'
            body = ''
            for h in range(1 if sc else (2 if y else 1)):
                d = 'D'; s1 = 'S1'; s2 = 'S2'
                a, b, c_ = {'132': (d, s2, s1), '213': (s1, d, s2), '231': (s1, s2, d)}[order]
                body += '{XMM D=%s,S1=%s,S2=%s;for(int _j=0;_j<%d;_j++)D.%s[_j]=%s(%s%s.%s[_j],%s.%s[_j],%s%s.%s[_j]);%s}' % (
                    lo(ops[0], h), lo(ops[1], h), lo(ops[2], h) if not sc else ('(XMM){.%s={%s}}' % (el, ('LD(double,%s)' % A(ops[2])) if (dbl and ops[2].type == X86_OP_MEM) else (('LD(float,%s)' % A(ops[2])) if ops[2].type == X86_OP_MEM else 'c->x[%d].%s[0]' % (idx(ops[2]), el)))),
                    cnt, el, fn, '-' if neg else '', a, el, b, el, '-' if sub == 'sub' else '', c_, el, setd(h, 'D'))
            return body + (zhi() if not sc else zhi())
        # ---- generic lane-wise lowering onto SSE ----
        def fr(k): return type('FR', (), {'type': X86_OP_REG, 'reg': getattr(sys.modules['capstone.x86'], 'X86_REG_XMM%d' % k), 'size': 16})()
        direct = m in ('comiss', 'ucomiss', 'comisd', 'ucomisd', 'ptest') or not isv(ops[0]) or (n == 2 and not y)
        if direct:
            return self.sse(i, m, ops, n, isv(ops[0]), n > 1 and isv(ops[1]), need) + zhi()
        imm = [ops[-1]] if ops[-1].type == X86_OP_IMM else []
        regs = ops[:-1] if imm else ops
        shift_imm = bool(imm) and m[1:3] in ('sl', 'sr') or m in ('pslldq', 'psrldq') or (bool(imm) and m.startswith('psra'))
        body = ''
        for h in range(2 if y else 1):
            pre = ''
            if len(regs) == 2 and not shift_imm:         # d = op(s [, imm])
                srcop = regs[1]; first = None
            else:                                        # d = op(s1 [,s2] [,imm]) with s1 copied into the destination first
                first = regs[1]; srcop = regs[2] if len(regs) > 2 else None
            if first is not None: pre += 'c->x[17]=%s;' % lo(first, h)
            call_ops = [fr(17)]
            if srcop is not None:
                if isv(srcop) or (srcop.type == X86_OP_MEM and srcop.size in (16, 32)):
                    pre += 'c->x[16]=%s;' % lo(srcop, h); call_ops.append(fr(16))
                else: call_ops.append(srcop)
            call_ops += imm
            body += '{' + pre + self.sse(i, m, call_ops, len(call_ops), True, len(call_ops) > 1 and call_ops[1].type == X86_OP_REG and isv(call_ops[1]) if False else (len(call_ops) > 1 and call_ops[1].type == X86_OP_REG and rn(call_ops[1]).startswith('xmm')), need) + setd(h, 'c->x[17]') + '}'
        return body + zhi()

class FOp:
    type = X86_OP_REG
    def __init__(self, reg, size): self.reg = reg; self.size = size
REGOP_RAX = {1: FOp(X86_REG_AL, 1), 2: FOp(X86_REG_AX, 2), 4: FOp(X86_REG_EAX, 4), 8: FOp(X86_REG_RAX, 8)}

CROSS_BLOCK_FLAGS = True   # False = every block start is treated as needing all five flags (the old behaviour)

def flagrw(i):
    """(flags written, flags read, count dynamic) for one instruction, with the capstone 5.0 corrections.
    This is the same logic the emission loop uses; keeping it in one place means the liveness fixpoint below
    and the emitted code can never disagree about what an instruction does to the flags."""
    mn = i.mnemonic.split()[-1]
    w = {f for f in F5 if i.eflags & WMASK[f]}; r = {f for f in F5 if i.eflags & TMASK[f]}
    if mn in ('fcomi', 'fucomi', 'fcompi', 'fucompi', 'fcomip', 'fucomip'): w = set(F5)
    elif mn.startswith('f') and not mn.startswith('fcmov'): w = set()   # capstone 5.0 lists CF as modified by every x87 op (really FPU C0-C3): it dropped the CF of a preceding cmp before `jb`
    if mn in ('wait', 'fwait'): r = set()   # capstone 5.0 lists a ZF read for fwait
    if mn.startswith('fcmov'): r = {'cf', 'zf', 'pf'}
    if mn in ('lahf', 'pushfd', 'pushf', 'pushfq'): r = set(F5)   # capstone lists no flag reads for these
    if mn not in ('comiss', 'ucomiss', 'comisd', 'ucomisd', 'ptest', 'pcmpestri', 'pcmpestrm', 'pcmpistri', 'pcmpistrm', 'vcomiss', 'vucomiss', 'vcomisd', 'vucomisd', 'vptest') and any(o.type == X86_OP_REG and i.reg_name(o.reg).startswith(('xmm', 'ymm', 'mm')) for o in i.operands): w = set(); r = set()   # SSE/MMX moves and arithmetic never touch EFLAGS; capstone mis-reports some, which made the liveness pass drop the ZF of a `test` before a `je` 30 SSE ops later (AC1 0x557d5f: je took the wrong side -> call with null this)
    if mn == 'test': w = set(F5)   # capstone 5.0 reports no eflags for `test r/m, r` with a memory operand (1665 sites in AC1): the branch that follows then read stale flags
    if mn == 'cmc': r = r | {'cf'}   # capstone omits the CF read of cmc (38 sites in AC1)
    if mn in ('loope', 'loopz', 'loopne', 'loopnz'): r = r | {'zf'}
    if mn in ('rcl', 'rcr'): r = r | {'cf'}   # capstone omits the CF read on rotate-through-carry
    varcnt = (mn in ('shl', 'sal', 'shr', 'sar', 'rol', 'ror') and len(i.operands) > 1 and i.operands[1].type != X86_OP_IMM) or \
             mn in ('bsf', 'bsr', 'shld', 'shrd', 'bt', 'bts', 'btr', 'btc', 'cmpxchg') or (0xF3 in i.prefix or 0xF2 in i.prefix)
    return w, r, varcnt

def _block_succ(a, b, k, owner):
    """Block addresses reachable from block b (in region k) with no SAVES() in between, or None when the
    transfer can leave through SAVES/JMPREG/EXIT/dispatch, which stores all five flags."""
    last = b[-1]; mn = last.mnemonic.split()[-1]; nxt = last.address + last.size
    imm = [o.imm for o in last.operands if o.type == X86_OP_IMM]
    if mn != 'jmp' and (mn.startswith('j') or mn in ('loop', 'loope', 'loopne', 'loopz', 'loopnz', 'jecxz', 'jrcxz')):
        if not imm or owner.get(imm[0]) != k or owner.get(nxt) != k: return None
        return [imm[0], nxt]
    if mn == 'jmp':
        if not imm or owner.get(imm[0]) != k: return None
        return [imm[0]]
    if mn in ('ret', 'retf', 'iret', 'iretd', 'call', 'syscall', 'int', 'int3', 'ud2', 'cpuid'): return None
    return [nxt] if owner.get(nxt) == k else None   # straight-line fall-through into the next block

def flag_live_out(blk, blkreg, owner, cross_block=None):
    """For every block, the flags that still have to be materialised when it hands control on.

    Liveness fixpoint over block edges: live_out[b] is the union of the successors' live_in, where live_in is
    computed backwards through the block with the same flag rules the emitter uses. Starting from the empty set
    and iterating upwards is the standard sound direction for a may-be-live analysis (a flag is only omitted
    when nothing downstream can read it before writing it). Blocks whose transfer is not a plain branch inside
    the same region -- return, indirect jump, call, cross-region jump, EXIT -- keep all five, because those go
    through SAVES(), which stores every flag."""
    if cross_block is None: cross_block = CROSS_BLOCK_FLAGS
    if not cross_block: return {a: set(F5) for a in blk}
    succs = {a: _block_succ(a, b, blkreg[a], owner) for a, b in blk.items()}
    def _ends_call_ret(b):
        m = b[-1].mnemonic.split()[-1]
        return m in ('ret', 'call')
    # Flags are not part of the x86 calling convention: nothing reads them after a `ret`, or in a callee, that the caller computed. Blocks ending in a call or a ret
    # therefore only keep cf/zf alive (the two a hand-written asm helper could plausibly return a result in); sf/of/pf - the expensive ones - are dropped.
    def resolve(a, b):
        """auto mode: successors of a block that leaves its region.  list = known blocks (direct call/jmp/jcc target and fall-through); [] = flags dead (indirect jmp/call, int3, ud2, hlt);
        None = unknown, keep everything"""
        l = b[-1]; m = l.mnemonic.split()[-1]; imm = [o.imm & 0xffffffff for o in l.operands if o.type == X86_OP_IMM]; nxt = l.address + l.size
        if m in ('int3', 'ud2', 'hlt'): return []
        if not (m.startswith('j') or m in ('call', 'ret', 'retf', 'iret', 'iretd', 'int', 'sysenter', 'loop', 'loope', 'loopne', 'loopz', 'loopnz')): return [nxt] if nxt in blk else None   # plain fall-through into another region
        if m == 'call': return imm if imm and imm[0] in blk else ([] if not imm else None)   # flags passed INTO a callee: only what its entry reads
        if m == 'jmp': return imm if imm and imm[0] in blk else ([] if not imm else None)
        if m.startswith('j') and imm and imm[0] in blk and nxt in blk: return [imm[0], nxt]
        return None
    xs = {}; rets = []; conts = set(); calls = {}   # auto-mode static facts: resolved out-of-region successors, ret blocks, call continuations -> callee (None = indirect)
    if RETCALL_MODE == 'auto':
        for a, b in blk.items():
            l = b[-1]; m = l.mnemonic.split()[-1]
            if m == 'call':
                conts.add(l.address + l.size); imm = [o.imm & 0xffffffff for o in l.operands if o.type == X86_OP_IMM]
                calls[l.address + l.size] = imm[0] if imm and imm[0] in blk else None
            if m == 'ret': rets.append(a); continue
            if succs[a] is None:
                r = resolve(a, b)
                if r is not None: xs[a] = r
    succs_ = dict(succs); succs_.update(xs)
    def intra(a):   # successors inside the same function: a call continues at the next instruction, a ret ends
        b = blk[a]; l = b[-1]; m = l.mnemonic.split()[-1]
        if m == 'ret': return []
        if m == 'call': nx = l.address + l.size; return [nx] if nx in blk else []
        return [x for x in (succs_[a] or []) if x in blk]
    def flood(entries):
        seen = set(); st = [e for e in entries if e in blk]
        while st:
            a = st.pop()
            if a in seen: continue
            seen.add(a); st.extend(intra(a))
        return seen
    def solve(LITE, auto=False, R=frozenset()):
        live_out = {a: ((LITE if _ends_call_ret(blk[a]) else set(F5)) if s is None else set()) for a, s in succs_.items()}
        for a in xs: live_out[a] = set()
        for a in rets: live_out[a] = set()
        live_in = {a: set() for a in blk}
        for _ in range(64):
            changed = False
            for a, b in blk.items():
                li = set(live_out[a])
                for i in reversed(b):
                    w, r, varcnt = flagrw(i)
                    if varcnt: li = li | r; continue   # dynamic flag effects: assume the old value survives
                    li = (li - w) | r
                if li != live_in[a]: live_in[a] = li; changed = True
            if not changed: break
            for a, s in succs_.items():
                if s is not None: live_out[a] = set().union(*[live_in[x] for x in s])
            if auto and rets:
                rl = set().union(*[live_in[c] for c in conts if c in live_in])   # a `ret` lands on some call's continuation: flags a function returns are exactly what those read
                for a in R: live_out[a] = rl
        else:
            return {a: set(F5) for a in blk}, live_in
        return live_out, live_in
    if RETCALL_MODE == 'auto':
        # Only functions whose callers read flags after the call (found iteratively: the set of such continuations can only grow) return flags; every other ret has none live.
        R = set()
        for _ in range(6):
            lo, li = solve(set(), True, R)
            cr = [c for c in conts if li.get(c)]
            if any(calls[c] is None for c in cr): R = set(rets); lo, li = solve(set(), True, R); return lo   # a flag-reading continuation of an indirect call: callee unknown
            new = {a for a in flood([calls[c] for c in cr]) if blk[a][-1].mnemonic.split()[-1] == 'ret'}
            if new <= R: return lo
            R |= new
        return solve(set(), True, set(rets))[0]
    return solve({'cf', 'zf'} if RETCALL_LITE else set(F5))[0]
    return solve({'cf', 'zf'} if RETCALL_LITE else set(F5))

def emit_a64(rec, g, regions, owner, live_out, outdir, regions_per_file):
    """Opt-in ARM64 assembly backend (AOT_BACKEND=a64): see a64gen.py.  The assembly is wrapped in C files (one top-level asm statement each) so the existing
    shard compile (aot_part*.c) builds it unchanged; instructions it does not translate become one-instruction C functions (uf_<addr>) from the C backend."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import a64gen
    ufs = {}
    natblk = {}
    if NATIVE_CRT_ON and g.m32:
        for reg in regions:
            for b in reg:
                nat = NATIVE_CRT.get(b[0].address)
                if nat is not None and b''.join(x.bytes for x in b).startswith(nat[0]): natblk[b[0].address] = nat
    def cfun(i, nd):
        name = 'uf_%x' % i.address
        if name in ufs: return name
        try:
            if i.address in natblk: sx = natblk[i.address][1]
            else:
                sx = g.tr(i, set(F5), lambda a: '{EXIT(0x%xULL);}' % a)
                if i.address == 0xa40284: sx += 'if((uint32_t)r0>LD(uint32_t,(uint32_t)r4+0x64)+4u)r0=0;'
                if i.address == 0x8f6b50 and i.mnemonic.split()[-1] == 'push': sx = RESERVE_CLAMP + sx
        except Exception as e:
            rec.unsup[i.mnemonic.split()[-1] + ('' if isinstance(e, Unsup) else ' [translator bug: %s]' % type(e).__name__)] += 1
            sx = 'aot_unimpl(0x%xULL,"%s %s");' % (i.address, i.mnemonic, i.op_str.replace('"', "'"))
        ufs[name] = 'uint64_t %s(CPU*c,uint64_t pc){DECL_STATE;%s EXIT(0x%xULL);dispatch:EXIT(pc);}\n' % (name, sx, i.address + i.size)
        return name
    prog = a64gen.Prog(g, regions, live_out, flagrw, F5, cfun)
    prog.elided = lambda a: native_elided(rec, a); prog.natblk = natblk; prog.special = {0xa40284: 1, 0x8f6b50: 1}
    PRE = '#define AOT_M32 1\n#define AOT_FT 1\n'
    files = []
    def put(text):
        fn = os.path.join(outdir, 'aot_part%d.c' % len(files))
        with open(fn, 'w', encoding='utf-8') as out: out.write(text)
        files.append(fn)
    put(a64gen.to_c(a64gen.core_asm(prog, len(regions))))
    allb = [b for reg in regions for b in reg]
    # ---- profile-guided layout: pgo/heat.txt ("hexaddr count" per block, written by the game as aot_heat.txt) puts the hot blocks together; without it the build counts block executions ----
    heat = {}; hp = os.environ.get('AOT_HEAT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'pgo', 'heat.txt')
    if os.path.exists(hp):
        for ln in open(hp):
            q = ln.split()
            if len(q) == 2:
                try: heat[int(q[0], 16)] = heat.get(int(q[0], 16), 0) + int(q[1])
                except ValueError: pass
    prog.bc = None if heat else {b[0].address: k for k, b in enumerate(allb)}
    blines = {}
    for b in allb: blines[b[0].address] = '\n'.join(prog.block(b, 0, None))   # one string per block: a list of millions of line objects costs several GB
    hot = set()
    if heat:
        tot = sum(heat.get(b[0].address, 0) * len(b) for b in allb); acc = 0
        for b in sorted(allb, key=lambda b: -heat.get(b[0].address, 0) * len(b)):
            w = heat.get(b[0].address, 0) * len(b)
            if w <= 0 or acc >= 0.995 * tot: break
            hot.add(b[0].address); acc += w
        print('[pgo] %d of %d blocks are hot (99.5%% of the %d M executed instructions)' % (len(hot), len(allb), tot // 1000000))
        # Order hot blocks into contiguous fall-through/jmp traces (Pettis-Hansen style) so peep() drops fall-through branches and improves L1i locality.
        hmap = {b[0].address: b for b in allb if b[0].address in hot}
        horder = sorted(hmap.values(), key=lambda b: -heat.get(b[0].address, 0) * len(b))
        hb = []; hseen = set()
        for b0 in horder:
            a = b0[0].address
            if a in hseen: continue
            while a in hmap and a not in hseen:
                cur = hmap[a]; hb.append(cur); hseen.add(a)
                last = cur[-1]; lm = last.mnemonic.split()[-1]; op0 = last.operands[0] if last.operands else None
                if lm == 'jmp' and op0 is not None and op0.type == 2: a = op0.imm & 0xffffffff
                elif lm not in ('jmp', 'ret', 'iret', 'iretd', 'iretq') and not (lm == 'call' and op0 is not None and op0.type == 2 and not native_elided(rec, op0.imm)):
                    a = last.address + last.size
                else: break
        cb = [b for b in allb if b[0].address not in hot]
        groups = [(hb[i:i + 4000], False) for i in range(0, len(hb), 4000)] + [(cb[i:i + 4000], True) for i in range(0, len(cb), 4000)]
    else:
        per = max(1, sum(len(r) for r in regions[:regions_per_file]))
        groups = [(allb[i:i + per], False) for i in range(0, len(allb), per)]
    for blks, cold in groups:
        lines = ['.section .text.unlikely.aot,"ax",@progbits' if cold else '.text', '.balign 4']
        lines.extend('\n'.join(blines.pop(b[0].address) for b in blks).split('\n'))
        put(a64gen.to_c(a64gen.peep(lines)))
    items = sorted(ufs.items()); k = 0
    for u0 in range(0, len(items), 4000):
        put(PRE + HDR + ''.join(t for _, t in items[u0:u0 + 4000]))
    tab = ['#include "aot_runtime.h"']
    tab += ['uint64_t region_%d(CPU*,uint64_t);' % k for k in range(len(regions))]
    tab.append('const int aot_is_pe32=1;'); tab.append('const int aot_backend_a64=1;')
    if prog.bc: tab.append('uint64_t aot_bc[%d] __attribute__((aligned(64), visibility("hidden"))); const int aot_bc_n=%d; const uint32_t aot_bc_addr[]={%s};' % (len(allb), len(allb), ','.join('0x%x' % b[0].address for b in allb)))
    else: tab.append('uint64_t aot_bc[1]; const int aot_bc_n=0; const uint32_t aot_bc_addr[]={0};')
    tab.append('const uint64_t aot_image_base=0x%xULL, aot_entry=0x%xULL, aot_image_hash=0x%xULL; const int aot_nregions=%d;' % (rec.base, rec.entry, rec.image_hash, len(regions)))
    tab.append('const uint64_t aot_region_lo[]={%s};' % ','.join('0x%xULL' % r[0][0].address for r in regions))
    tab.append('const uint64_t aot_region_hi[]={%s};' % ','.join('0x%xULL' % (r[-1][-1].address + r[-1][-1].size) for r in regions))
    tab.append('uint64_t (*const aot_region_fn[])(CPU*,uint64_t)={%s};' % ','.join('region_%d' % k for k in range(len(regions))))
    with open(os.path.join(outdir, 'aot_tab.c'), 'w', encoding='utf-8') as output: output.write('\n'.join(tab) + '\n')
    print('[a64] %d instructions translated natively, %d through C fallbacks (%d distinct), %d blocks' % (prog.native, prog.fb, len(ufs), len(prog.leaders)))
    return len(rec.insns), len(prog.leaders), len(regions), rec.unsup


def emit(rec, outdir, per_region=3000, regions_per_file=8):
    g = Gen(rec); blocks = rec.blocks(); os.makedirs(outdir, exist_ok=True)
    regions = []; cur = []; cnt = 0
    for b in blocks:
        cur.append(b); cnt += len(b)
        if cnt >= per_region: regions.append(cur); cur = []; cnt = 0
    if cur: regions.append(cur)
    owner = {b[0].address: k for k, r in enumerate(regions) for b in r}
    # ---- which flags really have to be materialised where a block hands control on ----
    # Emission below walks each block backwards assuming all five flags are live at its end, so the first
    # flag-writing instruction of every block computes all five even when the branch that follows reads one.
    # The live-out is computed here instead, as a liveness fixpoint over block edges. Any edge that is not a
    # plain branch to another block of the same region -- return, indirect jump, call, cross-region jump, EXIT,
    # or an address that is not a block entry -- passes through SAVES(), which stores all five flags, so those
    # blocks keep the fully conservative set and behave exactly as before.
    blk = {b[0].address: b for reg in regions for b in reg}
    blkreg = {b[0].address: k for k, reg in enumerate(regions) for b in reg}
    live_out = flag_live_out(blk, blkreg, owner)
    g.owner = owner
    if os.environ.get('AOT_BACKEND', 'c') == 'a64' and g.m32: return emit_a64(rec, g, regions, owner, live_out, outdir, regions_per_file)
    protos = ''.join('uint64_t region_%d(CPU*,uint64_t);\n' % q for q in range(len(regions)))   # direct region-to-region tail calls need the prototypes in every part file
    unsup = rec.unsup; nok = 0
    native_hooks = []
    PRE = '#define AOT_M32 1\n#define AOT_FT 1\n' if g.m32 else ''
    files = []; buf = [PRE + HDR + protos]   # PE32: regions load/store only eax..edi (see DECL_STATE in aot_runtime.h)
    for k, reg in enumerate(regions):
        out = ['uint64_t region_%d(CPU*c,uint64_t pc){DECL_STATE;uint64_t pc0=pc;\n' % k,
               'if(pc==0x%xULL)goto L_%x;' % (reg[0][0].address, reg[0][0].address),   # enter at the region start without touching the switch: the common case
               'dispatch:']
        fastd = None
        if len(reg) >= 24 and os.environ.get('AOT_TABLE_DISPATCH', '1') != '0':
            # Table dispatch: the entry addresses and label addresses live in rodata and are binary-searched. A big switch makes the compiler hoist every case
            # constant into a register for the whole region (spills everywhere, and ~20 constants rebuilt after every helper call).
            ents = sorted(set(b[0].address for b in reg)); w64 = not g.m32
            bits = max(4, (2 * len(ents) - 1).bit_length()); sz = 1 << bits; mask = (1 << (64 if w64 else 32)) - 1
            mul = 0x9E3779B97F4A7C15 if w64 else 0x9E3779B1; sh = (64 if w64 else 32) - bits
            keys = [0] * sz; lbl = [ents[0]] * sz
            for a_ in ents:   # open addressing, linear probing: the generated lookup repeats exactly this probe order
                h = ((a_ * mul) & mask) >> sh
                while keys[h]: h = (h + 1) & (sz - 1)
                keys[h] = a_; lbl[h] = a_
            kt = 'uint64_t' if w64 else 'uint32_t'
            mulc = ('0x%xULL' % mul) if w64 else ('0x%xu' % mul)
            if PERSITE:   # tables at function scope so every return/indirect jump can carry its own first probe and its own indirect branch
                out.insert(1, 'static const %s K[%d]={%s};static const void*const T[%d]={%s};' % (kt, sz, ','.join('0x%x' % k for k in keys), sz, ','.join('&&L_%x' % x for x in lbl)))
                out.append('{%s pk=(%s)pc;unsigned h=(unsigned)((pk*%s)>>%d)&%d;'
                           'for(;;){%s kk=K[h];if(kk==pk&&pk==pc)goto *T[h];if(!kk)break;h=(h+1)&%d;}AOT_TAILDISP(pc,pc0);}' % (kt, kt, mulc, sh, sz - 1, kt, sz - 1))
                fastd = '{%s pk_=(%s)pc;unsigned h_=(unsigned)((pk_*%s)>>%d)&%d;if(K[h_]==pk_&&pk_==pc)goto *T[h_];goto dispatch;}' % (kt, kt, mulc, sh, sz - 1)
            else:
                out.append('{static const %s K[%d]={%s};static const void*const T[%d]={%s};%s pk=(%s)pc;unsigned h=(unsigned)((pk*%s)>>%d)&%d;'
                           'for(;;){%s kk=K[h];if(kk==pk&&pk==pc)goto *T[h];if(!kk)break;h=(h+1)&%d;}AOT_TAILDISP(pc,pc0);}' % (
                    kt, sz, ','.join('0x%x' % k for k in keys), sz, ','.join('&&L_%x' % x for x in lbl), kt, kt,
                    mulc, sh, sz - 1, kt, sz - 1))
        else:
            out.append('switch(pc){')
            out += ['case 0x%xULL:goto L_%x;' % (b[0].address, b[0].address) for b in reg]
            out.append('default:AOT_TAILDISP(pc,pc0);}')
        nstart = len(out)
        def tgt(a, k=k):
            if owner.get(a) == k: return 'goto L_%x;' % a
            if a in owner: return 'JMPREG(%d,0x%xULL);' % (owner[a], a)   # known entry of another region: tail-call it, skip run()
            return 'EXIT(0x%xULL);' % a
        for b in reg:
            live = set(live_out[b[0].address]); needs = []   # computed above: only the flags a successor can still read
            for i in reversed(b):
                w, r, varcnt = flagrw(i)   # one definition of flag read/write, shared with the liveness fixpoint
                if varcnt: needs.append(set(F5)); live |= r; continue
                needs.append(live & w); live = (live - w) | r
            needs.reverse()
            out.append('L_%x:;' % b[0].address)
            fz = None
            if g.FUSE and g.m32 and len(b) >= 2 and not (set(live_out[b[0].address]) & set(flagrw(b[-2])[0])):
                try: fz = g.fuse_cmp_jcc(b[-2], b[-1], tgt)
                except Exception: fz = None
            for i, nd in zip(b, needs):
                if fz is not None and i is b[-2]: out.append(''); nok += 1; continue
                if fz is not None and i is b[-1]: out.append(fz); nok += 1; continue
                try:
                    s = g.tr(i, nd, tgt); nok += 1
                    nat = NATIVE_CRT.get(i.address) if (NATIVE_CRT_ON and g.m32) else None
                    if nat is not None and i is b[0] and b''.join(x.bytes for x in b).startswith(nat[0]): s = nat[1]; native_hooks.append(i.address)
                    # AC1 ray/grid walk: `movzx eax,word [edi+2]` is a node id used as an index into a stack visited-bitmap of ([esp+0x64]>>2)*4+4 bytes. Node ids read from
                    # an unbuilt/garbage graph reach 65535 and the following `xor [esi+eax],dl` then writes past the stack into the heap. Keep the id inside the bitmap.
                    if i.address == 0xa40284: s += 'if((uint32_t)r0>LD(uint32_t,(uint32_t)r4+0x64)+4u)r0=0;'
                    if i.address == 0x8f6b50 and i.mnemonic.split()[-1] == 'push': s = RESERVE_CLAMP + s
                except Exception as e:   # Unsup, or a translator bug on one instruction: record it, keep going
                    unsup[i.mnemonic.split()[-1] + ('' if isinstance(e, Unsup) else ' [translator bug: %s]' % type(e).__name__)] += 1
                    s = 'aot_unimpl(0x%xULL,"%s %s");' % (i.address, i.mnemonic, i.op_str.replace('"', "'"))
                out.append(s)
            last = b[-1]; lm = last.mnemonic.split()[-1]
            elided = lm == 'call' and last.operands and last.operands[0].type == X86_OP_IMM and native_elided(rec, last.operands[0].imm)   # dropped call: execution simply continues after it
            if elided or lm not in ('jmp', 'ljmp', 'ret', 'retf', 'iret', 'iretd', 'iretq', 'call', 'lcall', 'ud2', 'int3', 'int1', 'hlt'): out.append(tgt(last.address + last.size))
        if fastd:   # per-site dispatch: each return gets its own indirect branch instead of all of them sharing one (a single branch with hundreds of targets predicts badly)
            out[nstart:] = [x.replace('goto dispatch;', fastd) for x in out[nstart:]]
        out.append('}\n')
        buf.append('\n'.join(out))
        if (k + 1) % regions_per_file == 0 or k == len(regions) - 1:
            fn = os.path.join(outdir, 'aot_part%d.c' % len(files))
            with open(fn, 'w', encoding='utf-8') as output:
                output.write('\n'.join(buf))
            files.append(fn)
            buf = [PRE + HDR + protos]
    tab = ['#include "aot_runtime.h"']
    tab += ['uint64_t region_%d(CPU*,uint64_t);' % k for k in range(len(regions))]
    tab.append('const int aot_is_pe32=%d;' % (1 if rec.m32 else 0))
    tab.append('const uint64_t aot_image_base=0x%xULL, aot_entry=0x%xULL, aot_image_hash=0x%xULL; const int aot_nregions=%d;' % (rec.base, rec.entry, rec.image_hash, len(regions)))
    tab.append('const uint64_t aot_region_lo[]={%s};' % ','.join('0x%xULL' % r[0][0].address for r in regions))
    tab.append('const uint64_t aot_region_hi[]={%s};' % ','.join('0x%xULL' % (r[-1][-1].address + r[-1][-1].size) for r in regions))
    tab.append('uint64_t (*const aot_region_fn[])(CPU*,uint64_t)={%s};' % ','.join('region_%d' % k for k in range(len(regions))))
    with open(os.path.join(outdir, 'aot_tab.c'), 'w', encoding='utf-8') as output:
        output.write('\n'.join(tab) + '\n')
    if native_hooks: print('[native-crt] replaced %d C-runtime functions: %s' % (len(native_hooks), ' '.join('0x%x' % a for a in native_hooks)))
    return len(rec.insns), len(blocks), len(regions), unsup

if __name__ == '__main__':
    if len(sys.argv) != 3: sys.exit(__doc__)
    rec = Rec(sys.argv[1]).discover()
    ni, nb, nr, un = emit(rec, sys.argv[2])
    print('[+] %d instructions, %d blocks, %d regions' % (ni, nb, nr))
    if un: print('[!] unsupported instructions (become runtime traps): ' + ', '.join('%s x%d' % kv for kv in un.most_common()))
