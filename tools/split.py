#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Links the split layout of Apple's libSystem (/usr/lib/system/libsystem_*.dylib, re-exported by /usr/lib/libSystem.B.dylib)
# from the objects tools/build.sh made.   split.py LD NM OUT WORK EXPORTS DYLD_OBJECT_OR_ARCHIVE...
# WORK/split/<library>/*.o are the objects of each library.  Every object goes in, except one that needs a symbol nothing in
# the set defines (dyld would refuse to load the library): it is left out and reported in WORK/split/left-out.txt.
# A library exports what it defines of Apple's list (exports/<library>.exp) and what its siblings import from it.
import glob, os, subprocess, sys

ld, nm, out, work, exports = sys.argv[1:6]
dyldin = sys.argv[6:]		# libdyld.dylib is linked from these (its own parts, and libdsup.a on demand)
S = os.path.join(work, 'split')
LIBS = ['libsystem_kernel', 'libsystem_platform', 'libsystem_pthread', 'libsystem_malloc', 'libsystem_c', 'libsystem_blocks', 'libsystem_info', 'libsystem_m']
# Symbols that live in libraries outside this set (Apple's libSystem.B re-exports libdispatch and libxpc; the utmpx objects of Libc and the asl calls of Libinfo want libsystem_asl).  An object that
# needs them is kept, and each library is linked with a *weak* two-level reference to the library that has them (a stub .tbd made from the names
# used; LC_LOAD_WEAK_DYLIB): a root that lacks the library still loads (the call then finds a null address), a root that has it binds as Apple's.
# Off unless PEAR_EXTERNAL=1: a root that has no libxpc must not run code that calls into it (a weak import is a null address), so by default an
# object that needs one of them is left out.
EXTERNAL_LIBS = [('/usr/lib/system/libdispatch.dylib', ('_dispatch_', '_os_release', '_os_retain')),
                 ('/usr/lib/system/libxpc.dylib', ('_xpc_', '__xpc_', '_bootstrap_')),
                 ('/usr/lib/system/libsystem_notify.dylib', ('_notify_',)),
                 ('/usr/lib/system/libsystem_asl.dylib', ('_asl_',)),
                 ('/usr/lib/system/libmacho.dylib', ('_getsectiondata', '_getsegmentdata')),
                 ('/usr/lib/system/libsystem_trace.dylib', ('_os_log_pack_send_and_compose',))]
if os.environ.get('PEAR_EXTERNAL') != '1':
    EXTERNAL_LIBS = []
EXTERNAL = tuple(p for _, ps in EXTERNAL_LIBS for p in ps)
LINKER = ('___dso_handle', 'dyld_stub_binder', '__mh_dylib_header')

def symbols(path):
    d, u = set(), set()
    for line in subprocess.run([nm, '-g', '-P', path], capture_output=True, text=True, check=True).stdout.splitlines():
        p = line.split()
        if len(p) < 2:
            continue
        if p[1] == 'U':
            u.add(p[0])
        elif p[1] not in ('w', 'v'):
            d.add(p[0])
    return d, u

def read(path):
    return {l.strip() for l in open(path) if l.strip() and not l.startswith('#')}

def dyldlink(siblings):
    cmd = [ld, '-arch', 'x86_64', '-platform_version', 'macos', '14.0', '14.0', '-dylib', '--error-limit=0', '-install_name',
           '/usr/lib/system/libdyld.dylib', '-undefined', 'dynamic_lookup',
           # src/libsystem/dyld_extra.cpp's operators are libdyld's own (Apple's exports no such names)
           *[x for n in ('__Znwm', '__ZdlPv', '__ZdlPvm', '___cxa_pure_virtual', '_ccdigest_*', '_ccsha*', '_cc_clear') for x in ('-unexported_symbol', n)], '-o', os.path.join(out, 'usr/lib/system/libdyld.dylib')]
    p = subprocess.run(cmd + dyldin + siblings, capture_output=True, text=True)
    if p.returncode:
        sys.exit('link libdyld failed:\n' + p.stderr[-3000:])

def dyldweak():
    """libdyld calls libdispatch (another process's images, snapshots): weak, so that a root without it still loads libdyld"""
    names = sorted(x for x in dyldund if x.startswith(('_dispatch_', '__dispatch_')))
    if not names:
        return []
    t = os.path.join(S, 'ext', 'libdyld', 'libdispatch.tbd')
    os.makedirs(os.path.dirname(t), exist_ok=True)
    open(t, 'w').write("--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '/usr/lib/system/libdispatch.dylib'\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ %s ]\n...\n" % ', '.join(names))
    return ['-weak_library', t]

dyldlink([])
dylddef, dyldund = symbols(os.path.join(out, 'usr/lib/system/libdyld.dylib'))
objs = {l: {o: symbols(o) for o in sorted(glob.glob(os.path.join(S, l, '*.o')))} for l in LIBS}
left = []
while True:
    have = set(LINKER) | dylddef
    for l in LIBS:
        for d, _ in objs[l].values():
            have |= d
    bad = []
    for l in LIBS:
        for o, (d, u) in objs[l].items():
            # a name without '_' is an unused .globl of an assembler file (libsyscall's SYS.h), not a reference
            miss = sorted(s for s in u - have if s.startswith('_') and not s.startswith(('section$', 'segment$')) and not s.startswith(EXTERNAL))
            if miss:
                bad.append((l, o, miss))
    if not bad:
        break
    if not left:        # the symbols nothing defines at all (the rest of the report follows from these)
        miss = {}
        for l, o, m in bad:
            for s in m:
                miss.setdefault(s, []).append(os.path.basename(o))
        open(os.path.join(S, 'missing.txt'), 'w').write(''.join('%s: %s\n' % (s, ' '.join(v[:4])) for s, v in sorted(miss.items())))
    for l, o, miss in bad:
        del objs[l][o]
        left.append('%s %s needs %s' % (l, os.path.basename(o), ' '.join(miss[:6])))
open(os.path.join(S, 'left-out.txt'), 'w').write(''.join(x + '\n' for x in sorted(left)))

defined = {l: set().union(*[d for d, _ in objs[l].values()]) for l in LIBS}
wanted = set().union(*[u for l in LIBS for _, u in objs[l].values()])
apple = {l: read(os.path.join(exports, l + '.exp')) for l in LIBS}
exp = {}
for l in LIBS:
    imports = set().union(*[u for _, u in objs[l].values()]) if objs[l] else set()
    exp[l] = set(defined[l] & apple[l])
for l in LIBS:
    for _, u in objs[l].values():
        for s in u - defined[l]:
            if any(s in exp[m] for m in LIBS if m != l):
                continue
            for m in LIBS:
                if s in defined[m]:
                    exp[m].add(s)
                    break
for s in dyldund:
    for m in LIBS:
        if s in defined[m]:
            exp[m].add(s)
            break
for s in sorted(x for x in dyldund - set().union(*defined.values()) - set(LINKER) if not x.startswith(('_dispatch_', '__dispatch_'))):
    print('libdyld needs, nothing has:', s)
alias = {}   # l: [(original, alias)]: Apple's -alias_list (WORK/split/<library>.alias); an alias is exported when its original is defined
for l in LIBS:
    f = os.path.join(S, l + '.alias')
    alias[l] = [tuple(x.split()) for x in open(f)] if os.path.exists(f) else []
    alias[l] = [(o, a) for o, a in alias[l] if o in defined[l] and a not in defined[l]]
    exp[l] |= {a for _, a in alias[l]}
for l in LIBS:
    open(os.path.join(S, l + '.list'), 'w').write(''.join(s + '\n' for s in sorted(exp[l])))

def path(l):
    return os.path.join(out, 'usr/lib/system', l + '.dylib')

def weak_libs(l):
    """stub .tbd files for the external libraries that objs[l] reference; returns the linker options"""
    used = set().union(*[u for _, u in objs[l].values()]) - defined[l] if objs[l] else set()
    opts = []
    for inst, prefixes in EXTERNAL_LIBS:
        names = sorted(x for x in used if x.startswith(prefixes) and not any(x in defined[m] for m in LIBS))
        if not names:
            continue
        t = os.path.join(S, 'ext', l, os.path.basename(inst).replace('.dylib', '.tbd'))
        os.makedirs(os.path.dirname(t), exist_ok=True)
        open(t, 'w').write("--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '%s'\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ %s ]\n...\n" % (inst, ', '.join(names)))
        opts += ['-weak_library', t]
    return opts

def link(l, siblings, final):
    cmd = [ld, '-arch', 'x86_64', '-platform_version', 'macos', '14.0', '14.0', '-dylib', '--error-limit=0',
           '-install_name', '/usr/lib/system/%s.dylib' % l, '-compatibility_version', '1', '-o', path(l),
           '-exported_symbols_list', os.path.join(S, l + '.list'), '-undefined', 'dynamic_lookup'] + [x for o, a in alias[l] for x in ('-alias', o, a)] + sorted(objs[l]) + siblings + (weak_libs(l) if final else [])
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode:
        sys.exit('link %s failed:\n%s' % (l, p.stderr[-3000:]))

# two passes: the libraries need each other, so first without, then against one another (two-level names, as Apple's)
for l in LIBS:
    link(l, [], False)
import shutil
stub = os.path.join(S, 'pass1')
os.makedirs(stub, exist_ok=True)
for l in LIBS:
    shutil.copy(path(l), stub)
for l in LIBS:
    used = set().union(*[u for _, u in objs[l].values()]) - defined[l]
    link(l, [os.path.join(stub, m + '.dylib') for m in LIBS if m != l and used & exp[m]] +
         ([os.path.join(out, 'usr/lib/system/libdyld.dylib')] if used & dylddef else []), True)
dyldlink([path(l) for l in LIBS] + dyldweak())

cmd = [ld, '-arch', 'x86_64', '-platform_version', 'macos', '14.0', '14.0', '-dylib', '--error-limit=0',
       '-install_name', '/usr/lib/libSystem.B.dylib', '-compatibility_version', '1', '-current_version', '1356',
       '-undefined', 'dynamic_lookup',	# init.o's weak references to libdispatch and libxpc (re-exported later by umbrella.sh)
       '-o', os.path.join(out, 'usr/lib/libSystem.B.dylib')] + sorted(glob.glob(os.path.join(S, 'libSystem.B', '*.o')))
for l in LIBS + ['libdyld']:
    cmd += ['-reexport_library', path(l)]
p = subprocess.run(cmd, capture_output=True, text=True)
if p.returncode:
    sys.exit('link libSystem.B failed:\n' + p.stderr[-4000:])

report = []
for l in LIBS:
    got = subprocess.run([nm, '-g', '-U', '-j', path(l)], capture_output=True, text=True).stdout.split()
    report.append('%-20s %4d of %4d exports of Apple\'s (%d more for its siblings)' %
                  (l, len(set(got) & apple[l]), len(apple[l]), len(set(got) - apple[l])))
report.append('objects left out: %d (see split/left-out.txt)' % len(left))
open(os.path.join(S, 'coverage.txt'), 'w').write('\n'.join(report) + '\n')
print('\n'.join(report))
