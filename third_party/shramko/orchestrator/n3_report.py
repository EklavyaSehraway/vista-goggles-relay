"""Experimental N3 readiness report (lane n3-a, train 3): read-only, behind `--experimental-n3-report`.

What it answers: which steps of our Goggles 3 install (`deploy_goggles3.deploy`) would find on this device what
they rely on. It starts from an adb connection that already exists; this program never opens adb on a DJI Goggles
N3 and never sends a DUML packet, service mode or any USB write of its own here. Order:
  1. identity from the Windows USB list only (bus name -> device_profiles code); anything that is not exactly one
     DJI Goggles N3 is refused before any adb command;
  2. the consent text, then a Y from the person;
  3. `adb devices`: no device in state `device` = one calm line and exit; more than one, or one that reports
     another known model, = refusal;
  4. the fixed read-only commands of CHECKS (every one passes `command_problems` before it is sent);
  5. the report: version line first, a verdict per check (same as Goggles 3 / differs / unknown) and the raw
     line it was read from, masked with the feedback sanitiser of lane t3-d; saved under
     %LOCALAPPDATA%/ShramkoGogglesLink/logs/ and shown on screen.
Not confirmed on goggles: nothing here has been run against a real N3.

AGPL-3.0-or-later.
"""
import os
import re
import time
from collections import namedtuple
from pathlib import Path

import device_profiles

FLAG = '--experimental-n3-report'
SAME, DIFFERS, UNKNOWN = 'same as Goggles 3', 'differs', 'unknown'
N3 = 'zv300'

TITLE = 'Shramko Goggles Link %s: N3 readiness report, read-only, nothing was written to the goggles'

CONSENT = (
    'Experimental N3 readiness report: this program opens nothing on a DJI Goggles N3 and works only when the\n'
    '  owner has already opened adb on the goggles himself; DJI Goggles N3 is not supported by this program.\n'
    '  It only reads, over the adb connection that is already open: system properties (getprop), the SELinux\n'
    '  state, the mount table, free space, a few fixed folders and files, the process list, the kernel and\n'
    '  CPU type, and whether files of this program are on the goggles. Every command comes from a fixed\n'
    '  read-only list. Nothing is written to the goggles, nothing is installed, nothing is switched on or off.\n'
    '  The report is saved on this PC and shown here; nothing is sent unless you choose to send it at the end.')
NEEDS_VERSION = ('This report needs Shramko Goggles Link version 1.5.0 or later (1.4.0 does not know %s and '
                 'starts nothing).' % FLAG)
ASK = 'Type Y and press Enter to read, or press Enter alone to stop: '
STOPPED = 'Stopped. Nothing was read from the goggles.'
NO_ADB = ('No adb device is listed, so nothing was read and nothing was sent. This program does not open adb on '
          'a DJI Goggles N3; this report works only when adb on the goggles is already open.')
NOT_WINDOWS = ('This report identifies the goggles from the Windows USB list; on this system it cannot, so nothing '
               'was read and nothing was sent.')
NO_DJI = 'No DJI Goggles N3 found on USB, so nothing was read and nothing was sent.'
NOT_N3 = ('%s found on USB. The N3 readiness report is only for a DJI Goggles N3, so this program left it as it '
          'is: no adb command, nothing sent.')
TWO_N3 = ('Two or more DJI Goggles N3 on USB. Connect one, so the report is about one device; nothing was read.')
ADB_MANY = ('adb lists more than one device, so this program cannot tell which one is the N3; nothing was read. '
            'Disconnect the others and run again.')
ADB_OTHER = ('The adb device reports itself as %s, not as a DJI Goggles N3; nothing more was read.')
ADB_NOT_N3 = ('The adb device reports ro.product.device %s, which does not name a DJI Goggles N3 (zv300): it may be '
              'another device, such as a phone. Nothing more was read.')
MODEL_FAILED = ('The first read, ro.product.device, gave no answer of the device (%s), so this program cannot tell '
                'that it is a DJI Goggles N3. Nothing more was read.')
DEADLINE_S, PROGRESS_S = 90, 10       # r22 m1: whole report at most ~90 s of reads; a progress line at most every 10 s
PROGRESS = 'Reading: %d of %d commands done, %.0f s.'
NOT_RUN_DEADLINE = 'not run: the %d s limit of the report was reached'
NOT_RUN_SILENT = 'not run: the goggles stopped answering (a read timed out)'
SERVER_OTHER = ('An adb server of another program is running on this PC (%s). This program leaves it alone, so '
                'nothing was read and nothing was sent.')

# -------------------------------------------------------------------------------------------------- whitelist
# A command is read-only when its verb is one of these and its arguments match the verb's pattern. No shell
# metacharacter at all: no redirect, pipe, chain, substitution, glob or escape can reach the goggles' shell.
READ_ONLY_VERBS = frozenset({'getprop', 'getenforce', 'mount', 'df', 'ls', 'ps', 'uname', 'cat', 'id', 'sha256sum'})
METACHARS = frozenset('|;&<>`$(){}[]*?!~\\\'"#=\n\r\t')
_PROP = r'[A-Za-z0-9._-]+'
_PATH = r'/[A-Za-z0-9._/-]+'
OUR_FILES = ('/vendor/natartos/natartos_loader.so', '/vendor/natartos/mods/hook_overlay.so',
             '/vendor/natartos/mods/hook_menu.so', '/vendor/natartos/mods/mod_zuim_eyepiece.so',
             '/vendor/natartos/apps/eyepiece/eyepiece_bridge', '/vendor/natartos/inject.sh',
             '/data/local/tmp/natartos_watchdog.sh')     # = deploy_goggles3.REMOTE values (a test keeps them equal)
ARGS = {                                   # verb -> pattern of the WHOLE argument string ('' = no arguments)
    'getprop': r'(%s)?' % _PROP,
    'getenforce': r'',
    'mount': r'',                          # no -o, no device, no target: the table only
    'df': r'-k( %s)+' % _PATH,
    'ls': r'-la?d?( %s)+' % _PATH,
    'ps': r'-A',
    'uname': r'-a',
    'cat': r'(/proc/[a-z/]+|/sys/fs/selinux/enforce)',
    'id': r'',
    'sha256sum': r'( (%s))+' % '|'.join(re.escape(p) for p in OUR_FILES),
}


def command_problems(cmd):
    """[] for a command of the read-only whitelist, else what is wrong with it (never sent then)."""
    problems = sorted({'metacharacter %r' % c for c in cmd if c in METACHARS})
    verb, _, rest = cmd.strip().partition(' ')
    if verb not in READ_ONLY_VERBS:
        problems.append('verb %r is not read-only' % verb)
    elif not re.fullmatch(ARGS[verb], rest if verb != 'sha256sum' else ' ' + rest):
        problems.append('arguments %r not allowed for %s' % (rest, verb))
    if cmd not in {c.cmd for c in CHECKS}:      # r22 m3: the patterns are wider than the table (cat /proc/kmsg)
        problems.append('not a command of the CHECKS table')
    return problems


# -------------------------------------------------------------------------------------------------- judges
# judge(out, ctx) -> (verdict, raw line). ctx: {'arch': ELF arch of goggles-mods/dist, 'sums': {remote: sha},
# 'need_kb': payload KB + spare}. "same as Goggles 3" is said only against a value our code relies on or one
# recorded on our Goggles 3; anything else is "unknown" with the line that was read.

def _lines(out):
    return [ln.rstrip() for ln in (out or '').splitlines() if ln.strip()]


def _first(out, rx=None, limit=200):
    """First non-empty line (matching rx), cut to `limit` characters for the report; limit=None keeps it whole.
    A judge that parses the line passes limit=None: on an N3 (01.00.09.00, #7) `id` is longer than 200 characters
    and the cut fell inside `context=u:r:su:s0`."""
    for ln in _lines(out):
        if rx is None or re.search(rx, ln):
            return ln.strip() if limit is None else ln.strip()[:limit]
    return '(no answer)'


def _missing(ln):
    return bool(re.search(r'No such file|not found|does not exist', ln, re.I))


def _denied(out):
    return bool(re.search(r'Permission denied', out or '', re.I))


_FAILED = re.compile(r'(?mi)^\s*(adb timed out after \d+ s|read failed: \w+|error: .+|adb: .+)$')
EMPTY_OK = frozenset({'cat /proc/iomem'})      # empty while enforcing on our Goggles 3 (2026-11-29): a real answer


def failed_read(cmd, out):
    """r22 m2: why a read gave no answer of the device (adb timeout, an adb error, an empty answer where one is
    expected), else None. Such a check is "unknown" with this reason, never "differs"."""
    m = _FAILED.search(out or '')
    if m:
        return 'read failed: ' + m.group(1).strip()[:120]
    if not (out or '').strip() and cmd not in EMPTY_OK:
        return 'read failed: empty answer'
    return None


def j_product(out, c):
    v = _first(out)
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', v):
        return UNKNOWN, v
    return (SAME if v == 'e3t_zv902' else DIFFERS), v


def j_abi(out, c):
    v = _first(out)
    want = {'aarch64': 'arm64-v8a', 'arm': 'armeabi-v7a'}.get(c.get('arch'))
    if not want or not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', v):
        return UNKNOWN, v
    return (SAME if v == want else DIFFERS), v


def j_uname(out, c):
    v = _first(out)
    machine = re.search(r'\b(aarch64|armv[0-9a-z]+|x86_64|i[3-6]86|mips\w*)\b', v)
    if not machine or not c.get('arch'):
        return UNKNOWN, v
    m = machine.group(1)
    return (SAME if (m == 'aarch64') == (c['arch'] == 'aarch64') else DIFFERS), v


def j_cpuinfo(out, c):
    # The "CPU architecture" line wins wherever it is: newer kernels (N3 01.00.09.00, #7) list "processor : 0" per
    # core first. Without it, a Processor line with a name (not a core number), Hardware or model name is shown.
    v = _first(out, r'(?i)^CPU architecture\s*:')
    if v == '(no answer)':
        v = _first(out, r'(?i)^(Processor\s*:\s*[^\s\d]|Hardware\s*:|model name\s*:)')
    if re.search(r'(?i)CPU architecture\s*:\s*8|AArch64', v) and c.get('arch') == 'aarch64':
        return SAME, v
    return UNKNOWN, v


def j_firmware(out, c):
    known = c.get('known_builds') or {}
    for ln in _lines(out):
        m = re.match(r'\s*\[([^\]]*)\]:\s*\[([^\]]*)\]', ln)
        if m and 'version' in m.group(1) and re.fullmatch(r'\d{2}\.\d{2}\.\d{4}', m.group(2).strip()):
            return (SAME if m.group(2).strip() in known else DIFFERS), ln.strip()
    return UNKNOWN, '(no property with "version" and a NN.NN.NNNN value)'


def j_getenforce(out, c):
    v = _first(out)
    return {'enforcing': SAME, 'permissive': DIFFERS}.get(v.lower(), UNKNOWN), v


def j_enforce_file(out, c):
    v = _first(out)
    return {'1': SAME, '0': DIFFERS}.get(v, UNKNOWN), v


def j_iomem(out, c):
    if re.search(r'Kernel data', out or ''):
        return SAME, _first(out, r'Kernel data')
    if _denied(out) or not (out or '').strip():
        return SAME, _first(out) + ' (unreadable while enforcing, as on our Goggles 3 on 2026-11-29)'
    return UNKNOWN, _first(out)


def j_char_dev(out, c):
    v = _first(out)
    if v.startswith('c'):
        return SAME, v
    return (DIFFERS if _missing(v) else UNKNOWN), v


def j_root(out, c):
    v = _first(out)
    m = re.search(r'\buid=(\d+)', v)
    if not m:
        return UNKNOWN, v
    return (SAME if m.group(1) == '0' else DIFFERS), v


def j_context(out, c):
    v = _first(out, limit=None)
    m = re.search(r'\bcontext=(\S+)', v)
    if not m:
        return UNKNOWN, v[:200]
    return (SAME if m.group(1) == 'u:r:su:s0' else DIFFERS), ('context=' + m.group(1))[:200]


def _each_path(out, paths):
    """{path: line} of `ls -la` output per path (missing paths give their error line)."""
    seen = {}
    for ln in _lines(out):
        for p in paths:
            if ln.rstrip().endswith(p) or (p + ':') in ln or ln.rstrip().endswith(p + ' ->') or (' %s ->' % p) in ln:
                seen.setdefault(p, ln.strip()[:200])
    return seen


def _present(ln):
    return bool(ln) and not _missing(ln) and not _denied(ln) and ln[:1] in '-lcdbps'


def j_one_file(out, c):
    v = _first(out)
    if _present(v):
        return SAME, v
    return (DIFFERS if _missing(v) else UNKNOWN), v


def j_dir(out, c):
    v = _first(out)
    if v.startswith('d'):
        return SAME, v
    return (DIFFERS if _missing(v) else UNKNOWN), v


def j_any_of(paths):
    def judge(out, c):
        seen = _each_path(out, paths)
        found = [p for p in paths if _present(seen.get(p, ''))]
        if found:
            return SAME, 'present: ' + ', '.join(found)
        return UNKNOWN, 'not at ' + ', '.join(paths)
    return judge


def j_all_of(paths, alt=()):
    """Every path (or its counterpart in `alt`, same index) present: same; otherwise unknown with the missing ones,
    because where our Goggles 3 keeps them beyond these paths is not recorded."""
    def judge(out, c):
        seen = _each_path(out, list(paths) + list(alt))
        missing = [p for i, p in enumerate(paths)
                   if not _present(seen.get(p, '')) and not (alt and _present(seen.get(alt[i], '')))]
        if not missing:
            return SAME, 'all present'
        return UNKNOWN, 'missing: ' + ', '.join(missing)
    return judge


def j_service(out, c):
    v = _first(out)
    if v == 'running':
        return SAME, v
    return (DIFFERS if v in ('(no answer)', 'stopped') else UNKNOWN), v


def j_glasses_ps(out, c):
    ln = [x for x in _lines(out) if re.search(r'\bdji_glasses\b', x)]
    if ln:
        return SAME, ln[0].strip()[:200]
    return (DIFFERS if len(_lines(out)) > 3 else UNKNOWN), '(no dji_glasses in %d lines)' % len(_lines(out))


def _vendor_line(out):
    for ln in _lines(out):
        t = ln.split()
        if (len(t) >= 6 and t[1] == 'on' and t[2] == '/vendor') or (len(t) >= 4 and t[1] == '/vendor'):
            return ln.strip(), t
    return None, None


def j_vendor_dm(out, c):
    ln, t = _vendor_line(out)
    if ln is None:
        return DIFFERS, '(no /vendor line in the mount table)'
    dm = t[0].startswith(('/dev/block/dm-', '/dev/block/mapper/', '/dev/dm-'))
    return (DIFFERS if dm else SAME), ln[:200]


def j_vendor_ro(out, c):
    ln, t = _vendor_line(out)
    if ln is None:
        return UNKNOWN, '(no /vendor line in the mount table)'
    opts = t[5].strip('()') if t[1] == 'on' else t[3]
    first = opts.split(',')[0]
    return {'ro': SAME, 'rw': DIFFERS}.get(first, UNKNOWN), ln[:200]


def j_acct(out, c):
    for ln in _lines(out):
        t = ln.split()
        if '/acct' in t:
            ok = 'cgroup' in t and 'cpuacct' in ln
            return (SAME if ok else DIFFERS), ln.strip()[:200]
    return DIFFERS, '(no /acct line in the mount table)'


def _avail_kb(out, mount_point):
    for ln in _lines(out):
        t = ln.split()
        if len(t) >= 6 and t[-1] == mount_point and t[3].isdigit():
            return int(t[3]), ln.strip()
    return None, _first(out)


def j_free(mount_point, key):
    def judge(out, c):
        kb, ln = _avail_kb(out, mount_point)
        need = c.get(key)
        if kb is None or not need:
            return UNKNOWN, ln
        return (SAME if kb >= need else DIFFERS), '%s (needed %d KB)' % (ln, need)
    return judge


def j_ours_absent(out, c):
    v = _first(out)
    if _missing(v):
        return SAME, v + ' (as on a Goggles 3 before the first install)'
    return UNKNOWN, v


def j_ours_sha(out, c):
    sums = c.get('sums') or {}
    got = {}
    for ln in _lines(out):
        m = re.match(r'([0-9a-f]{64})\s+(\S+)', ln.strip())
        if m:
            got[m.group(2)] = m.group(1)
    if re.search(r'sha256sum: (not found|inaccessible)|: not found', out or '') and not got:
        return DIFFERS, _first(out)
    if not got:
        if all(_missing(x) for x in _lines(out)) and _lines(out):
            return SAME, 'sha256sum answers; none of our files on the goggles'
        return UNKNOWN, _first(out)
    bad = [p for p, h in got.items() if sums.get(p) and sums[p] != h]
    if bad:
        return DIFFERS, 'not our build: ' + ', '.join(bad)
    return SAME, 'our files found, hashes as in SHA256SUMS.txt: %d' % len(got)


def j_net_tcp(out, c):
    if re.search(r'local_address', out or ''):
        return SAME, _first(out, r'local_address')
    return UNKNOWN, _first(out)


# -------------------------------------------------------------------------------------------------- the table
Check = namedtuple('Check', 'key cmd step judge')
_LIBS = ('libduml_frwk.so', 'libduml_hal.so', 'libduml_vcodec.so', 'libavcodec.so', 'libavutil.so')
_SYS_LIBS = tuple('/system/lib64/' + n for n in _LIBS)
_VEN_LIBS = tuple('/vendor/lib64/' + n for n in _LIBS)
_BUSYBOX = ('/system/bin/busybox', '/system/xbin/busybox', '/vendor/bin/busybox')
_TOOLS = ('/system/bin/sh', '/system/bin/setsid', '/system/bin/pidof', '/system/bin/start', '/system/bin/stop')

CHECKS = (
    Check('model', 'getprop ro.product.device',
          'model gate (rule 2): deploy, uninstall and stop go on only for ro.product.device e3t_zv902', j_product),
    Check('abi', 'getprop ro.product.cpu.abi',
          'receiver files in goggles-mods/dist are built for this CPU architecture (ELF of natartos_loader.so)', j_abi),
    Check('kernel', 'uname -a', 'same: the kernel machine type our receiver files need', j_uname),
    Check('cpu', 'cat /proc/cpuinfo', 'same: CPU architecture line', j_cpuinfo),
    Check('firmware', 'getprop',
          '[1/6] SELinux switch: firmware in KNOWN_BUILDS uses the known address, any other the structural search',
          j_firmware),
    Check('selinux', 'getenforce', '[1/6] Goggles 3 starts Enforcing; the install switches it to permissive',
          j_getenforce),
    Check('selinux_file', 'cat /sys/fs/selinux/enforce', '[1/6] the same state from the kernel file (selinux_read)',
          j_enforce_file),
    Check('iomem', 'cat /proc/iomem',
          '[1/6] the structural search takes the "Kernel data" range from /proc/iomem', j_iomem),
    Check('devmem', 'ls -la /dev/mem', '[1/6] the one SELinux byte is read and written through /dev/mem',
          j_char_dev),
    Check('root', 'id', 'every step runs in a root adb shell (uid 0)', j_root),
    Check('context', 'id', 'the root adb shell of our Goggles 3 runs as u:r:su:s0', j_context),
    Check('busybox', 'ls -la %s' % ' '.join(_BUSYBOX),
          'devmem, dd and pkill run as busybox applets (SELinux switch, stale receiver)', j_any_of(_BUSYBOX)),
    Check('tools', 'ls -la %s' % ' '.join(_TOOLS),
          'inject.sh and the watchdog need sh, setsid, pidof, start and stop', j_all_of(_TOOLS)),
    Check('glasses_bin', 'ls -la /system/bin/dji_glasses',
          '[5/6] inject.sh restarts /system/bin/dji_glasses -g -f with LD_PRELOAD', j_one_file),
    Check('glasses_rc', 'ls -la /system/etc/init/dji_glasses.rc',
          'stop: restore_stock_ui brings the init service dji_glasses back (start dji_glasses)', j_one_file),
    Check('glasses_svc', 'getprop init.svc.dji_glasses',
          'the stock screen program runs as the init service dji_glasses (UI_STATE, watchdog verdict)', j_service),
    Check('glasses_ps', 'ps -A', '[5/6] inject.sh stops the running dji_glasses and starts its own', j_glasses_ps),
    Check('vendor_dm', 'mount', 'rule 5: /vendor is in the mount table and not a dm (verity) device', j_vendor_dm),
    Check('vendor_ro', 'mount', '[2/6] /vendor starts read-only and goes back to ro after the pushes', j_vendor_ro),
    Check('acct', 'mount',
          'watchdog leaves adbd\'s group through /acct/cgroup.procs only when /acct is a cgroup mount with cpuacct',
          j_acct),
    Check('vendor_free', 'df -k /vendor', '[3/6] the payload plus 1 MB spare must fit on /vendor',
          j_free('/vendor', 'need_kb')),
    Check('tmp_dir', 'ls -lad /data/local/tmp', 'the watchdog and the logs live in /data/local/tmp', j_dir),
    Check('tmp_free', 'df -k /data/local/tmp', 'room for the watchdog and its logs in /data (1 MB)',
          j_free('/data', 'tmp_kb')),
    Check('ours_dir', 'ls -lad /vendor/natartos', '[2/6] our folders are created; absent before the first install',
          j_ours_absent),
    Check('ours_sha', 'sha256sum %s' % ' '.join(OUR_FILES),
          '[3/6] push_verified checks every pushed file with sha256sum on the goggles', j_ours_sha),
    Check('libs', 'ls -la %s' % ' '.join(_SYS_LIBS + _VEN_LIBS),
          '[6/6] eyepiece_bridge links DJI libraries libduml_frwk/hal/vcodec, libavcodec, libavutil',
          j_all_of(_SYS_LIBS, _VEN_LIBS)),
    Check('linker', 'ls -la /system/bin/linker64', 'our 64-bit receiver files load through /system/bin/linker64',
          j_one_file),
    Check('net_tcp', 'cat /proc/net/tcp', '[6/6] the bridge listen check reads /proc/net/tcp', j_net_tcp),
)


# -------------------------------------------------------------------------------------------------- identity
def usb_devices():
    """[(bus name, code)] of the DJI devices on USB from Windows PnP data (nothing opened or sent), None off Windows."""
    if os.name != 'nt':
        return None
    import winpnp
    return [(d.get('bus_name') or '', d.get('code')) for d in winpnp.dji_devices()]


def refuse_before_adb(usb):
    """None when exactly one DJI device is on USB and it is a DJI Goggles N3; otherwise the refusal text."""
    if usb is None:
        return NOT_WINDOWS
    if not usb:
        return NO_DJI
    for name, code in usb:
        if code != N3:
            shown = device_profiles.lookup(code).name if code else 'The DJI device %s' % (name or '(no name)')
            return NOT_N3 % shown
    return TWO_N3 if len(usb) > 1 else None


def pick_adb(rows):
    """(serial, transport) of the one adb device, None when none is listed, or a refusal text."""
    ready = [r for r in rows or () if len(r) >= 2 and r[1] == 'device']
    if not ready:
        return None
    if len(ready) > 1:
        return ADB_MANY
    serial, _, desc = (list(ready[0]) + [''])[:3]
    code = device_profiles.code_of(desc)
    if code and code != N3:
        return ADB_OTHER % device_profiles.lookup(code).name
    m = re.search(r'\btransport_id:(\d+)', desc or '')
    return serial, (m.group(1) if m else None)


# -------------------------------------------------------------------------------------------------- context
def dist_arch(dist=None):
    """ELF machine of our loader in goggles-mods/dist: 'aarch64', 'arm' or None."""
    try:
        import deploy_goggles3 as dg
        b = (Path(dist or dg.DIST) / 'natartos_loader.so').read_bytes()[:20]
    except Exception:  # noqa: BLE001
        return None
    if b[:4] != b'\x7fELF':
        return None
    return {0xB7: 'aarch64', 0x28: 'arm'}.get(b[18] | b[19] << 8)


def default_ctx():
    c = {'arch': dist_arch(), 'sums': {}, 'need_kb': None, 'tmp_kb': 1024, 'known_builds': {}}
    try:
        import deploy_goggles3 as dg
        c['known_builds'] = dict(dg.KNOWN_BUILDS)
        c['need_kb'] = dg.payload_kb() + dg.VENDOR_SPARE_KB
        sums = dg.verify_dist()
        c['sums'] = {dg.REMOTE[n]: h for n, h in sums.items() if n in dg.REMOTE}
    except (Exception, SystemExit):  # noqa: BLE001 - a damaged dist leaves those checks "unknown", never stops the report
        pass
    return c


# -------------------------------------------------------------------------------------------------- reads
def read_all(adb, ctx, timeout=20, *, deadline=DEADLINE_S, clock=time.monotonic, say=None, every=PROGRESS_S):
    """[(check, verdict, raw)], or (None, refusal) when the first read names another known model. Read-only:
    each distinct command is sent once, and only after command_problems() found nothing.
    r22 m1: one deadline for all reads (each read gets at most what is left of it), and after a read that timed out
    nothing more is sent; the checks not read are "unknown" with NOT_RUN. A progress line at most every `every` s."""
    outs, rows = {}, []
    start = last = clock()
    stop = None
    distinct = len({c.cmd for c in CHECKS})
    for chk in CHECKS:
        if chk.cmd not in outs and stop is None:
            left = deadline - (clock() - start)
            if left < 1:
                stop = NOT_RUN_DEADLINE % deadline
            elif say and clock() - last >= every:
                last = clock()
                say(PROGRESS % (len(outs), distinct, last - start))
        if stop is not None and chk.cmd not in outs:
            rows.append((chk, UNKNOWN, stop))
            continue
        if chk.cmd not in outs:
            if command_problems(chk.cmd):
                outs[chk.cmd] = None
            else:
                try:
                    outs[chk.cmd] = adb.shell(chk.cmd, timeout=max(1, min(timeout, int(left))))
                except Exception as e:  # noqa: BLE001 - one failed read is one "unknown"
                    outs[chk.cmd] = 'read failed: %s' % type(e).__name__
                if re.search(r'adb timed out after', outs[chk.cmd] or ''):
                    stop = NOT_RUN_SILENT
        out = outs[chk.cmd]
        if out is None:
            rows.append((chk, UNKNOWN, 'not sent: not in the read-only whitelist'))
            continue
        failed = failed_read(chk.cmd, out)
        if failed:
            verdict, raw = UNKNOWN, failed
        else:
            try:
                verdict, raw = chk.judge(out, ctx)
            except Exception as e:  # noqa: BLE001
                verdict, raw = UNKNOWN, 'could not be judged: %s' % type(e).__name__
        rows.append((chk, verdict, raw))
        if chk.key == 'model':       # r22 F1: the model is checked before the rest; only a zv300 goes on
            if failed:
                return None, MODEL_FAILED % clean(failed)
            code = device_profiles.code_of(raw)
            if code != N3:
                if code:
                    return None, ADB_OTHER % device_profiles.lookup(code).name
                return None, ADB_NOT_N3 % repr(clean(raw)[:64])
    return rows, None


_CTRL = re.compile(r'[\x00-\x1f\x7f-\x9f]')


def clean(text):
    """r22 F3: device text with every control character (ESC, BEL, CR, C1) replaced, so a terminal escape sequence
    read from the goggles never reaches the console or the report raw."""
    return _CTRL.sub('?', str(text).replace('\t', ' '))


# -------------------------------------------------------------------------------------------------- adb server
def adb_server_version(port=None, timeout=2.0):
    """r22 F2: version of the adb server already listening on 127.0.0.1 (ANDROID_ADB_SERVER_PORT or 5037), asked
    with the read-only `host:version` request: an int; None when nothing listens; -1 when what answers is not one."""
    import socket
    try:
        port = int(port or os.environ.get('ANDROID_ADB_SERVER_PORT') or 5037)
    except ValueError:
        return -1
    try:
        s = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    except OSError:
        return None
    data = b''
    try:
        s.sendall(b'000chost:version')
        while len(data) < 12:
            chunk = s.recv(12 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError:
        return -1
    finally:
        s.close()
    try:
        return int(data[8:12], 16) if data[:4] == b'OKAY' and len(data) == 12 else -1
    except ValueError:
        return -1


def client_version(adb_path):
    """The server version our adb client wants (`adb version`: 1.0.<N>), None when it cannot be told."""
    import subprocess
    try:
        out = subprocess.run([adb_path, 'version'], capture_output=True, text=True, timeout=10,
                             creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)).stdout or ''
    except (OSError, subprocess.SubprocessError, TypeError):
        return None
    m = re.search(r'version \d+\.\d+\.(\d+)', out)
    return int(m.group(1)) if m else None


def server_problem(adb):
    """None when our adb client may run `adb devices`: no server runs (adb starts its own, as for the Goggles 3), or
    the running one has our client's version. Otherwise the refusal: an adb client of another version kills and
    restarts the server it finds, and that server belongs to another program."""
    if os.environ.get('ADB_SERVER_SOCKET'):     # r22 m5: a server elsewhere than 127.0.0.1, which the probe cannot see
        return SERVER_OTHER % 'ADB_SERVER_SOCKET is set'
    running = adb_server_version()
    if running is None:
        return None
    if running < 0:
        return SERVER_OTHER % 'something that is not an adb server answers on its port'
    mine = client_version(getattr(adb, 'adb', None))
    if mine != running:
        return SERVER_OTHER % ('version %d, this program\'s adb wants %s' % (running, mine if mine else 'unknown'))
    return None


_SECRET_PROP = re.compile(r'(\[[^\]]*(?:serial|sn|mac|addr|imei|uuid|ssid)[^\]]*\]:\s*\[)([^\]]+)(\])', re.I)


def mask(text, fctx=None, secrets=()):
    """The feedback sanitiser of lane t3-d (serials, MAC, IP, user, host, paths: salted hash), and before it the
    values of properties whose name says serial, MAC or address."""
    import feedback
    fctx = fctx or feedback.make_ctx()
    for s in secrets:
        if s and len(s) >= 4:
            text = text.replace(s, fctx.h(s))
    text = _SECRET_PROP.sub(lambda m: m.group(1) + fctx.h(m.group(2)) + m.group(3), text)
    return feedback.sanitise(text, fctx)


def render(version, serial, rows, when):
    counts = {v: sum(1 for _, x, _ in rows if x == v) for v in (SAME, DIFFERS, UNKNOWN)}
    out = [TITLE % version,
           'Experimental: DJI Goggles N3 is not supported. Not confirmed on goggles. Made %s.' % when,
           NEEDS_VERSION,
           'adb device: %s' % serial,
           'For each thing a step of the Goggles 3 install relies on: verdict, then the line that was read.',
           'Nothing beyond what was read is concluded here. Totals: %d same as Goggles 3, %d differs, %d unknown.'
           % (counts[SAME], counts[DIFFERS], counts[UNKNOWN])]
    not_run = [chk.key for chk, _, raw in rows if raw.startswith('not run:')]
    if not_run:
        out.append('Not run (%s): %s.' % (next(raw for _, _, raw in rows if raw.startswith('not run:'))[9:],
                                          ', '.join(not_run)))
    out.append('')
    for i, (chk, verdict, raw) in enumerate(rows, 1):
        out += ['%2d. %-14s %s' % (i, chk.key, verdict.upper() if verdict == DIFFERS else verdict),
                '    step: %s' % chk.step,
                '    read: %s  ->  %s' % (chk.cmd if len(chk.cmd) < 70 else chk.cmd[:67] + '...', clean(raw))]
    return '\n'.join(out) + '\n'


def logs_dir(env=None):
    env = os.environ if env is None else env
    return Path(env.get('LOCALAPPDATA') or Path.home()) / 'ShramkoGogglesLink' / 'logs'


def run(usb, make_adb, ask, say, version, *, ctx=None, fctx=None, folder=None, now=None, server_check=server_problem,
        clock=time.monotonic, deadline=DEADLINE_S):
    """The whole mode. Returns (rc, saved report path or None). Nothing reaches adb before refuse_before_adb and the
    consent; nothing but whitelisted reads reaches the goggles at all."""
    why = refuse_before_adb(usb)
    if why:
        say(why)
        return 1, None
    say(CONSENT)
    try:
        answer = ask(ASK)
    except (EOFError, KeyboardInterrupt):
        answer = ''
    if (answer or '').strip().lower() not in ('y', 'yes'):
        say(STOPPED)
        return 0, None
    adb = make_adb()
    why = server_check(adb)          # r22 F2: before `adb devices`, which would kill a server of another version
    if why:
        say(why)
        return 1, None
    picked = pick_adb(adb.devices())
    if picked is None:
        say(NO_ADB)
        return 0, None
    if isinstance(picked, str):
        say(picked)
        return 1, None
    adb.serial, adb.transport = picked
    rows, why = read_all(adb, ctx if ctx is not None else default_ctx(), deadline=deadline, clock=clock, say=say)
    if why:
        say(why)
        return 1, None
    t = now if now is not None else time.time()
    text = mask(render(version, picked[0], rows, time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t))), fctx,
                secrets=(picked[0],))
    path = Path(folder or logs_dir()) / ('n3-readiness-%s.txt' % time.strftime('%Y%m%d-%H%M%S', time.localtime(t)))
    import feedback
    feedback._atomic_write(path, text.encode('utf-8'))
    for ln in text.splitlines():
        say(ln)
    say('Saved on this PC: %s' % path)
    return 0, path
