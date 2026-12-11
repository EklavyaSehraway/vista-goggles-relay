"""Report a problem straight from the program (lane t3-d, stage d1.1): the core, no launcher code.

Pieces (the launcher, part d1.3, calls them; this module never imports the launcher, never reads stdin and starts no
thread on import):
  sanitise(text, ctx)            every string of a report passes here, on this PC, before any preview or send
  collect(log_path, ...)         -> Bundle: the five consent groups of fb17 section 3 from a run log and facts
  Report(bundle).write_preview() -> a NEW text file per change; its bytes are exactly the body that S sends
  send(path, ...)                -> SendResult; never raises, bounded in time, queues on network trouble
  queue_flush(...) / queue_flush_async(...)  the offline queue (max 3, 14 days) at the next start
  RunState                       run.state = `running <log>` / `clean` / `trouble <log>`, atomic writes

Privacy (rule 2 of the project): nothing leaves the PC without S on a preview the person saw; groups 1-3 are
pre-ticked only because they are technical and masked; group 4 (program in front) and group 5 (note, e-mail) never.
The per-report salt is never stored or sent.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

SITE = 'https://drony-bydgoszcz.flyreelstudio.eu'
ENDPOINT = SITE + '/api/app-report'          # the one site URL; tests pass their own local url
SCHEMA = 1
PAGE = 'goggles-app'
TRIGGERS = ('error', 'trouble', 'user', 'unclean')

SEND_TIMEOUT_S = 15.0         # one send, total (connect + upload + answer), interactive after S
FLUSH_TIMEOUT_S = 15.0        # the whole queue flush at start (ADV-19 m5)
QUEUE_MAX = 3
QUEUE_DAYS = 14
PREVIEW_DAYS = 14
WIRE_MAX = 512 * 1024         # gzip on the wire
BODY_MAX = 4 * 1024 * 1024    # inflated
LOG_FULL_MAX = 2 * 1024 * 1024
LOG_HEAD, LOG_TAIL = 500, 5000
LINE_MAX = 1000
LINES_MAX = 30000
TIMELINE_MAX = 5000
NOTE_MAX = 2000
CONTACT_MAX = 200

GROUPS = {
    1: 'Run log and picture timeline',
    2: 'PC: Windows, graphics, monitors, USB',
    3: 'Goggles: model, firmware, state at the end',
    4: 'Program in front when the picture stopped',
    5: 'A note or an e-mail',
}
GROUP_KEYS = {          # diagnostics keys of each group (APP_DIAG_KEYS of the site, plus `run`)
    1: ('run', 'runLog', 'prevLog', 'timeline', 'events'),
    2: ('pc', 'usb'),
    3: ('goggles', 'watchdog', 'refusal'),
    4: ('foreground',),
}
DEFAULT_TICKED = frozenset({1, 2, 3})     # lead decision 4 / ADV-19 B2: 4 and 5 are never pre-ticked
PHASE = 'setup'     # ADV-19 B3: set by the launcher (setup, stream, ended); goggles reads (d2) only when `ended`


# ---------------------------------------------------------------- paths

def base_dir(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get('LOCALAPPDATA') or Path.home()) / 'ShramkoGogglesLink'


def reports_dir(base: Path | None = None) -> Path:
    return (base or base_dir()) / 'reports'


def queue_dir(base: Path | None = None) -> Path:
    return reports_dir(base) / 'queue'


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name('.%s.%d.tmp' % (path.name, os.getpid()))
    with open(tmp, 'wb') as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


# ---------------------------------------------------------------- sanitiser (fb17 section 5 + ADV-19 M7, m1-m3)

# Our own words: a person whose account is called like this keeps them (rule 2 would destroy our log lines).
STOP_WORDS = frozenset('''user users admin administrator owner goggles goggles3 stream streaming mark marks
receiver bridge watchdog windows system service default guest public test home local desktop laptop pc computer
nvidia intel amd radeon geforce video picture screen display monitor shramko link problem error report dji'''.split())

# Readable GUIDs: our own and the USB class/interface GUIDs (equal to orchestrator/winpnp.py, pinned by a test).
GUID_ALLOW = frozenset(g.upper() for g in (
    '{5C1B7A0E-3B6D-4E0A-9C55-6A7B0D2E9F31}',   # winpnp.SHRAMKO_GUID
    '{F72FE0D4-CBCB-407D-8814-9ED673D0DD6B}',   # winpnp.ADB_GUID
    '{88BAE032-5A81-49F0-BC3D-A4FF138216D6}',   # USBDevice class (WinUSB)
    '{DEE824EF-729B-4A0E-9C14-B7117D33A817}',   # WinUSB default device interface
    '{36FC9E60-C465-11CF-8056-444553540000}',   # USB class
    '{4D36E978-E325-11CE-BFC1-08002BE10318}',   # Ports (COM)
    '{4D36E972-E325-11CE-BFC1-08002BE10318}',   # Net
))
POWER_PLANS = {   # Windows' own schemes; any other plan is `<custom>` (its name is the person's text)
    '381b4222-f694-41f0-9685-ff5bb260df2e': 'Balanced',
    '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c': 'High performance',
    'a1841308-3541-4fab-bc81-f71556f20b4a': 'Power saver',
    'e9a42b02-d5df-448d-aa00-03f14749eb61': 'Ultimate Performance',
    'ded574b5-45a0-4f42-8737-46345c09c238': 'Ultimate Performance',
}
KEEP_IPS = ('127.', '192.168.42.')        # loopback and the goggles' RNDIS link network

_SEG = r'[^\\/\s"\'<>|*?:]'
_COMP = (r'(?:%(s)s+(?:[ \t]+(?!~)%(s)s+)*(?=[\\/])'        # a folder name with spaces, a separator follows
         r'|%(s)s+?(?:[ \t]+(?!~)%(s)s+?)*?\.[A-Za-z0-9]{1,5}(?=$|[\s"\'),;\]])'   # a file name with spaces + .ext
         r'|%(s)s+)') % {'s': _SEG}
_PATH_TAIL = r'(?:[\\/]%s)*' % _COMP
_HOME_RE = re.compile(r'(?:\\\\\?\\)?(?:[A-Za-z]:[\\/]Users[\\/]|/Users/|/home/)' + _COMP, re.I)
_TILDE_PATH = re.compile(r'~(?P<tail>(?:[\\/]%s)+)' % _COMP)
_DRIVE_PATH = re.compile(r'(?<![\w~])(?:\\\\\?\\)?(?P<drive>[A-Za-z]):(?P<tail>(?:[\\/]%s)+)' % _COMP)
_KEEP_UNDER_HOME = re.compile(r'^[\\/]AppData[\\/]Local[\\/](?:Temp[\\/]_MEI\d+|ShramkoGogglesLink)(?:[\\/]|$)', re.I)
_KEEP_DRIVE = re.compile(r'^[\\/](?:Windows|Program Files(?: \(x86\))?)(?:[\\/]|$)|^[\\/][^\\/]*_MEI\d+', re.I)
_URL = re.compile(r'\b(?P<scheme>https?|ftp|wss?)://(?P<host>[^/\s?#"\'<>]+)[^\s"\'<>]*', re.I)
_EMAIL = re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+')
_SSID = re.compile(r'(?i)\b(ssid)(\s*[=:]\s*)("[^"]*"|\S+)')
_GOGGLES_SERIAL = re.compile(r'\b(Goggles\d?-)([A-Za-z0-9]{6,})\b')
_USB_INSTANCE = re.compile(r'(?i)(VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(?:&MI_[0-9A-F]{2})?\\)([^\s\\"\']+)')
_GUID = re.compile(r'\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}')
_MAC = re.compile(r'(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])')
_IPV4 = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
_IPV6 = re.compile(r'(?<![\w:.])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}'
                   r'|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?'
                   r'|::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})(?![\w:])')
_SERIAL = re.compile(r'(?<![\w-])(?=[A-Z0-9]*[A-Z])(?=[A-Z0-9]*\d)[A-Z0-9]{12,20}(?![\w-])')      # adb-style serials
_ADB_LINE = re.compile(r'^(\s*)(\S{6,})(\t(?:device|offline|unauthorized|authorizing|connecting|no permissions|recovery|rescue'
                       r'|sideload|bootloader|host|unknown)\b)', re.M)
_EXE = re.compile(r'[A-Za-z0-9._ -]{1,64}\.exe')


@dataclass
class Ctx:
    """What the sanitiser must hide on this PC. `salt` is fresh per report and never stored or sent."""
    users: tuple = ()
    hosts: tuple = ()
    homes: tuple = ()
    salt: bytes = field(default_factory=lambda: secrets.token_bytes(16), repr=False)

    def h(self, value: str) -> str:
        return 'h:' + hashlib.sha256(self.salt + value.encode('utf-8', 'replace')).hexdigest()[:8]


def _account_full_name() -> str:
    if os.name != 'nt':
        return ''
    try:
        import ctypes
        size = ctypes.c_ulong(0)
        fn = ctypes.windll.secur32.GetUserNameExW
        fn(3, None, ctypes.byref(size))                     # 3 = NameDisplay
        if not 0 < size.value < 1024:
            return ''
        buf = ctypes.create_unicode_buffer(size.value + 1)
        return buf.value if fn(3, buf, ctypes.byref(size)) else ''
    except Exception:
        return ''


def make_ctx(env=None, full_name: str | None = None, hostname: str | None = None) -> Ctx:
    env = os.environ if env is None else env
    users = [env.get('USERNAME', ''), env.get('USER', ''), env.get('LOGNAME', '')]
    name = _account_full_name() if full_name is None else full_name
    users += [name] + name.split()
    homes = [env.get('USERPROFILE', ''), env.get('HOME', '')]
    for h in homes:
        if h:
            users.append(re.split(r'[\\/]', h.rstrip('\\/'))[-1])
    if hostname is None:
        try:
            hostname = socket.gethostname()
        except Exception:
            hostname = ''
    hosts = [env.get('COMPUTERNAME', ''), hostname, (hostname or '').split('.')[0]]
    return Ctx(users=_names(users), hosts=_names(hosts), homes=tuple(h for h in homes if len(h) >= 3))


def _names(items) -> tuple:
    out = {s.strip() for s in items if s and len(s.strip()) >= 3 and s.strip().lower() not in STOP_WORDS}
    return tuple(sorted(out, key=len, reverse=True))        # longest first: a full name before its parts


def _ext_mask(prefix: str, tail: str) -> str:
    last = re.split(r'[\\/]', tail)[-1]
    m = re.search(r'\.([A-Za-z0-9]{1,5})$', last)
    sep = '/' if tail.startswith('/') else '\\'
    return prefix + sep + '\u2026' + (sep + '*.' + m.group(1) if m else '')


def _home(text: str, ctx: Ctx) -> str:
    """Rule 1: the home folder in any spelling -> `~`; then ADV-19 M7: below home only `~\\…\\*.<ext>`, except our
    own program folders (`AppData\\Local\\Temp\\_MEI*`, `AppData\\Local\\ShramkoGogglesLink`)."""
    for h in ctx.homes:
        for form in {h, h.replace('\\', '/'), h.replace('/', '\\')}:
            text = re.sub(r'(?:\\\\\?\\)?' + re.escape(form) + r'(?![^\\/\s"\'<>|*?:])', '~', text, flags=re.I)
    text = _HOME_RE.sub('~', text)

    def below(m):
        tail = m.group('tail')
        return m.group(0) if _KEEP_UNDER_HOME.match(tail) else _ext_mask('~', tail)
    return _TILDE_PATH.sub(below, text)


def _drives(text: str) -> str:
    """Rule 6: other drive paths -> `X:\\…\\*.<ext>`; Windows, Program Files and our `_MEI*` temp stay readable."""
    def sub(m):
        tail = m.group('tail')
        return m.group(0) if _KEEP_DRIVE.match(tail) else _ext_mask(m.group('drive') + ':', tail)
    return _DRIVE_PATH.sub(sub, text)


def _urls(text: str) -> str:
    return _URL.sub(lambda m: '%s://%s/\u2026' % (m.group('scheme'), m.group('host').split('@')[-1]), text)


def _names_rule(text: str, ctx: Ctx) -> str:
    for kind, names in (('<user>', ctx.users), ('<host>', ctx.hosts)):
        for n in names:
            text = re.sub(r'(?<!\w)' + re.escape(n) + r'(?!\w)', kind, text, flags=re.I)
    return text


def _ids(text: str, ctx: Ctx) -> str:
    text = _GOGGLES_SERIAL.sub(lambda m: m.group(1) + ctx.h(m.group(2)), text)
    text = _USB_INSTANCE.sub(lambda m: m.group(1) + ctx.h(m.group(2)), text)
    text = _GUID.sub(lambda m: m.group(0) if m.group(0).upper() in GUID_ALLOW else ctx.h(m.group(0).upper()), text)
    text = _MAC.sub(lambda m: ctx.h(m.group(0).lower().replace('-', ':')), text)
    text = _IPV4.sub(lambda m: m.group(0) if m.group(0).startswith(KEEP_IPS) else ctx.h(m.group(0)), text)
    text = _IPV6.sub(lambda m: m.group(0) if m.group(0) == '::1' else ctx.h(m.group(0).lower()), text)
    text = _ADB_LINE.sub(lambda m: m.group(1) + ctx.h(m.group(2)) + m.group(3), text)
    return _SERIAL.sub(lambda m: ctx.h(m.group(0)), text)


def sanitise(text, ctx: Ctx) -> str:
    """Rules 1-7 of fb17 section 5 with the ADV-19 additions, in this order: home and paths below it, URLs (host
    only), e-mail, SSID, ids and serials (salted hash), other drive paths, then user and host names as whole words."""
    if not isinstance(text, str):
        text = str(text)
    text = _home(text, ctx)
    text = _urls(text)
    text = _EMAIL.sub('<email>', text)
    text = _SSID.sub(lambda m: m.group(1) + m.group(2) + '<ssid>', text)
    text = _ids(text, ctx)
    text = _drives(text)
    return _names_rule(text, ctx)


def sanitise_argv(argv, ctx: Ctx) -> list:
    """ADV-19 M7: every path or URL in the program's arguments becomes `~\\…\\*.<ext>` / host only; flags stay."""
    out = []
    for a in argv:
        a = str(a)
        key, eq, val = a.partition('=') if a.startswith('--') else ('', '', a)
        v = val if eq or not a.startswith('-') else ''
        if v and not _URL.match(v) and (re.search(r'[\\/]', v) or re.search(r'\.[A-Za-z0-9]{1,5}$', v)) \
                and not re.fullmatch(r'[\d.]+', v):
            m = re.search(r'\.([A-Za-z0-9]{1,5})$', v)
            v = '\u2026' + ('\\*.' + m.group(1) if m else '')
            a = key + eq + v if eq else v
        out.append(sanitise(a, ctx))
    return out


def exe_name(path_or_name) -> str:
    """Rule 7: the foreground program as an exe base name only, else `<other>` (never a window title)."""
    base = re.split(r'[\\/]', str(path_or_name or ''))[-1].strip()
    return base if _EXE.fullmatch(base) else '<other>'


def power_plan_name(guid) -> str:
    return POWER_PLANS.get(str(guid or '').strip('{} ').lower(), '<custom>')


# ---------------------------------------------------------------- signature

def signature(trigger: str, problem: str) -> str:
    """16 hex. Over the SANITISED problem line, with what differs between people and runs folded away (hashes, user
    and host tokens, numbers, case, spaces), so the site can recompute it from `trigger` and `problem`."""
    p = (problem or '').lower()
    p = re.sub(r'h:[0-9a-f]{8}', 'h:', p)
    p = re.sub(r'<user>|<host>', '<x>', p)
    p = re.sub(r'\d+', '0', p)
    p = re.sub(r'\s+', ' ', p).strip()
    return hashlib.sha256(('gl1|%s|%s' % (trigger, p)).encode('utf-8')).hexdigest()[:16]


# ---------------------------------------------------------------- run log reading

_EVENT = re.compile(r'(?i)restart|step(?:ping)?[- ]down|connection (?:lost|to the goggles)|lost the|reconnect|'
                    r'user mark|display mode|picture stopped|picture back|^Problem:|'
                    r'receiver (?:on|in) the goggles did not end')   # R20-D1: not "The last run did not end"
_PROBLEM = re.compile(r'^\s*Problem:\s*(.*)$')
_FIRMWARE = re.compile(r'firmware (\d{2}\.\d{2}\.\d{4})')
_MODEL = re.compile(r'\b(DJI Goggles \w+|e3t_zv\d+|zv\d{3})\b')
# u161-ux S2 item 5 (report A-20261205-0005: an Integra reported as "DJI Goggles 3"): the model is the DETECTED one.
# First the goggles' own identity answer (the bridge's "E3T ZV901" / "e3t_zv901"), then the bridge path's start line
# (no identity yet), and only without either the last model name in the log (the Goggles 3 path).
_IDENTITY = re.compile(r'\bE3T[ _](ZV9\d\d)\b', re.I)
_BRIDGE_PATH = re.compile(r'DJI Goggles Integra / Goggles 2 path')
IDENTITY_MODELS = {'ZV900': 'DJI Goggles 2', 'ZV901': 'DJI Goggles Integra', 'ZV902': 'DJI Goggles 3'}
BRIDGE_UNIDENTIFIED = 'DJI Goggles Integra / Goggles 2 (not identified)'
# review 28 m1: the identity is read only from the goggles' own answer: the 'identity' value of the bridge's
# "[bridge] {...}" row, or its refusal's quoted 'answered the identity request as "<text>"'; never from a sentence
# that lists the supported codes. An answer that names no known model is reported as that answer.
_ANSWER = (re.compile(r"\[bridge\].*?['\"]identity['\"]\s*:\s*['\"]([^'\"]*)['\"]"),
           re.compile(r'answered the identity request as "([^"]*)"'))
IDENTITY_UNKNOWN = 'Not identified (the goggles answered "%s")'


def _answered_model(answer):
    code = _IDENTITY.search(answer)
    model = IDENTITY_MODELS.get(code.group(1).upper()) if code else None
    return model or (IDENTITY_UNKNOWN % answer.strip()[:40] if answer.strip() else BRIDGE_UNIDENTIFIED)


def detected_model(lines) -> str:
    """The goggles model this run detected (see above), or '' when the log names none."""
    ident, bridge, named = '', False, ''
    for ln in lines:
        for rx in _ANSWER:
            m = rx.search(ln)
            if m:
                ident = _answered_model(m.group(1))
                break
        if _BRIDGE_PATH.search(ln):
            bridge = True
        found = _MODEL.findall(ln)
        if found:
            named = found[-1]
    return ident or (BRIDGE_UNIDENTIFIED if bridge else named)
_PC_LINE = re.compile(r'^(Windows|Processor|Graphics|Memory|Power|Monitor[s]?|Encoder|Streaming with)\b[^\n]*', re.I)
_USB_LINE = re.compile(r'^(DJI USB libraries|DJI Assistant running|Goggles on USB|Other DJI devices|USB link|'
                       r'Goggles seen on this PC before)\b|^\s+(MI_\d\d|parent)\s+driver=')


def read_log_lines(path) -> list:
    """The whole log up to 2 MB; above that the first 500 and the last 5000 lines with one marker line between."""
    try:
        raw = Path(path).read_bytes()
    except (OSError, TypeError):
        return []
    lines = raw.decode('utf-8', 'replace').splitlines()
    if len(raw) > LOG_FULL_MAX and len(lines) > LOG_HEAD + LOG_TAIL:
        cut = len(lines) - LOG_HEAD - LOG_TAIL
        lines = lines[:LOG_HEAD] + ['[%d lines left out of the report]' % cut] + lines[-LOG_TAIL:]
    return [ln[:LINE_MAX] for ln in lines[:LINES_MAX]]


def last_problem(lines) -> str:
    for ln in reversed(lines):
        m = _PROBLEM.match(ln)
        if m:
            return m.group(1).strip()
    return ''


# ---------------------------------------------------------------- run state (trigger d)

class RunState:
    """`run.state` in the program folder: `running <log>` while a run is on, `clean` after a clean end, `trouble <log>`
    after a run with trouble. At the next start `previous()` names a log worth a report, once per log."""

    def __init__(self, base: Path | None = None):
        self.base = Path(base) if base else base_dir()
        self.path = self.base / 'run.state'
        self.offered_path = self.base / 'run.offered'

    def read(self):
        try:
            text = self.path.read_text(encoding='utf-8').strip()
        except (OSError, UnicodeError):
            return None, None
        kind, _, log = text.partition(' ')
        if kind not in ('running', 'clean', 'trouble'):
            return None, None
        return kind, (log.strip() or None)

    def _write(self, text: str) -> bool:
        try:
            _atomic_write(self.path, (text + '\n').encode('utf-8'))
            return True
        except OSError:
            return False

    def running(self, log) -> bool:
        return self._write('running %s' % log)

    def clean(self) -> bool:
        return self._write('clean')

    def trouble(self, log) -> bool:
        return self._write('trouble %s' % log)

    def previous(self):
        """(kind, log) of the last run when it was `running` (unclean end) or `trouble`, its log still exists and it
        was not offered before; else None. Call before `running()` of the new run."""
        kind, log = self.read()
        if kind not in ('running', 'trouble') or not log or not Path(log).is_file():
            return None
        try:
            if self.offered_path.read_text(encoding='utf-8').strip() == log:
                return None
        except (OSError, UnicodeError):
            pass
        return ('unclean' if kind == 'running' else 'trouble'), log

    def mark_offered(self, log) -> bool:
        try:
            _atomic_write(self.offered_path, (str(log) + '\n').encode('utf-8'))
            return True
        except OSError:
            return False


# ---------------------------------------------------------------- bundle

@dataclass
class Bundle:
    trigger: str
    release: str
    problem: str                     # sanitised
    signature: str
    groups: dict                     # number -> {diagnostics key: value}, all sanitised
    summary: dict                    # number -> one short line for the console (counts, foreground value)
    note: str = ''
    contact: str = ''


def _san_rows(rows, ctx):
    out = []
    for r in rows or ():
        if isinstance(r, dict):
            out.append({str(k): (sanitise(v, ctx) if isinstance(v, str) else v) for k, v in r.items()
                        if isinstance(v, (str, int, float, bool)) or v is None})
        elif isinstance(r, (list, tuple)):
            out.append([sanitise(v, ctx) if isinstance(v, str) else v for v in r
                        if isinstance(v, (str, int, float, bool)) or v is None])
        elif isinstance(r, (int, float)):
            out.append(r)
        else:
            out.append(sanitise(str(r), ctx)[:LINE_MAX])
    return out


def _san_dict(d, ctx):
    out = {}
    for k, v in (d or {}).items():
        if isinstance(v, str):
            out[str(k)] = sanitise(v, ctx)[:LINE_MAX]
        elif isinstance(v, (int, float, bool)) or v is None:
            out[str(k)] = v
        elif isinstance(v, dict):
            out[str(k)] = _san_dict(v, ctx)
        elif isinstance(v, (list, tuple)):
            out[str(k)] = _san_rows(v, ctx)
    return out


_RUN_LOG_NAME = re.compile(r'run-(\d{8}-\d{6})\.log')


def run_times(log_path, now: float | None = None) -> dict:
    """Gap 2 ("it just happened"): `reportedAt` = the local wall time the report is built, `logStart` = the run
    log's start from its name run-YYYYMMDD-HHMMSS.log (None when the name does not parse), both ISO 8601 to the
    second with the UTC offset; `secondsIntoRun` = reportedAt - logStart (None when logStart is None). Only the
    time read from the name is kept, never the path."""
    import datetime as dt
    reported = dt.datetime.fromtimestamp(time.time() if now is None else now).astimezone().replace(microsecond=0)
    start = None
    m = _RUN_LOG_NAME.fullmatch(Path(log_path).name) if log_path else None
    if m:
        try:
            start = dt.datetime.strptime(m.group(1), '%Y%m%d-%H%M%S').astimezone()
        except (ValueError, OSError, OverflowError):
            start = None
    return {'reportedAt': reported.isoformat(timespec='seconds'),
            'logStart': start.isoformat(timespec='seconds') if start else None,
            'secondsIntoRun': int((reported - start).total_seconds()) if start else None}


def built_line(rep) -> str:
    """The run log's mark when the window builds a report: `report: built at HH:MM:SS` (local, = reportedAt)."""
    at = str(rep.bundle.groups[1]['run'].get('reportedAt') or '')
    return 'report: built at %s' % (at[11:19] if len(at) >= 19 else time.strftime('%H:%M:%S'))


def collect(log_path, trigger: str, *, release: str, run_state: RunState | None = None, argv=(),
            exit_class: str = '', problem: str | None = None, timeline=None, facts=None, goggles=None,
            watchdog=None, refusal=None, foreground=None, build: str = '', ctx: Ctx | None = None,
            prev=None, now: float | None = None) -> Bundle:
    """Everything a report can carry, sanitised, split into the consent groups. Never raises on a bad log or facts.
    `timeline` rows and `foreground` samples come from d1.2; `goggles`/`watchdog`/`refusal` from d2 (log lines only
    before that); `facts` = extra PC facts (power, RAM) the launcher read. Foreground samples go ONLY to group 4."""
    if trigger not in TRIGGERS:
        trigger = 'user'
    ctx = ctx or make_ctx()
    lines = read_log_lines(log_path) if log_path else []
    prev_lines = []
    # R20-R4: `prev` = (kind, log) of the run before this one, read before this run wrote `running` (the
    # launcher's FB['prev']); run_state.read() during or after this run names this run's own log
    kind, prev = prev if prev else (run_state.read() if run_state is not None else ('', ''))
    if prev and log_path and Path(prev) != Path(log_path) and kind == 'trouble':
        prev_lines = read_log_lines(prev)
    raw_problem = problem if problem is not None else last_problem(lines)
    s_problem = sanitise(raw_problem, ctx)[:LINE_MAX]
    sig = signature(trigger, s_problem)
    s_lines = [sanitise(ln, ctx)[:LINE_MAX] for ln in lines]
    events = [ln for ln in s_lines if _EVENT.search(ln)][:TIMELINE_MAX]
    pc_lines = [ln for ln in s_lines if _PC_LINE.match(ln)][:50]
    usb_lines = [ln for ln in s_lines if _USB_LINE.match(ln)][:100]
    joined = '\n'.join(s_lines)
    fw = _FIRMWARE.findall(joined)
    g_info = {'model': detected_model(s_lines), 'firmware': fw[-1] if fw else ''}
    g_info.update(_san_dict(goggles, ctx))
    fg = []
    for s in foreground or ():
        s = dict(s) if isinstance(s, dict) else {'exe': s}
        fg.append({'t': str(s.get('t', ''))[:20], 'exe': exe_name(s.get('exe')),
                   'fullscreen': bool(s.get('fullscreen')) if s.get('fullscreen') is not None else None})
    groups = {
        1: {'run': {'version': release, 'build': build, 'argv': sanitise_argv(argv, ctx), 'exit': exit_class,
                    **run_times(log_path, now)},
            'runLog': s_lines, 'prevLog': [sanitise(ln, ctx)[:LINE_MAX] for ln in prev_lines],
            'timeline': _san_rows(timeline, ctx)[:TIMELINE_MAX], 'events': events},
        2: {'pc': {'lines': pc_lines, **_san_dict(facts, ctx)}, 'usb': usb_lines},
        3: {'goggles': g_info, 'watchdog': _san_rows(watchdog, ctx)[:200], 'refusal': _san_rows(refusal, ctx)[:100]},
        4: {'foreground': fg[:100]},
    }
    names = sorted({f['exe'] for f in fg if f['exe'] != '<other>'})
    summary = {1: '%d lines' % len(s_lines), 2: '', 3: ' '.join(x for x in (g_info['model'], g_info['firmware']) if x),
               4: ', '.join(names[:3]) or 'nothing sampled', 5: ''}
    return Bundle(trigger, release, s_problem, sig, groups, summary)


def default_message(b: Bundle) -> str:
    if b.trigger == 'error':
        return 'error exit: ' + (b.problem[:120] or 'no Problem line')
    if b.trigger == 'trouble':
        ev = b.groups[1]['events']
        return 'trouble during the run' + (': ' + ev[-1][:120] if ev else '')
    if b.trigger == 'unclean':
        return 'the last run did not end cleanly'
    return 'report from the program'


# ---------------------------------------------------------------- report body, preview, consent

class Report:
    """The person's choices on one bundle. Every change makes `write_preview()` write a NEW file (ADV-19 M6)."""

    def __init__(self, bundle: Bundle, *, base: Path | None = None, clock=time.time):
        self.bundle = bundle
        self.ticked = set(DEFAULT_TICKED)
        self.note = ''
        self.contact = ''
        self.base = base
        self.clock = clock
        self.stamp = time.strftime('%Y%m%d-%H%M%S', time.localtime(clock()))
        self.n = 0
        self.last_path: Path | None = None
        self.ctx = make_ctx()

    def toggle(self, group: int) -> None:
        if group in GROUPS:
            self.ticked ^= {group}

    def set_note(self, note: str = '', contact: str = '') -> None:
        """Group 5 values; the e-mail field keeps its address (rule 4 skips it), the note is sanitised."""
        self.note = sanitise(note or '', self.ctx)[:NOTE_MAX]
        self.contact = (contact or '').strip()[:CONTACT_MAX]
        if self.note or self.contact:
            self.ticked.add(5)

    def body(self) -> dict:
        b = self.bundle
        diag = {}
        for g in (1, 2, 3, 4):
            if g in self.ticked:
                diag.update(b.groups[g])
        note = self.note if 5 in self.ticked else ''
        contact = self.contact if 5 in self.ticked else ''
        return {
            'about': 'Shramko Goggles Link report. This file is exactly what is sent when you press S; '
                     'nothing is sent before that.',
            'page': PAGE, 'schema': SCHEMA, 'trigger': b.trigger, 'signature': b.signature, 'release': b.release,
            'message': note[:200] if note else default_message(b), 'problem': b.problem,
            'groups': sorted(self.ticked), 'note': note, 'contact': contact, 'diagnostics': diag,
        }

    def render(self) -> bytes:
        return fit(self.body())

    def write_preview(self) -> Path:
        self.n += 1
        path = reports_dir(self.base) / ('report-%s-%d.txt' % (self.stamp, self.n))
        _atomic_write(path, self.render())
        self.last_path = path
        return path

    def console_lines(self) -> list:
        prev = self.bundle.groups[1]['run'].get('exit') == 'previous run'     # R20-R5
        out = ['Report of %s run (nothing is sent yet)' % ('the previous' if prev else 'this')]
        for g, title in GROUPS.items():
            extra = self.bundle.summary.get(g) or ''
            if g == 4:
                extra = self.bundle.summary.get(4) or ''
                title = title + ': ' + extra if extra else title
                extra = ''
            out.append(' [%s] %d %s%s' % ('x' if g in self.ticked else ' ', g, title,
                                           ('   (%s)' % extra) if extra else ''))
        return out


def render_body(body: dict) -> bytes:
    """Readable JSON, one list item per line: the preview file and the sent bytes are these bytes."""
    return (json.dumps(body, ensure_ascii=False, indent=1) + '\n').encode('utf-8')


def fit(body: dict) -> bytes:
    """Render, cutting the run logs from the middle until inflated <= 4 MB and gzip <= 512 KB."""
    data = render_body(body)
    diag = body.get('diagnostics') or {}
    for _ in range(12):
        if len(data) <= BODY_MAX and len(gzip.compress(data, 6)) <= WIRE_MAX:
            return data
        for key in ('prevLog', 'runLog', 'timeline', 'events'):
            seq = diag.get(key)
            if seq and len(seq) > 40:
                keep = len(seq) // 2
                diag[key] = seq[:keep // 4] + ['[%d lines left out of the report]' % (len(seq) - keep)] \
                    + seq[-(keep - keep // 4):]
        data = render_body(body)
    return data


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cleanup_previews(base: Path | None = None, now: float | None = None) -> int:
    """Unsent previews older than 14 days are deleted at start. Never raises; returns how many."""
    now = time.time() if now is None else now
    n = 0
    try:
        for p in reports_dir(base).glob('report-*.txt'):
            try:
                if now - p.stat().st_mtime > PREVIEW_DAYS * 86400:
                    p.unlink()
                    n += 1
            except OSError:
                pass
    except OSError:
        pass
    return n


# ---------------------------------------------------------------- transport

@dataclass
class SendResult:
    status: str          # sent | queued (network, 408, 425, 5xx) | busy (429, queued) | refused (final 4xx) | error
    sha256: str = ''
    report_id: str = ''
    delete_key: str = ''
    http: int = 0
    path: str = ''       # the preview or queue file that holds the bytes

    @property
    def text(self) -> str:
        if self.status == 'sent':
            return ('Sent as report %s. We read every report; if you left an e-mail, we can answer there. '
                    'If you open an issue, quote this number: '
                    'https://github.com/AndriiShramko/shramko-goggles-link/issues' % self.report_id)
        if self.status == 'busy':
            return 'The site is busy. The report is saved and goes out next time.'
        if self.status == 'queued':
            return 'No connection to the site. The report is saved and goes out at the next start.'
        return ('The report could not be sent. It is saved here: %s\n'
                'You can attach it to an issue: https://github.com/AndriiShramko/shramko-goggles-link/issues'
                % self.path)


RETRY_4XX = (408, 425, 429)


def final_answer(code: int) -> bool:
    """R20-N1: a client error that a retry cannot cure (400, 401, 403, 404, 405, 410, 413, 415, 422, ...) is final;
    408, 425, 429, 5xx and no answer at all stay retryable."""
    return 400 <= code < 500 and code not in RETRY_4XX


def _post(url: str, data: bytes, *, release: str, test: bool, timeout: float):
    """One HTTP POST in the calling thread: (status code, body bytes); raises on network errors."""
    headers = {'Content-Type': 'application/json; charset=utf-8', 'Content-Encoding': 'gzip',
               'User-Agent': 'ShramkoGogglesLink/%s' % release, 'Accept': 'application/json'}
    if test:
        headers['X-Drony-Test'] = '1'
    req = urllib.request.Request(url, data=gzip.compress(data, 6), headers=headers, method='POST')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}) if url.startswith('http://127.') else
                                         urllib.request.ProxyHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536)
    except urllib.error.HTTPError as e:
        try:
            payload = e.read(65536)
        except Exception:
            payload = b''
        return e.code, payload


def _post_bounded(url, data, *, release, test, deadline_s):
    """`_post` in a daemon worker so a server that trickles bytes cannot hold the caller past the deadline."""
    box = {}

    def work():
        try:
            box['r'] = _post(url, data, release=release, test=test, timeout=max(1.0, deadline_s))
        except Exception as e:      # network down, timeout, TLS, garbage
            box['e'] = e
    t = threading.Thread(target=work, name='feedback-post', daemon=True)
    t.start()
    t.join(deadline_s)
    if t.is_alive() or 'r' not in box:
        return None
    return box['r']


def _live_guard(url: str) -> bool:
    """Tests never touch the live site (they set PYTEST_CURRENT_TEST)."""
    return bool(os.environ.get('PYTEST_CURRENT_TEST')) and url.startswith(SITE)


def _queue_add(data: bytes, test: bool, base: Path | None, now: float) -> Path | None:
    try:
        q = queue_dir(base)
        q.mkdir(parents=True, exist_ok=True)
        digest = sha256(data)
        for old in q.glob('q-*.json'):
            if digest[:16] in old.name:
                return old
        path = q / ('q-%d-%s%s.json' % (int(now * 1000), digest[:16], '-test' if test else ''))
        _atomic_write(path, data)
        items = sorted(q.glob('q-*.json'))
        for old in items[:-QUEUE_MAX]:
            old.unlink()
        return path
    except OSError:
        return None


def _record_sent(base, rid, key, digest, now):
    try:
        path = reports_dir(base) / 'sent.json'
        try:
            items = json.loads(path.read_text(encoding='utf-8'))
            items = items if isinstance(items, list) else []
        except (OSError, ValueError):
            items = []
        items.append({'id': rid, 'deleteKey': key, 'sha256': digest,
                      'time': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))})
        _atomic_write(path, json.dumps(items[-200:], indent=1).encode('utf-8'))
    except OSError:
        pass


def send_bytes(data: bytes, *, release: str, url: str = ENDPOINT, test: bool = False, base: Path | None = None,
               deadline_s: float = SEND_TIMEOUT_S, queue: bool = True, log=None, now: float | None = None,
               path: str = '') -> SendResult:
    """POST exactly `data`; never raises; returns within about `deadline_s`. Network trouble, 408, 425, 429 and 5xx
    keep the bytes in the queue (when `queue`); every other 4xx is final (R20-N1) and a 2xx without a report id
    is never re-sent (R20-R3)."""
    log = log or (lambda s: None)
    now = time.time() if now is None else now
    digest = sha256(data)
    try:
        log('report: sending %d bytes, sha256 %s%s' % (len(data), digest, ' (test)' if test else ''))
        if _live_guard(url):
            log('report: not sent, the live site is never used from tests')
            return SendResult('error', digest, path=path)
        r = _post_bounded(url, data, release=release, test=test, deadline_s=deadline_s)
        code, payload = (r if r else (0, b''))
        if 200 <= code < 300:
            try:
                ans = json.loads(payload.decode('utf-8'))
                rid = str(ans.get('id') or '')
                key = str(ans.get('deleteKey') or '')
            except (ValueError, UnicodeError, AttributeError):
                rid, key = '', ''
            if re.fullmatch(r'[A-Za-z0-9-]{4,40}', rid):
                _record_sent(base, rid, key, digest, now)
                log('report: sent as %s, sha256 %s' % (rid, digest))
                return SendResult('sent', digest, rid, key, code, path)
            # R20-R3: the site took it but gave no id: never re-sent (it may be stored), kept as the file
            log('report: the site answered HTTP %d without a report id, not re-sent' % code)
            return SendResult('error', digest, http=code, path=path)
        if final_answer(code):
            log('report: refused by the site (HTTP %d), not retried' % code)
            return SendResult('refused', digest, http=code, path=path)
        status = 'busy' if code == 429 else 'queued'
        q = _queue_add(data, test, base, now) if queue else None
        log('report: not sent (HTTP %s), %s' % (code or 'none', 'queued' if q else 'not queued'))
        return SendResult(status if q or not queue else 'error', digest, http=code, path=str(q or path))
    except Exception as e:      # the caller's exit path must never see an exception from a report
        log('report: send failed inside the program: %s' % type(e).__name__)
        return SendResult('error', digest, path=path)


def send(preview_path, *, release: str, url: str = ENDPOINT, test: bool = False, base: Path | None = None,
         deadline_s: float = SEND_TIMEOUT_S, log=None) -> SendResult:
    """S: send the bytes of the last preview file as they are on disk (the person may have read or edited it).
    A file that is not a goggles-app report body is refused, nothing is sent."""
    try:
        data = Path(preview_path).read_bytes()
        body = json.loads(data.decode('utf-8'))
        if not isinstance(body, dict) or body.get('page') != PAGE or len(data) > BODY_MAX:
            raise ValueError('not a report body')
    except Exception:
        return SendResult('refused', path=str(preview_path))
    return send_bytes(data, release=release, url=url, test=test, base=base, deadline_s=deadline_s, log=log,
                      path=str(preview_path))


def queue_flush(*, release: str, url: str = ENDPOINT, base: Path | None = None, deadline_s: float = FLUSH_TIMEOUT_S,
                now: float | None = None, log=None, on_sent=None) -> list:
    """Send what the person already approved with S, oldest first, without a new question. Drops items older than
    14 days and above 3; stops at the first 429 or network trouble; never raises; within about `deadline_s`."""
    now = time.time() if now is None else now
    start = time.monotonic()
    results = []
    try:
        items = sorted(queue_dir(base).glob('q-*.json'))
    except Exception:
        return results
    for i, p in enumerate(items):
        try:
            if now - p.stat().st_mtime > QUEUE_DAYS * 86400 or i < len(items) - QUEUE_MAX:
                p.unlink()
                continue
            left = deadline_s - (time.monotonic() - start)
            if left < 1:
                break
            data = p.read_bytes()
            r = send_bytes(data, release=release, url=url, test=p.stem.endswith('-test'), base=base,
                           deadline_s=left, queue=False, log=log, now=now, path=str(p))
            results.append(r)
            # R20-R3 (review 20 r2): a 2xx without an id is not re-sent either (it would POST at every start)
            if r.status in ('sent', 'refused') or 200 <= r.http < 300:
                p.unlink()
                if r.status == 'sent' and on_sent:
                    on_sent(r.report_id)
            else:
                break
        except Exception:
            break
    return results


def queue_flush_async(**kw) -> threading.Thread:
    """ADV-19 m5: the flush in a daemon thread; the start never waits for it."""
    t = threading.Thread(target=queue_flush, kwargs=kw, name='feedback-queue', daemon=True)
    t.start()
    return t


# ---------------------------------------------------------------------------------------------
# d2: end-state reads from the goggles for group 3 (ADV-19 B3, M1-M5). Read-only, after the stop only.
# ---------------------------------------------------------------------------------------------

WD_STATE_PATH = '/data/local/tmp/natartos_watchdog.state'    # == deploy_goggles3.WD_STATE (tested)
WD_LOG_PATH = '/data/local/tmp/natartos_watchdog.log'        # == deploy_goggles3.WD_LOG (tested)
READ_TIMEOUT_S = 10          # each read
READ_BUDGET_S = 30           # one monotonic deadline for get-state and the whole set
GET_STATE_TIMEOUT_S = 3
WD_LINE_MAX = 1000
GOGGLES3_PRODUCT = 'e3t_zv902'   # == deploy_goggles3.GOGGLES3_PRODUCT (tested)
NOT_OURS = 'skipped: not the goggles of this run'
AVC_KEEP = 50
# The fixed set, in this order; nothing else is ever sent by end_state. No redirection, no pipe, no write.
READ_COMMANDS = (
    'cat ' + WD_STATE_PATH,
    'getprop ro.product.device',
    'getprop init.svc.dji_glasses',
    'tail -n 200 ' + WD_LOG_PATH,
    'pidof eyepiece_bridge dji_glasses',
    'cat /proc/uptime',
    'getenforce',
    'id',
    'cat /proc/self/attr/current',
    'ls -ld /data/local /data/local/tmp',
    'mount',
    'df /vendor /data',
    'dmesg',
)
WATCHDOG_ONLY = (READ_COMMANDS[0], READ_COMMANDS[3])       # while the watchdog is `watching`/`acting`
WD_STATES = ('watching', 'acting', 'done', 'blocked')
_KEY = {READ_COMMANDS[1]: 'device', READ_COMMANDS[2]: 'svcDjiGlasses', READ_COMMANDS[4]: 'pids',
        READ_COMMANDS[5]: 'uptime', READ_COMMANDS[6]: 'selinux', READ_COMMANDS[7]: 'id', READ_COMMANDS[8]: 'context'}
_OUR_PATHS = ('/data/local/tmp', '/vendor/natartos')
_AVC_VAL = re.compile(r'\b(name|path)=("[^"]*"|\S+)')
_AVC_DEV = re.compile(r'\bdev=("[^"]*"|\S+)')


def _adb_port(port=None):
    try:
        return int(port or os.environ.get('ANDROID_ADB_SERVER_PORT') or 5037)
    except ValueError:
        return None


def _under(path, base) -> bool:
    p, b = os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(base))
    return p.startswith(b.rstrip('\\/') + os.sep)


def _bundled_adb_running(base) -> bool:
    """An adb.exe started from this build's own folder runs (the server `_stop_bundled_adb` stops at exit)."""
    try:
        import winpnp
        return any(name.lower() == 'adb.exe' and _under(winpnp._process_path(pid) or '', base)
                   for pid, name in winpnp._processes())
    except Exception:  # noqa: BLE001
        return False


class _Wire:
    """The adb host protocol on one socket: 4 hex digits of length + request; `OKAY` or `FAIL` + message."""

    def __init__(self, port, timeout):
        self.deadline = time.monotonic() + timeout
        self.s = socket.create_connection(('127.0.0.1', port), timeout=timeout)

    def _left(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self.s.settimeout(left)

    def recv(self, n):
        buf = b''
        while len(buf) < n:
            self._left()
            c = self.s.recv(n - len(buf))
            if not c:
                raise ConnectionError('adb server closed the connection')
            buf += c
        return buf

    def ask(self, req: str):
        """'' on OKAY, else the server's FAIL message."""
        b = req.encode('utf-8')
        self._left()
        self.s.sendall(b'%04x' % len(b) + b)
        st = self.recv(4)
        if st == b'OKAY':
            return ''
        if st == b'FAIL':
            return self.recv(int(self.recv(4), 16)).decode('utf-8', 'replace') or 'FAIL'
        raise ConnectionError('not an adb server')

    def payload(self):
        return self.recv(int(self.recv(4), 16)).decode('utf-8', 'replace')

    def rest(self):
        buf = b''
        while True:
            self._left()
            c = self.s.recv(65536)
            if not c:
                return buf.decode('utf-8', 'replace')
            buf += c

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def _wire_version(port, timeout):
    """The adb server's `host:version` (4 hex digits) on PORT, or None: anything else listening is not adb."""
    try:
        w = _Wire(port, timeout)
    except OSError:
        return None
    try:
        if w.ask('host:version'):
            return None
        v = w.payload()
        return v if re.fullmatch(r'[0-9a-fA-F]{4}', v) else None
    except (OSError, ValueError):
        return None
    finally:
        w.close()


def adb_server_running(adb=None, port=None, timeout: float = 0.5) -> bool:
    """Review 20 D2: True only for the adb server that this run's own bundled adb started and that the launcher
    stops at exit (`_stop_bundled_adb`). Needs: no `ADB_SERVER_SOCKET` (the run's client used another socket), a
    frozen build whose adb client (`adb.adb`) lies in its own folder, an adb.exe from that folder running, and an
    adb server answering `host:version` on the port. No adb client is run, so nothing can start a server."""
    if os.environ.get('ADB_SERVER_SOCKET'):
        return False
    base, client, port = getattr(sys, '_MEIPASS', None), getattr(adb, 'adb', None), _adb_port(port)
    if not base or not isinstance(client, str) or not _under(client, base) or port is None:
        return False
    if not _bundled_adb_running(base):
        return False
    return _wire_version(port, timeout) is not None


class WireAdb:
    """`get-state` and `shell` of one transport over the adb host protocol, without any adb client process: a server
    that died between the check and a read cannot be restarted by this stage (review 20 D2 c)."""

    def __init__(self, transport, port=None):
        self.transport, self.port = str(transport), _adb_port(port)

    def _run(self, args, timeout=3, targeted=True):
        if list(args) != ['get-state']:
            raise ValueError('WireAdb runs get-state only')
        import subprocess                   # lazily: importing it pulls msvcrt in (import has no side effects)
        try:
            w = _Wire(self.port, timeout)
        except OSError as e:
            return subprocess.CompletedProcess(args, 1, '', 'error: %s' % type(e).__name__)
        try:
            err = w.ask('host-transport-id:%s:get-state' % self.transport)
            out = '' if err else w.payload()
            return subprocess.CompletedProcess(args, 1 if err else 0, out + '\n' if out else '',
                                               'error: %s' % err if err else '')
        except (OSError, ValueError) as e:
            return subprocess.CompletedProcess(args, 1, '', 'error: %s' % type(e).__name__)
        finally:
            w.close()

    def shell(self, cmd, check=False, timeout=10):
        try:
            w = _Wire(self.port, timeout)
        except OSError as e:
            return 'error: %s' % type(e).__name__
        try:
            err = w.ask('host:transport-id:%s' % self.transport) or w.ask('shell:' + cmd)
            return 'error: %s' % err if err else w.rest()
        except TimeoutError:
            return 'adb timed out after %d s' % timeout
        except (OSError, ValueError) as e:
            return 'error: %s' % type(e).__name__
        finally:
            w.close()


def _avc_line(line: str) -> str:
    def val(m):
        v = m.group(2).strip('"')
        ours = v.startswith(_OUR_PATHS) or (m.group(1) == 'name' and v.startswith(('natartos', 'eyepiece')))
        return m.group(0) if ours else '%s=<path>' % m.group(1)
    return _AVC_DEV.sub('dev=<dev>', _AVC_VAL.sub(val, line))[:LINE_MAX]


def _vendor_mount(out: str) -> list:
    keep = []
    for ln in out.splitlines():
        t = ln.split()
        point = t[t.index('on') + 1] if 'on' in t[:-1] else (t[1] if len(t) > 1 else '')
        if point == '/vendor':
            keep.append(ln.strip()[:LINE_MAX])
    return keep


def _first(out: str, pattern: str = r'[A-Za-z0-9_.,:\- ()=/\[\]]{1,200}') -> str:
    ln = (out.strip().splitlines() or [''])[0].strip()
    return ln if re.fullmatch(pattern, ln) else ('<other>' if ln else '')


def end_state_filter(raw: dict) -> tuple:
    """(goggles dict, watchdog lines) from the raw outputs, in memory, before any log, preview or file (ADV-19 M5)."""
    g = {}
    if READ_COMMANDS[0] in raw:
        s = raw[READ_COMMANDS[0]].strip()
        g['wdState'] = s if s in WD_STATES else ('absent' if (not s or 'No such file' in s) else '<other>')
    for cmd, key in _KEY.items():
        if cmd in raw:
            g[key] = _first(raw[cmd], r'[A-Za-z0-9_.\-]{1,64}' if key in ('device', 'svcDjiGlasses') else
                            r'[A-Za-z0-9_.,:\- ()=/\[\]]{1,200}')
    for cmd, key in ((READ_COMMANDS[9], 'ls'), (READ_COMMANDS[11], 'df')):
        if cmd in raw:
            g[key] = [ln.strip()[:200] for ln in raw[cmd].splitlines() if ln.strip()][:10]
    if READ_COMMANDS[10] in raw:
        g['mount'] = _vendor_mount(raw[READ_COMMANDS[10]])
    if READ_COMMANDS[12] in raw:
        g['avc'] = [_avc_line(ln.strip()) for ln in raw[READ_COMMANDS[12]].splitlines() if 'avc:' in ln][-AVC_KEEP:]
    wd = [ln[:WD_LINE_MAX] for ln in raw.get(READ_COMMANDS[3], '').splitlines()][-200:]
    return g, wd


def end_state(adb, *, phase: str | None = None, server_running=None, clock=time.monotonic,
              on_begin=None) -> dict:
    """The goggles' end state for group 3. Only when PHASE is `ended` (the launcher sets it after main() returned,
    so after the checked stop), only when an adb server already runs and this session's transport answers
    `get-state` = device within 3 s; never starts a server, never service mode, never DUML. Sends only
    READ_COMMANDS, each with timeout min(10, time left of one 30 s deadline); the first timeout or adb error ends
    the set. `watching`/`acting` watchdog: only its state and its log tail. Never raises (KeyboardInterrupt aside).
    Device-safety rule 2: `getprop ro.product.device` is the first read and is repeated before every other read;
    any answer but GOGGLES3_PRODUCT ends the set with NOT_OURS and drops what was read.
    Returns {'status', 'sent': [(cmd, timeout)], 'goggles': {...}, 'watchdog': [lines]}."""
    res = {'status': '', 'sent': [], 'goggles': {}, 'watchdog': []}
    phase = PHASE if phase is None else phase
    if phase != 'ended':
        res['status'] = 'skipped: phase %s' % phase
        return res
    if adb is None or not getattr(adb, 'transport', None) or not hasattr(adb, '_run'):
        res['status'] = 'skipped: no goggles transport in this run'
        return res
    try:
        ok = adb_server_running(adb) if server_running is None else server_running()   # looked up at call time
        if not ok:
            res['status'] = 'skipped: no adb server runs'
            return res
        if isinstance(getattr(adb, 'adb', None), str):     # a real adb client: read over the wire, run no client
            adb = WireAdb(adb.transport)
        deadline = clock() + READ_BUDGET_S
        r = adb._run(['get-state'], timeout=GET_STATE_TIMEOUT_S)
        if r.returncode != 0 or (r.stdout or '').strip() != 'device':
            res['status'] = 'skipped: the goggles do not answer'
            return res
        if on_begin is not None:
            on_begin()
        raw, status, ident = {}, 'read', READ_COMMANDS[1]

        def send(cmd):
            """(output, '') or (None, the status that ends the set)."""
            left = deadline - clock()
            if left <= 0:
                return None, 'stopped: 30 s budget'
            t = min(READ_TIMEOUT_S, left)
            t0 = clock()
            res['sent'].append((cmd, t))
            out = adb.shell(cmd, timeout=t)
            if 'adb timed out after' in out or clock() - t0 >= t:
                return None, 'stopped: timeout at %s' % cmd.split()[0]
            if out.startswith(('error:', 'adb: ')):
                return None, 'stopped: adb error'
            return out, ''

        def not_ours():
            """Device-safety rule 2: the identity read before every other read; '' when the device answering on
            this transport is the Goggles 3 of this run, else the status that ends the set."""
            out, stop = send(ident)
            if stop:
                return stop
            if out.strip() != GOGGLES3_PRODUCT:
                raw.clear()                     # nothing read from a device that did not identify reaches the report
                return NOT_OURS
            raw.setdefault(ident, out)
            return ''

        status = not_ours() or status
        for cmd in READ_COMMANDS if status == 'read' else ():
            if cmd == ident:
                continue
            st = raw.get(READ_COMMANDS[0], '').strip()
            if cmd not in WATCHDOG_ONLY and READ_COMMANDS[0] in raw and st not in ('done', 'blocked', '')                     and 'No such file' not in st:
                status = 'read: watchdog %s, its state and log only' % (st if st in WD_STATES else 'unknown')
                continue
            if cmd != READ_COMMANDS[0]:         # the first read follows the identity read directly
                stop = not_ours()
                if stop:
                    status = stop
                    break
            out, stop = send(cmd)
            if stop:
                status = stop
                break
            raw[cmd] = out
        res['goggles'], res['watchdog'] = end_state_filter(raw)
        res['status'] = status
    except Exception as e:  # noqa: BLE001
        res['status'] = 'stopped: %s' % type(e).__name__
    return res
