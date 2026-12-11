"""'A newer version exists' notice from a static feed on GitHub (1.3.1, design docs/wip/train-plan/upd-00-design.md).

Stage 1 of lane d: feed validation (`parse_feed`), the decision what to show at start (`decide`), version
compare, the local state file (atomic replace; a corrupt file is a fresh state) and the four texts.

Device safety: this module never talks to USB, adb or the goggles. It imports only the standard library and
downloads nothing besides the feed (client rule 11). Nothing here prints: callers get lines and show them.
"""
import json
import os
import random
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# --- fixed values -----------------------------------------------------------------------------------------

FEED_URLS = ('https://andriishramko.github.io/shramko-goggles-link/latest.json',
             'https://cdn.jsdelivr.net/gh/AndriiShramko/shramko-goggles-link@update-feed/latest.json')
USER_AGENT = 'ShramkoGogglesLink-update-check'
DEFAULT_PAGE = 'https://drony-bydgoszcz.flyreelstudio.eu/en/dji-goggles/'   # the launcher passes its own PAGE
HELP_URL_PREFIXES = ('https://github.com/AndriiShramko/', 'https://drony-bydgoszcz.flyreelstudio.eu/')

MAX_FEED_BYTES = 4096        # a feed above this is refused (published file stays under 2 KB)
MAX_STATE_BYTES = 16384      # a state file above this is treated as corrupt (fresh state)
MAX_FIXED_LINES = 5
MAX_LINE_CHARS = 100
MAX_HELP_TEXT_CHARS = 200
MAX_URL_CHARS = 200
MAX_RECORDS = 20             # kept entries per "already shown" record
TIMEOUT_S = 5                # socket timeout: connect, and each read (client rule 4)
JITTER_MAX_S = 30            # the thread first sleeps a random 0-30 s
MAX_ETAG_CHARS = 200

VERSION_RE = re.compile(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}')     # used with fullmatch (no "\n" tail)
HELP_ID_RE = re.compile(r'[A-Za-z0-9._-]{1,40}')
BANNED_IN_TEXT = ('://', 'www.', '@')

# --- texts (exact wording of the design, English; {fixed} = the feed lines as "  - line") ------------------

UPDATE_AVAILABLE = ('A newer version, {latest}, is out (you have {current}). What was fixed:\n'
                    '{fixed}\n'
                    'Download it when convenient: {page}')
UPDATE_SAFETY = ('Version {latest} fixes a goggles-safety problem (you have {current}). Please install it '
                 'before you use the goggles with this program again: {page}\n'
                 'What was fixed:\n'
                 '{fixed}')
UPDATED_TO = ('Updated to {current}. What was fixed:\n'
              '{fixed}')
HELP_WANTED = '{text} {url}'


# --- versions ---------------------------------------------------------------------------------------------

def version_tuple(text):
    """'1.3.1' -> (1, 3, 1); anything else -> None."""
    if not isinstance(text, str) or not VERSION_RE.fullmatch(text):
        return None
    return tuple(int(p) for p in text.split('.'))


def is_newer(candidate, current):
    """True only when both are valid versions and candidate > current (tuple compare)."""
    a, b = version_tuple(candidate), version_tuple(current)
    return a is not None and b is not None and a > b


# --- feed validation (client rule 6: all or nothing) ------------------------------------------------------

def _clean_text(value, limit):
    """A feed text line is shown only if it is a non-empty printable string without links or escapes."""
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        return None
    if not value.isprintable():          # control chars, ESC, CR/LF, tab, bidi and other format chars
        return None
    low = value.lower()
    if any(b in low for b in BANNED_IN_TEXT):
        return None
    return value


def _clean_help_url(value):
    if not isinstance(value, str) or len(value) > MAX_URL_CHARS or not value.isprintable():
        return None
    if any(c in value for c in ' \\@'):
        return None
    if not any(value.startswith(p) and len(value) > len(p) for p in HELP_URL_PREFIXES):
        return None
    return value


def _clean_help(h):
    if not isinstance(h, dict):
        return None
    hid, text, url = h.get('id'), _clean_text(h.get('text'), MAX_HELP_TEXT_CHARS), _clean_help_url(h.get('url'))
    if not isinstance(hid, str) or not HELP_ID_RE.fullmatch(hid) or text is None or url is None:
        return None
    out = {'id': hid, 'text': text, 'url': url}
    for key in ('models', 'os'):
        if key in h:
            items = h[key]
            if not isinstance(items, list) or not items or len(items) > 10:
                return None
            clean = [_clean_text(i, 40) for i in items]
            if None in clean:
                return None
            out[key] = clean
    if 'below' in h:
        if version_tuple(h['below']) is None:
            return None
        out['below'] = h['below']
    return out


def validate_feed(obj, min_serial=0):
    """The normalised feed, or None when any rule fails. `serial` must be > min_serial (rollback guard)."""
    if not isinstance(obj, dict) or type(obj.get('schema')) is not int or obj['schema'] != 1:
        return None
    serial, latest = obj.get('serial'), obj.get('latest')
    if type(serial) is not int or serial <= min_serial or version_tuple(latest) is None:
        return None
    safety, rollout = obj.get('safety', False), obj.get('rollout_percent')
    if type(safety) is not bool or type(rollout) is not int or not 0 <= rollout <= 100:
        return None
    if 'date' in obj and _clean_text(obj['date'], 20) is None:
        return None
    fixed = obj.get('fixed')
    if not isinstance(fixed, list) or not 1 <= len(fixed) <= MAX_FIXED_LINES:
        return None
    fixed = [_clean_text(line, MAX_LINE_CHARS) for line in fixed]
    if None in fixed:
        return None
    help_ = None
    if obj.get('help') is not None:
        help_ = _clean_help(obj['help'])
        if help_ is None:
            return None
    return {'schema': 1, 'serial': serial, 'latest': latest, 'safety': safety, 'fixed': fixed,
            'rollout_percent': rollout, 'help': help_}


def parse_feed(raw, state):
    """Raw bytes of latest.json -> normalised feed dict, or None (too big, not UTF-8 JSON, any rule broken,
    or `serial` not above the highest serial this copy has ever cached). Never raises."""
    try:
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_FEED_BYTES:
            return None
        obj = json.loads(bytes(raw).decode('utf-8'))
        min_serial = state.get('serial', 0) if isinstance(state, dict) else 0
        if type(min_serial) is not int:
            min_serial = 0
        return validate_feed(obj, min_serial)
    except Exception:  # noqa: BLE001 - bad bytes, deep nesting (RecursionError), anything: invalid feed
        return None


# --- state file (%LOCALAPPDATA%\ShramkoGogglesLink\update-check.json) ------------------------------------

def default_state_path():
    base = os.environ.get('LOCALAPPDATA') or os.path.expanduser('~')
    return os.path.join(base, 'ShramkoGogglesLink', 'update-check.json')


def fresh_state():
    """A new state; the rollout bucket (0-99) is made here once and never leaves this PC."""
    return {'bucket': secrets.randbelow(100), 'serial': 0, 'feed': None, 'etags': {},
            'last_ok': 0.0, 'last_fail': 0.0, 'notice_day': {}, 'updated_shown': [], 'help_shown': [],
            'model': None}


def _sanitise(raw):
    """Keep only well-formed fields of a loaded state; a bad field falls back to its fresh value."""
    st = fresh_state()
    if not isinstance(raw, dict):
        return st
    if type(raw.get('bucket')) is int and 0 <= raw['bucket'] <= 99:
        st['bucket'] = raw['bucket']
    if type(raw.get('serial')) is int and raw['serial'] >= 0:
        st['serial'] = raw['serial']
    if raw.get('feed') is not None:
        st['feed'] = validate_feed(raw['feed'], min_serial=0)   # re-checked: the cache never prints raw text
    if isinstance(raw.get('etags'), dict):
        st['etags'] = {k: v for k, v in raw['etags'].items()
                       if isinstance(k, str) and isinstance(v, str) and len(v) <= 200}
    for key in ('last_ok', 'last_fail'):
        if type(raw.get(key)) in (int, float):
            st[key] = float(raw[key])
    if isinstance(raw.get('notice_day'), dict):
        st['notice_day'] = {k: v for k, v in raw['notice_day'].items() if isinstance(k, str) and isinstance(v, str)}
    for key in ('updated_shown', 'help_shown'):
        if isinstance(raw.get(key), list):
            st[key] = [v for v in raw[key] if isinstance(v, str)][-MAX_RECORDS:]
    if isinstance(raw.get('model'), str) and _clean_text(raw['model'], 40):
        st['model'] = raw['model']
    return st


def load_state(path=None):
    """The saved state, or a fresh one when the file is missing, too big or corrupt. Never raises."""
    path = path or default_state_path()
    try:
        with open(path, 'rb') as f:
            data = f.read(MAX_STATE_BYTES + 1)
        if len(data) > MAX_STATE_BYTES:
            return fresh_state()
        return _sanitise(json.loads(data.decode('utf-8')))
    except Exception:  # noqa: BLE001 - missing or corrupt file = fresh state
        return fresh_state()


def save_state(state, path=None):
    """Write the state atomically (temp file in the same folder, then os.replace). Raises OSError on failure."""
    path = path or default_state_path()
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    for key in ('updated_shown', 'help_shown'):
        state[key] = list(state.get(key, []))[-MAX_RECORDS:]
    days = state.get('notice_day', {})
    if len(days) > MAX_RECORDS:
        state['notice_day'] = dict(list(days.items())[-MAX_RECORDS:])
    tmp = '%s.%d.%s.tmp' % (path, os.getpid(), secrets.token_hex(4))  # unique per write
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(state, f, ensure_ascii=True, separators=(',', ':'))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def store_feed(state, feed):
    """Put a validated feed into the state and raise the rollback guard to its serial."""
    state['feed'] = feed
    state['serial'] = max(int(state.get('serial', 0)), feed['serial'])


def check_due(state, now=None):
    """Client rules 4 and 10: due after 24 h since the last good check and 6 h since the last failure;
    a stamp more than a day in the future (clock moved back) counts as due."""
    now = time.time() if now is None else now
    day = 24 * 3600
    last_ok, last_fail = state.get('last_ok', 0.0), state.get('last_fail', 0.0)
    if last_ok > now + day or last_fail > now + day:
        return True
    if now - last_ok < day:
        return False
    return now - last_fail >= 6 * 3600


# --- background check (client rules 4, 5; the thread body, never prints) ---------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is a failure: the feed URLs answer directly (measured), so a 3xx is not followed."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener():
    # build_opener has no cookie handler: no cookie is stored or sent. The system proxy is honoured.
    return urllib.request.build_opener(_NoRedirect())


def _fetch(url, etag, timeout, opener):
    """One GET. Returns (status, body or None, etag or None). Raises on network errors and HTTP errors
    other than 304. The body read is capped at MAX_FEED_BYTES + 1 (a longer body is refused later)."""
    headers = {'User-Agent': USER_AGENT}
    if etag:
        headers['If-None-Match'] = etag
    req = urllib.request.Request(url, headers=headers, method='GET')
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_FEED_BYTES + 1)
            return resp.status, body, resp.headers.get('ETag')
    except urllib.error.HTTPError as e:
        try:
            e.close()
        except Exception:  # noqa: BLE001
            pass
        if e.code == 304:
            return 304, None, None
        raise


def _host(url):
    return urllib.parse.urlsplit(url).hostname or '?'


def _reason(exc):
    if isinstance(exc, urllib.error.HTTPError):
        return 'HTTP %d' % exc.code
    if isinstance(exc, urllib.error.URLError):
        exc = exc.reason if isinstance(exc.reason, BaseException) else exc
    return type(exc).__name__


def check_once(urls, state_path, log, now=None, sleep=time.sleep, jitter=None, timeout=TIMEOUT_S, opener=None):
    """Thread body: refresh the local cache from the feed, at most once per 24 h (6 h after a failure).

    Sleeps `jitter` seconds first (default random 0-30 s), then one GET per URL in order; the next URL is
    tried only after a network error, 5xx, 429 or an invalid body. 304 keeps the cache and updates the stamp.
    Writes only `log` lines (one per call), never prints, never raises. Returns 'not-due', 'ok',
    'not-modified', 'unchanged' or 'failed' ('error' if something unexpected broke)."""
    try:
        state = load_state(state_path)
        if not check_due(state, now):
            return 'not-due'
        sleep(random.uniform(0, JITTER_MAX_S) if jitter is None else jitter)
        opener = opener or _opener()
        etags = dict(state.get('etags', {}))
        result, feed, why = None, None, []
        used = None
        for url in urls:
            used = url
            try:
                status, body, etag = _fetch(url, etags.get(url), timeout, opener)
            except urllib.error.HTTPError as e:
                why.append('%s %s' % (_host(url), _reason(e)))
                if e.code >= 500 or e.code == 429:
                    continue
                break                                   # 404 and the like: no fallback (design, endpoint)
            except Exception as e:  # noqa: BLE001 - network error, timeout, broken answer: try the next URL
                why.append('%s %s' % (_host(url), _reason(e)))
                continue
            if status == 304:
                result = 'not-modified'
                break
            feed = parse_feed(body, state)
            if feed is not None:
                result = 'ok'
            else:
                same = parse_feed(body, {'serial': max(0, state.get('serial', 0) - 1)})
                if same is not None and same['serial'] == state.get('serial'):
                    result = 'unchanged'                # same serial again (new ETag only): keep the cache
            if result:
                if etag and len(etag) <= MAX_ETAG_CHARS and etag.isprintable():
                    etags[url] = etag
                break
            why.append('%s %d invalid feed' % (_host(url), status))
        # Re-read the state just before writing: the start may have recorded shown lines meanwhile.
        stamp = time.time() if now is None else now
        state = load_state(state_path)
        if result:
            state['last_ok'] = stamp
            state['etags'] = {u: e for u, e in etags.items() if u in urls}
            if result == 'ok':
                store_feed(state, feed)
            save_state(state, state_path)
            log('update check: %s from %s' % ({'ok': '200', 'not-modified': '304',
                                               'unchanged': '200 unchanged'}[result], _host(used)))
            return result
        state['last_fail'] = stamp
        save_state(state, state_path)
        log('update check: failed (%s); cache kept' % ('; '.join(why) or 'no URL'))
        return 'failed'
    except Exception as e:  # noqa: BLE001 - the thread must never raise
        try:
            log('update check: error %s' % type(e).__name__)
        except Exception:  # noqa: BLE001
            pass
        return 'error'


# --- decision: which lines to show at this start ----------------------------------------------------------

def os_label(platform):
    """sys.platform -> the feed's OS names."""
    if platform.startswith('win'):
        return 'windows'
    if platform == 'darwin':
        return 'mac'
    if platform.startswith('linux'):
        return 'linux'
    return platform


def _fixed_block(feed):
    return '\n'.join('  - %s' % line for line in feed['fixed'])


def _help_matches(h, version, os_name, model):
    if 'below' in h and not is_newer(h['below'], version):
        return False
    if 'os' in h and os_name.lower() not in [o.lower() for o in h['os']]:
        return False
    if 'models' in h and (not model or model.lower() not in [m.lower() for m in h['models']]):
        return False
    return True


def decide(feed, state, version, os_name, page=DEFAULT_PAGE, now=None):
    """Lines to show at this start from the cached feed (client rules 7-9). Records what it returns in
    `state` (the caller saves it). Never shows anything when `latest` <= the running version, except the
    one-time 'Updated to' line when they are equal."""
    if not feed or version_tuple(version) is None:
        return []
    now = time.time() if now is None else now
    today = time.strftime('%Y-%m-%d', time.localtime(now))
    latest, lines = feed['latest'], []
    fixed = _fixed_block(feed)
    if is_newer(latest, version):
        if state.get('bucket', 99) < feed['rollout_percent']:
            if feed['safety']:
                lines += UPDATE_SAFETY.format(latest=latest, current=version, page=page, fixed=fixed).split('\n')
            elif state.setdefault('notice_day', {}).get(latest) != today:
                lines += UPDATE_AVAILABLE.format(latest=latest, current=version, page=page,
                                                 fixed=fixed).split('\n')
                state['notice_day'][latest] = today
    elif latest == version and version not in state.setdefault('updated_shown', []):
        lines += UPDATED_TO.format(current=version, fixed=fixed).split('\n')
        state['updated_shown'].append(version)
    h = feed.get('help')
    if h:
        key = '%s|%s' % (h['id'], version)
        if key not in state.setdefault('help_shown', []) and _help_matches(h, version, os_name, state.get('model')):
            lines.append(HELP_WANTED.format(text=h['text'], url=h['url']))
            state['help_shown'].append(key)
    return lines


# --- the hooks the launcher calls (contract 6) ------------------------------------------------------------

OFF_FLAG = '--no-update-check'
OFF_ENV = 'SHRAMKO_NO_UPDATE_CHECK'


def switched_off(argv):
    """True when the user asked for no update check (flag or SHRAMKO_NO_UPDATE_CHECK=1)."""
    return OFF_FLAG in list(argv or ()) or os.environ.get(OFF_ENV, '').strip() == '1'


def at_start(version, argv, page, say, log):
    """Plain stream start: show what the local cache says, then refresh the cache in a daemon thread.

    Off switch first: no file read, no thread, no socket. The start never waits for the network and the
    thread never calls `say` (only `log`). Never raises."""
    try:
        if switched_off(argv):
            return
        path = default_state_path()
        try:
            state = load_state(path)
            lines = decide(state.get('feed'), state, version, os_label(sys.platform), page=page)
            if lines:
                save_state(state, path)
                for line in lines:
                    say(line)
        except Exception as e:  # noqa: BLE001
            log('update check: show failed: %s' % type(e).__name__)
        threading.Thread(target=check_once, args=(tuple(FEED_URLS), path, log), name='update-check',
                         daemon=True).start()
    except Exception as e:  # noqa: BLE001
        try:
            log('update check: start failed: %s' % type(e).__name__)
        except Exception:  # noqa: BLE001
            pass


def remember_device(model):
    """Remember the goggles model for help-line filters (the next start reads it). Never raises."""
    try:
        text = _clean_text(model, 40) if isinstance(model, str) else None
        if not text:
            return
        path = default_state_path()
        state = load_state(path)
        if state.get('model') != text:
            state['model'] = text
            save_state(state, path)
    except Exception:  # noqa: BLE001
        pass
