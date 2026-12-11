"""What the PC does when it is closed without Ctrl+C (lane t1-d).

Closing the console window, logging off and shutting Windows down give a console program about 5 s
before Windows ends it; the clean stop (deploy_goggles3.stop_receiver) takes 5-11 s. So this handler
does not try the clean stop: it sends the goggles one short command (deploy_goggles3.request_stop: the
watchdog on the goggles does the stop at once) and ends the process within EXIT_BUDGET_S. When even
that command does not get through (cable pulled, PC asleep, killed by force), the watchdog acts by
itself after its no-client timeout.

Handled: Windows CTRL_CLOSE / CTRL_LOGOFF / CTRL_SHUTDOWN / CTRL_BREAK (SetConsoleCtrlHandler through
ctypes), SIGBREAK, SIGTERM, and SIGHUP on macOS and Linux. Ctrl+C is left to the normal path
(KeyboardInterrupt -> the clean stop in the launcher's finally). Note from the Windows docs: a console
program that has loaded user32.dll does not get LOGOFF and SHUTDOWN; then the watchdog's timeout covers it.
"""
import os
import re
import signal
import threading
import time

CTRL_C, CTRL_BREAK, CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN = 0, 1, 2, 5, 6
EVENT_NAMES = {CTRL_BREAK: 'Ctrl+Break', CTRL_CLOSE: 'the window was closed', CTRL_LOGOFF: 'Windows log-off',
               CTRL_SHUTDOWN: 'Windows shutdown'}
EXIT_BUDGET_S = 3.0          # from the event to the end of the stop request; Windows allows about 5 s
# Steps before the exit (add_before_exit; today the web360 display restore, review B r2 N2) run AFTER the stop
# request, each on its own thread, until EXIT_DEADLINE_S from the event; then os._exit whatever they did. The
# request takes at most EXIT_BUDGET_S - 0.3 = 2.7 s, so the steps get at least 1.8 s; 0.5 s stays below Windows'
# ~5 s. Without such steps the exit comes right after the request, as before.
EXIT_DEADLINE_S = 4.5
REQUEST_TIMEOUT_S = 2.5      # the one adb command gets at most this long
EXIT_CODE = 130
ALIVE_EVERY_S = 5.0          # keep-alive period; the watchdog's shortest timer (no client) is 20 s
PROGRESS_S = 45.0            # no main-loop progress for this long: the keep-alive stops (longest quiet step ~30 s)

_KEEP = []                   # the ctypes callback must stay referenced while installed
_CURRENT = []                # the Deadman of install(), set once its console handler is in place (B r3 M2)
# Fix D6 (live run 21b): process-wide "dead-man fired". Set as the FIRST action of request(), before the stop
# request, ONLY when a step before the exit is registered (lead 21, D6b: only a --web360 session has such steps;
# without them the 1.4.0 path runs unchanged and this is never set); from then on nothing in the process may talk to the goggles again (no capture restart, no new
# connection, no head-tracking request, no keep-alive, no deploy step, no stream byte). eyepiece_pc reads it
# through sys.modules (the sender alone has no deadman, then it is never set).
STOPPING = threading.Event()


def stopping():
    """True once a dead-man event (window close, Ctrl+Break, SIGTERM, log-off, shutdown) has fired."""
    return STOPPING.is_set()


PARK_S = 30.0                # request() exits within EXIT_DEADLINE_S; past this the park ends the process itself


def park_if_stopping():
    """Never returns once dead-man has fired: the calling thread (a deploy step) waits for request()'s exit and
    talks to nothing (fix D6)."""
    if not STOPPING.is_set():
        return
    end = time.monotonic() + PARK_S
    while time.monotonic() < end:
        time.sleep(0.2)
    os._exit(EXIT_CODE)


def current():
    """The process's Deadman, or None (web360.display hands its restore to it). None until install() has its
    console handler in place (on Windows; elsewhere at install()), so a restore never goes to a handler that never
    runs: without it the display's own console handler restores."""
    return _CURRENT[0] if _CURRENT else None


class Deadman:
    """request(why): send the stop request if a receiver of this session runs, run the steps before the exit
    (bounded), then exit. active() -> bool says whether the goggles have our receiver (deploy_goggles3.SESSION)."""

    def __init__(self, send, active, log=print, exit=os._exit, budget_s=EXIT_BUDGET_S,
                 request_timeout_s=REQUEST_TIMEOUT_S, deadline_s=EXIT_DEADLINE_S):
        self.send, self.active, self.log, self.exit = send, active, log, exit
        self.budget_s, self.request_timeout_s, self.deadline_s = budget_s, request_timeout_s, deadline_s
        self.fired = threading.Event()
        self.before_exit = []
        self._last = []               # steps that run after every other step (web360: the browser, fix 21 D2)

    def add_before_exit(self, step, last=False):
        """step() runs after the stop request and before the exit, until deadline_s from the event. last=True:
        after every step added without it (web360: the browser ends after the display restore)."""
        if last:
            self._last.append(step)
            self.before_exit.append(step)
            return
        at = next((i for i, s in enumerate(self.before_exit) if s in self._last), len(self.before_exit))
        self.before_exit.insert(at, step)

    def remove_before_exit(self, step):
        """The step is no longer needed (web360: the session put the monitor mode back itself)."""
        for steps in (self.before_exit, self._last):
            try:
                steps.remove(step)
            except ValueError:
                pass

    def _steps(self, t0):
        for step in list(self.before_exit):
            left = self.deadline_s - (time.monotonic() - t0)
            th = threading.Thread(target=self._call, args=(step,), daemon=True)
            th.start()
            th.join(max(0.0, left))
            if th.is_alive():
                self._say('a step before the exit did not finish in time; the next start finishes it')
                return

    def _call(self, step):
        try:
            step()
        except Exception as e:  # noqa: BLE001 - never block the exit
            self._say('a step before the exit failed (%s)' % (str(e)[:160],))

    def _send(self, result):
        try:
            self.send(self.request_timeout_s)
            result['ok'] = True
        except Exception as e:  # noqa: BLE001 - the watchdog's timeout is the fallback
            result['err'] = str(e)[:200]

    def request(self, why):
        # fix D6, lead 21 (D6b): the signal only where dead-man has steps before the exit, i.e. only in a --web360
        # session (display hold, browser). Without steps this is the 1.4.0 path: stream bytes and keep-alives go
        # on during the request, the exit comes right after it, nothing waits on STOPPING.
        if self.before_exit:
            STOPPING.set()            # fix D6: every thread sees "stopping" before the request and the steps
        if self.fired.is_set():       # a second event while the first one is being handled
            return
        self.fired.set()
        t0 = time.monotonic()
        try:
            act = self.active()
            if act:
                result = {}
                th = threading.Thread(target=self._send, args=(result,), daemon=True)
                th.start()
                th.join(max(0.1, self.budget_s - 0.3))
                if act == UNGUARDED:
                    # F2 (fix-tmp-order round 2): closed-folder goggles, between the SELinux write and the
                    # watchdog's start; the request is still sent (a watchdog that just started acts on it)
                    self._say(f'{why}: no watchdog was running on the goggles yet as far as this PC knows; '
                              'SELinux stays permissive until the goggles are switched off: switch them off and on')
                elif result.get('ok'):
                    self._say(f'{why}: asked the goggles to return to their own state now')
                else:
                    self._say(f'{why}: the goggles did not take the stop request '
                              f'({result.get("err", "no answer in time")}); they return to their own '
                              'state by themselves within about 20 s')
            else:
                self._say(f'{why}: nothing of ours runs on the goggles')
        except Exception:  # noqa: BLE001 - never block the exit
            pass
        if self.before_exit:          # D6b: a step registered during the request (a 360 session starting in that
            STOPPING.set()            # window) still runs only after every thread sees "stopping"
        self._steps(t0)               # review B r2 N2: after the request, never before it
        self._say('exit after %.1f s' % (time.monotonic() - t0))
        self.exit(EXIT_CODE)

    def _say(self, text):
        try:
            self.log(text)
        except Exception:  # noqa: BLE001
            pass

    # -- Windows console events -----------------------------------------------------------------
    def on_ctrl(self, ctrl_type):
        """HandlerRoutine body. False for Ctrl+C (the normal KeyboardInterrupt path); for the other
        events the request, then exit (does not return when exit is os._exit)."""
        if ctrl_type == CTRL_C:
            return False
        self.request(EVENT_NAMES.get(ctrl_type, f'console event {ctrl_type}'))
        return True

    def on_signal(self, signum, _frame=None):
        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = str(signum)
        self.request(f'signal {name}')


UNGUARDED = 'unguarded'      # truthy: session_active in the pre-guard window (no watchdog of this session yet)


def session_active(session):
    """True from this session's SELinux write (or adoption) until its stop has finished: then a close
    must send the stop request (deploy_goggles3.SESSION). UNGUARDED (also true) on closed-folder goggles
    between the SELinux write and the watchdog's start (SESSION['wd_pending']): nothing returns them to
    their own state before power-off, and the close handler must say so (fix-tmp-order round 2, F2)."""
    if session.get('selinux_wrote') and session.get('wd_pending') and not session.get('receiver_started'):
        return UNGUARDED
    return bool(session.get('receiver_started') or session.get('selinux_wrote'))


_INSTALLED = []              # the KeepAlive of install(); progress() marks it


def progress():
    """The program's main loop made progress (the launcher calls this from its log and status lines: deploy steps,
    encoder probes, the stream loop's stats every 3 s). Only the thread that runs that loop counts: the main thread
    (the console), or the `owner` install() was given (train GUI K1: the program window runs the launcher's main()
    in its session thread). Calls from other threads do not count, so a hung or ended loop stops the keep-alive."""
    me = threading.current_thread()
    for ka in _INSTALLED:
        if me is (ka.owner or threading.main_thread()):
            ka.progress()


def marking(log):
    """log, wrapped so that each line also marks progress (deploy steps of the Mac and CLI entry points)."""
    def out(*a, **k):
        progress()
        return log(*a, **k)
    return out


# t3-b stage 2 (#76): a stats line marks progress only when the goggles' `shown` counter grew.
# The counter is "shown N dropped" of the 3 s stats line (eyepiece_pc.session, contract C1); the tail's
# "shown 37.3 fps" and log lines such as "start notice shown: version ..." are not it.
_SHOWN_RE = re.compile(r'(?:^|\|)\s*shown (\d+) dropped -?\d+')
_PAUSED_RE = re.compile(r'\|\s*paused (\S+)')
_PLAYER_HELD_RE = re.compile(r'^360: [^|]* (?:paused|end)\s*(?:\||$)')
PICTURE_STOPPED_LINE = 'picture stopped:'      # t3-b r2: = eyepiece_pc.PICTURE_STOPPED + ':' (test checks it)
PICTURE_BACK_LINE = 'picture back:'            # t3-b r2: = eyepiece_pc.PICTURE_BACK + ':'


class ShownProgress:
    """Keeps the last `shown` value seen in stats lines. __call__(line) -> True when the line is progress for
    the keep-alive (rules in stats_progress). Never raises."""

    def __init__(self):
        self.base = None            # last `shown` seen; None = no stats line with a counter yet
        self.retry = False          # t3-b r2: between `picture stopped:` and `picture back:` (the sender's RETRY)

    def __call__(self, line):
        try:
            if line.startswith(PICTURE_STOPPED_LINE):
                self.retry = True                   # RETRY: from here only real `shown` growth is progress
                return False
            if line.startswith(PICTURE_BACK_LINE):
                self.retry = False                  # the retry reached the confirmed picture
                return True
            m = _SHOWN_RE.search(line)
            if m is None:
                return not self.retry               # no counter: deploy step, probe, restart reason (today)
            n = int(m.group(1))
            p = _PAUSED_RE.search(line)
            held = (p is not None and p.group(1) != 'False') or _PLAYER_HELD_RE.search(line) is not None
            base = self.base
            if base is None or n < base:
                base = 0                            # first line, or a new session restarted the count at 0
            self.base = n
            if held:
                return not self.retry               # health/idle pause, the 360 player's pause or end (today)
            return n > base
        except Exception:  # noqa: BLE001 - the safe answer is today's behaviour, see stats_progress
            return not self.retry

    def reset(self):
        self.base = None
        self.retry = False


_SHOWN = ShownProgress()


def stats_progress(line):
    """True when a sender stats line is progress for the keep-alive of the goggles' watchdog.

    - t3-b r2: the sender's RETRY, from a `picture stopped:` line (False) to a `picture back:` line (True): only
      real `shown` growth is progress; every other line, paused or malformed ones too, is False. RETRY ends the
      run within SHOWN_BACK_S, so the keep-alive cannot lapse on a stream that recovers;
    - no `shown N dropped` counter in the line (deploy steps, encoder probes, restart reasons): True, as every
      line was before;
    - counter present and the stream is paused (`paused` field not `False`) or the 360 player is paused or at
      its end: True (frames do not have to grow there); the value becomes the new base;
    - counter present otherwise: True only when N is above the base. The base is the last N seen; on the first
      line, and when N is below the last N (a reconnect starts a new session that counts from 0), the base is 0,
      so a new session is progress as soon as it shows a frame and never by its restart alone;
    - anything malformed (not a string, a parse error): True. The safe answer is today's behaviour: False on a
      healthy stream lets the keep-alive lapse after 45 s and the watchdog ends the user's flight; True only keeps
      the old defect for that one line, and the sender's own guard (PictureStopped) still ends a stopped picture.
    Not thread-aware: the launcher calls it from on_stats in the main thread, as progress() expects."""
    return _SHOWN(line)


def reset_stats_progress():
    _SHOWN.reset()


def in_picture_retry():
    """t3-b r2: True while the sender is in RETRY (see stats_progress); R-b1 part 2 item 4 uses it for other lines."""
    return _SHOWN.retry


def stats_marking(log):
    """log for the sender's stats lines (args.on_stats): marks progress only when stats_progress says so."""
    def out(line, *a, **k):
        if stats_progress(line):
            progress()
        return log(line, *a, **k)
    return out


def run_stream(eyepiece_pc, argv):
    """eyepiece_pc.main(argv) for the entry points other than the Windows launcher (mac/goggles_link_mac.py,
    deploy_goggles3.main): the stream loop's stats lines and quiet steps mark progress, so the keep-alive
    of install() keeps going while the stream runs (gate-5 review: without it the watchdog acts ~90 s in)."""
    eyepiece_pc.utf8_line_output()
    args = eyepiece_pc.parse_args(argv)
    reset_stats_progress()
    args.on_stats = stats_marking(args.on_stats)     # t3-b stage 2: a flat `shown` is not progress
    args.on_progress = progress
    total = eyepiece_pc.run(args)
    print('done: sent %d frames, goggles displayed %d' % (total['sent'], total['shown']))
    return total


class KeepAlive:
    """While active() and the main loop made progress within progress_s, touch() every every_s
    (deploy_goggles3.keep_alive: the watchdog's keep-alive file). The watchdog's no-client and stall timers
    then count only while this process cannot reach the goggles (killed, PC asleep, cable pulled) or its main
    loop is stuck (round-2 review 4), not while it probes encoders or pauses. Errors are ignored."""

    def __init__(self, touch, active, every_s=ALIVE_EVERY_S, progress_s=PROGRESS_S, owner=None):
        self.touch, self.active, self.every_s, self.progress_s = touch, active, every_s, progress_s
        self.owner = owner          # the thread whose progress() counts; None = the main thread (the console)
        self.stopped = threading.Event()
        self.last = None            # monotonic time of the last progress(); None = none yet

    def progress(self):
        self.last = time.monotonic()

    def tick(self):
        try:
            if STOPPING.is_set():     # fix D6: no keep-alive after the stop request
                return False
            if self.active() and self.last is not None and time.monotonic() - self.last <= self.progress_s:
                self.touch()
                return True
        except Exception:  # noqa: BLE001 - the watchdog's own timers are the fallback
            pass
        return False

    def run(self):
        while not self.stopped.wait(self.every_s):
            self.tick()

    def start(self):
        threading.Thread(target=self.run, name='watchdog-keepalive', daemon=True).start()
        return self


def install(adb, active, log=print, request_stop=None, keep_alive=None, owner=None):
    """Install the handlers for this process and start the keep-alive thread. request_stop(adb, timeout)
    and keep_alive(adb) default to deploy_goggles3's. `owner`: the thread whose progress() feeds the keep-alive;
    None = the main thread (every console entry point); the program window passes its session thread (K1).
    Returns the Deadman (tests call its methods directly); its .keepalive is the KeepAlive."""
    if request_stop is None or keep_alive is None:
        import deploy_goggles3
        request_stop = request_stop or deploy_goggles3.request_stop
        keep_alive = keep_alive or deploy_goggles3.keep_alive
    dm = Deadman(lambda timeout: request_stop(adb, timeout=timeout), active, log=log)
    dm.keepalive = KeepAlive(lambda: keep_alive(adb), active, owner=owner)
    dm.keepalive.progress()
    for old in _INSTALLED:   # train GUI adversary M2: a window session's install() ends the previous session's
        old.stopped.set()    # keep-alive thread (it no longer gets progress; this only ends the thread early)
    _INSTALLED[:] = [dm.keepalive.start()]
    if os.name == 'nt':
        try:
            import ctypes
            from ctypes import wintypes
            proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
            cb = proto(lambda t: bool(dm.on_ctrl(t)))
            if ctypes.windll.kernel32.SetConsoleCtrlHandler(cb, True):
                _KEEP.append(cb)
                _CURRENT[:] = [dm]   # review B r3 M2: current() only once the console handler is in place
        except Exception as e:  # noqa: BLE001
            log(f'console close handler not installed ({e}); the watchdog on the goggles still covers it')
    else:
        _CURRENT[:] = [dm]
    for name in ('SIGBREAK', 'SIGTERM', 'SIGHUP'):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            signal.signal(sig, dm.on_signal)
        except (ValueError, OSError):      # not the main thread, or not allowed here
            pass
    return dm
