"""Launcher-side sampler of the PC state during a run (lane t3-d, stage d1.2; deviation 3 of the lane file).

Every ``period_s`` seconds one sample: the base name of the program in front (exe name only, e.g.
``Liftoff.exe``; never the window title, never the folder), whether its window covers its whole monitor
(fullscreen), the display mode of that monitor (``WxH@Hz``) and the GPU temperature and load (through
``eyepiece-pc/gpu_probe.py``: ``gpu_temps`` and its ``_nvml_dll``).

PRIVACY (ADV-19 B2, lead decision 4). The program in front is its own consent group (G4) that is NEVER
pre-ticked, also when it has a value. The samples live ONLY in memory: a ring of the last ``size`` samples in
this object. This module writes no file, prints nothing and calls no logger, so the samples never enter the run
log (which goes to group 1). Only the report code reads ``snapshot()``, and only into G4 (exe name, fullscreen)
or the technical groups (display mode, GPU), after the user's tick and preview.

Safety: its own daemon thread, a fixed period, bounded memory; every OS call is guarded, a failure gives an
empty field (``''`` or ``None``), never an exception. ``snapshot()`` never waits for a probe: a probe that hangs
stalls only the sampler thread, and ``stop()`` returns within its timeout. On systems other than Windows every
probe returns empty; Windows modules are imported only inside the Windows probe, never at import time.
"""
import collections
import ntpath
import os
import re
import sys
import threading
import time

PERIOD_S = 3.0
RING_SIZE = 200
EXE_RE = re.compile(r'[A-Za-z0-9._ -]{1,64}\.exe')
FIELDS = ('t_s', 'exe', 'fullscreen', 'mode', 'gpu_temp_c', 'gpu_load_pct')


def exe_base(path):
    """Full image path -> its base name if it looks like an exe name (``EXE_RE``), else ``''``."""
    try:
        name = ntpath.basename(str(path or '').strip())
        if name.lower().endswith('.exe'):
            name = name[:-4] + '.exe'
        return name if EXE_RE.fullmatch(name) else ''
    except Exception:  # noqa: BLE001
        return ''


def mode_text(mode):
    """(width, height, refresh Hz or None) -> ``'2560x1440@144'`` (``'2560x1440'`` without Hz); else ``''``."""
    try:
        w, h, hz = mode
        return '%dx%d' % (int(w), int(h)) + ('@%d' % int(hz) if hz else '')
    except Exception:  # noqa: BLE001
        return ''


def _gpu_probe():
    try:
        import gpu_probe
    except ImportError:
        here = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'eyepiece-pc')
        if here not in sys.path:
            sys.path.append(here)
        import gpu_probe
    return gpu_probe


def _win_foreground():
    """{'exe', 'fullscreen', 'mode'} of the window in front (Windows). Never reads the window title."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL('user32')          # own instances: the argtypes here do not touch ctypes.windll
    kernel32 = ctypes.WinDLL('kernel32')
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user32.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
    user32.MonitorFromWindow.argtypes = (wintypes.HWND, wintypes.DWORD)
    user32.MonitorFromWindow.restype = wintypes.HMONITOR
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                    ctypes.POINTER(wintypes.DWORD))
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)

    class MONITORINFOEXW(ctypes.Structure):
        _fields_ = [('cbSize', wintypes.DWORD), ('rcMonitor', wintypes.RECT), ('rcWork', wintypes.RECT),
                    ('dwFlags', wintypes.DWORD), ('szDevice', ctypes.c_wchar * 32)]

    user32.GetMonitorInfoW.argtypes = (wintypes.HMONITOR, ctypes.POINTER(MONITORINFOEXW))
    out = {}
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return out
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if pid.value:
        h = kernel32.OpenProcess(0x1000, False, pid.value)       # PROCESS_QUERY_LIMITED_INFORMATION
        if h:
            try:
                buf = ctypes.create_unicode_buffer(1024)
                size = wintypes.DWORD(1024)
                if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                    out['exe'] = exe_base(buf.value)         # the full path stays in this frame
            finally:
                kernel32.CloseHandle(h)
    mon = user32.MonitorFromWindow(hwnd, 2)                        # MONITOR_DEFAULTTONEAREST
    if mon:
        mi = MONITORINFOEXW()
        mi.cbSize = ctypes.sizeof(MONITORINFOEXW)
        if user32.GetMonitorInfoW(mon, ctypes.byref(mi)):
            rc = wintypes.RECT()
            if user32.GetWindowRect(hwnd, ctypes.byref(rc)):
                m = mi.rcMonitor
                out['fullscreen'] = bool(rc.left <= m.left and rc.top <= m.top
                                         and rc.right >= m.right and rc.bottom >= m.bottom)
            try:
                out['mode'] = mode_text(_gpu_probe()._mode(mi.szDevice))
            except Exception:  # noqa: BLE001
                pass
    return out


def _nvml_load(gp):
    """Highest NVIDIA GPU load in percent through gpu_probe's nvml.dll, or None."""
    import ctypes

    dll = gp._nvml_dll()
    if dll is None or dll.nvmlInit_v2() != 0:
        return None

    class Util(ctypes.Structure):
        _fields_ = [('gpu', ctypes.c_uint), ('memory', ctypes.c_uint)]

    best = None
    try:
        n = ctypes.c_uint()
        if dll.nvmlDeviceGetCount_v2(ctypes.byref(n)) != 0:
            return None
        for i in range(n.value):
            h = ctypes.c_void_p()
            u = Util()
            if dll.nvmlDeviceGetHandleByIndex_v2(i, ctypes.byref(h)) != 0:
                continue
            if dll.nvmlDeviceGetUtilizationRates(h, ctypes.byref(u)) != 0:
                continue
            best = max(best or 0, int(u.gpu))
    finally:
        dll.nvmlShutdown()
    return best


def _gpu():
    """{'gpu_temp_c', 'gpu_load_pct'}: the hottest and the busiest NVIDIA GPU; empty without nvml."""
    out = {}
    gp = _gpu_probe()
    try:
        temps = gp.gpu_temps() or {}
        if temps:
            out['gpu_temp_c'] = max(int(v) for v in temps.values())
    except Exception:  # noqa: BLE001
        pass
    try:
        load = _nvml_load(gp)
        if load is not None:
            out['gpu_load_pct'] = load
    except Exception:  # noqa: BLE001
        pass
    return out


def _empty():
    return {}


def default_probes(platform=None):
    """{'foreground': fn, 'gpu': fn}; each fn returns a dict with some of the sample fields."""
    if (platform or sys.platform) != 'win32':
        return {'foreground': _empty, 'gpu': _empty}
    return {'foreground': _win_foreground, 'gpu': _gpu}


def _clean(raw):
    """Probe output -> only known fields with the right types (anything else is dropped)."""
    out = {}
    if not isinstance(raw, dict):
        return out
    if isinstance(raw.get('exe'), str):
        out['exe'] = exe_base(raw['exe'])
    if isinstance(raw.get('fullscreen'), bool):
        out['fullscreen'] = raw['fullscreen']
    if isinstance(raw.get('mode'), str) and re.fullmatch(r'\d{2,5}x\d{2,5}(@\d{1,3})?', raw['mode']):
        out['mode'] = raw['mode']
    for k in ('gpu_temp_c', 'gpu_load_pct'):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 200:
            out[k] = v
    return out


class Sampler:
    """In-memory sampler: ``start()``, ``stop(timeout)``, ``snapshot()``, ``sample_once()``."""

    def __init__(self, period_s=PERIOD_S, size=RING_SIZE, probes=None, clock=time.monotonic):
        self.period_s = float(period_s)
        self._probes = probes if probes is not None else default_probes()
        self._clock = clock
        self._t0 = clock()
        self._ring = collections.deque(maxlen=max(1, int(size)))
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()

    def sample_once(self):
        """One sample (dict with ``FIELDS``); empty fields where a probe failed. Never raises."""
        s = {'t_s': None, 'exe': '', 'fullscreen': None, 'mode': '', 'gpu_temp_c': None, 'gpu_load_pct': None}
        try:
            s['t_s'] = round(self._clock() - self._t0, 1)
        except Exception:  # noqa: BLE001
            pass
        for name in ('foreground', 'gpu'):
            fn = self._probes.get(name) if isinstance(self._probes, dict) else None
            if fn is None:
                continue
            try:
                s.update(_clean(fn()))
            except Exception:  # noqa: BLE001 - a failed OS call is an empty field
                pass
        return s

    def _add(self, sample):
        with self._lock:
            self._ring.append(sample)

    def _loop(self, stop):
        while not stop.is_set():
            self._add(self.sample_once())
            stop.wait(self.period_s)

    def start(self):
        """Start the daemon thread (no-op while it runs)."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop = threading.Event()             # a fresh event: an old hung thread keeps its own
        self._thread = threading.Thread(target=self._loop, args=(self._stop,), name='shramko-foreground',
                                        daemon=True)
        self._thread.start()

    def stop(self, timeout=1.0):
        """Ask the thread to end and wait at most ``timeout`` s. True when it ended."""
        self._stop.set()
        t = self._thread
        if t is None:
            return True
        t.join(max(0.0, float(timeout)))
        return not t.is_alive()

    def snapshot(self):
        """Copies of the samples in the ring, oldest first. Never waits for a probe."""
        with self._lock:
            return [dict(x) for x in self._ring]


def summarise(samples):
    """Samples -> {'samples', 'exe_counts' {name: n}, 'fullscreen_share' (0..1 or None), 'modes' [distinct, in
    order], 'gpu_temp_max_c', 'gpu_load_max_pct'}. ``exe_counts`` and ``fullscreen_share`` belong to G4 only."""
    exe, modes, full = {}, [], []
    temps, loads = [], []
    for s in samples or []:
        if s.get('exe'):
            exe[s['exe']] = exe.get(s['exe'], 0) + 1
        if s.get('mode') and s['mode'] not in modes:
            modes.append(s['mode'])
        if isinstance(s.get('fullscreen'), bool):
            full.append(s['fullscreen'])
        if s.get('gpu_temp_c') is not None:
            temps.append(s['gpu_temp_c'])
        if s.get('gpu_load_pct') is not None:
            loads.append(s['gpu_load_pct'])
    return {'samples': len(samples or []), 'exe_counts': exe,
            'fullscreen_share': round(sum(full) / len(full), 2) if full else None, 'modes': modes,
            'gpu_temp_max_c': max(temps) if temps else None, 'gpu_load_max_pct': max(loads) if loads else None}
