# SPDX-License-Identifier: AGPL-3.0-or-later
"""The tinkerglass guard: our own service-mode path never acts on goggles that run tinkerglass.

tinkerglass (https://github.com/tinkerglass-org/tinkerglass, AGPL-3.0-or-later) is a mod platform for DJI
Goggles 3 that the user installs from its own web app. While its session runs, the goggles are in tinkerglass'
USB mode: the same VID:PID 2CA3:0020, bcdDevice 0x0540, and three interfaces of its own (class ff, subclass 0x54)
that Windows binds to WinUSB under one device-interface GUID. On such goggles an adb enable (DUML) would switch
that USB mode off, and our receiver would be installed next to tinkerglass' mods. The two must never act on the
same goggles, so the install path stops before its first adb query or DUML packet (reach_service_mode).

present() says, read-only, whether such goggles are on USB:
- Windows: SetupAPI lists the present device interfaces under tinkerglass' GUID. Nothing is opened.
  And, driver-independent (integration M2): a present USB node whose PnP hardware ID is
  USB\\VID_2CA3&PID_0020&REV_0540 (winpnp.usb_nodes), so goggles whose WinUSB binding is missing, still installing
  or replaced are stopped too. Either check hitting is a hit.
- elsewhere: the bcdDevice of the goggles the launcher already opened (PyUSB's cached device descriptor, no transfer;
  integration M1). Only when that cannot be read: PyUSB's device list through the launcher's own libusb-1.0 backend
  (goggles_usb.libusb1_backend, so a Mac without Homebrew is read too), a 2CA3:0020 device with bcdDevice 0x0540.
  Nothing is claimed.
It never raises. A check that cannot read says so in one log line and the other check decides; when no check can
read, one log line says so and the path goes on as it did before this guard ("could not look" is never silent).

The values are tinkerglass' contract (contract/device.json `usb` in its repository). Measured live 2026-12-05 on a
Goggles 3 with firmware 01.00.1600 and tinkerglass 0.1.1: the three interfaces were listed under this GUID.
"""
import sys

VID, PID = 0x2CA3, 0x0020
MODE_BCD = 0x0540
TG_GUID = '{FB3E79DB-1002-4C4B-8308-ED6AE1D27E4A}'

# Text (lead 31, 06.12): the author's proposal in #170, resting on tinkerglass' own web-app switch; the BACK boot
# bypass (tgd session.c) is in tinkerglass' code but not tried on goggles by anyone, so it is not offered here.
GUARD_TEXT = ('These goggles run tinkerglass (its USB mode is on), so this program stopped here:\n'
              '  its own receiver and tinkerglass must not act on the same goggles.\n'
              '  To use this program: in tinkerglass\' web app, turn off "Start automatically at power-on", then\n'
              '  switch the goggles off and on again. To show the PC screen through tinkerglass instead, use its own\n'
              '  PC Display.')


def _windows_paths(guid=TG_GUID):
    """Device-interface paths of the present interfaces published under `guid` (SetupAPI; nothing is opened)."""
    import ctypes as C
    from ctypes import wintypes as W

    class GUID(C.Structure):
        _fields_ = [('Data1', W.DWORD), ('Data2', W.WORD), ('Data3', W.WORD), ('Data4', C.c_ubyte * 8)]

    class IFDATA(C.Structure):
        _fields_ = [('cbSize', W.DWORD), ('InterfaceClassGuid', GUID), ('Flags', W.DWORD), ('Reserved', C.c_void_p)]

    h = guid.strip('{}').replace('-', '')
    g = GUID(int(h[0:8], 16), int(h[8:12], 16), int(h[12:16], 16))
    for i in range(8):
        g.Data4[i] = int(h[16 + 2 * i:18 + 2 * i], 16)
    s = C.WinDLL('setupapi', use_last_error=True)
    s.SetupDiGetClassDevsW.restype = C.c_void_p
    s.SetupDiGetClassDevsW.argtypes = [C.POINTER(GUID), C.c_wchar_p, W.HWND, W.DWORD]
    s.SetupDiEnumDeviceInterfaces.argtypes = [C.c_void_p, C.c_void_p, C.POINTER(GUID), W.DWORD, C.POINTER(IFDATA)]
    s.SetupDiGetDeviceInterfaceDetailW.argtypes = [C.c_void_p, C.POINTER(IFDATA), C.c_void_p, W.DWORD,
                                                   C.POINTER(W.DWORD), C.c_void_p]
    s.SetupDiDestroyDeviceInfoList.argtypes = [C.c_void_p]
    DIGCF_PRESENT, DIGCF_DEVICEINTERFACE = 0x02, 0x10
    devs = s.SetupDiGetClassDevsW(C.byref(g), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not devs or devs == C.c_void_p(-1).value:
        raise OSError('SetupDiGetClassDevsW failed (error %d)' % C.get_last_error())     # not "nothing found"
    paths = []
    try:
        i = 0
        while True:
            ifd = IFDATA()
            ifd.cbSize = C.sizeof(IFDATA)
            if not s.SetupDiEnumDeviceInterfaces(devs, None, C.byref(g), i, C.byref(ifd)):
                err = C.get_last_error()
                if err not in (0, 259):             # 259 = ERROR_NO_MORE_ITEMS: the end of the list
                    raise OSError('SetupDiEnumDeviceInterfaces failed (error %d)' % err)
                break
            i += 1
            need = W.DWORD(0)
            s.SetupDiGetDeviceInterfaceDetailW(devs, C.byref(ifd), None, 0, C.byref(need), None)
            if not need.value:
                continue
            buf = C.create_string_buffer(need.value)
            # SP_DEVICE_INTERFACE_DETAIL_DATA_W.cbSize: 8 on 64-bit Python, 6 on 32-bit
            C.cast(buf, C.POINTER(W.DWORD))[0] = 8 if C.sizeof(C.c_void_p) == 8 else 6
            if s.SetupDiGetDeviceInterfaceDetailW(devs, C.byref(ifd), buf, need, None, None):
                paths.append(C.wstring_at(C.addressof(buf) + 4))
    finally:
        s.SetupDiDestroyDeviceInfoList(devs)
    return paths


def _hardware_ids():
    """PnP hardware IDs of the present USB nodes, whatever driver they have or lack (winpnp.usb_nodes, the one
    SetupAPI enumeration the program already uses; read-only, no admin, nothing opened)."""
    import winpnp
    nodes = winpnp.usb_nodes()
    if not nodes:       # a PC always has USB root hubs: an empty list is a failed read (usb_nodes returns [] then)
        raise LookupError('the PnP USB node list is empty (could not be read)')
    return [hw for n in nodes for hw in (n.get('hwids') or ())]


def _pyusb_devices():
    """2CA3:0020 devices through the launcher's own libusb-1.0 backend (system library, else the libusb-package
    wheel), so this list sees what Goggles.open() sees (integration M1)."""
    import usb.core
    import goggles_usb
    return list(usb.core.find(find_all=True, idVendor=VID, idProduct=PID,
                              backend=goggles_usb.libusb1_backend()) or [])


def _opened_bcd(goggles):
    """bcdDevice of the goggles the launcher opened: PyUSB keeps the device descriptor, so this is no transfer."""
    for link in getattr(goggles, 'links', None) or ():
        dev = getattr(link, 'dev', None)
        if dev is not None:
            return dev.bcdDevice
    raise LookupError('the opened goggles carry no USB device')


_told = set()                       # log lines already given: a check that keeps failing is said once per run


def _note(log, text):
    if log is not None and text not in _told:
        _told.add(text)
        try:
            log(text)
        except Exception:  # noqa: BLE001 - logging must never change the decision
            pass


def detect(platform=None, windows_paths=None, devices=None, hardware_ids=None, goggles=None, log=None):
    """True when goggles in tinkerglass' USB mode are on USB. Every check is read-only; any hit is a hit.

    Windows runs both checks (interfaces under tinkerglass' GUID, then the driver-independent hardware ID).
    Elsewhere the opened goggles decide; the device list is asked only when they cannot be read. A check that
    cannot read is said in one log line and the next check decides. Raises only when no check could read;
    present() is the caller's function."""
    win = (platform or sys.platform) == 'win32'
    if win:
        guid_want = 'vid_%04x&pid_%04x' % (VID, PID)
        rev_want = 'vid_%04x&pid_%04x&rev_%04x' % (VID, PID, MODE_BCD)
        checks = [("interfaces under tinkerglass' GUID",
                   lambda: any(guid_want in p.lower() for p in (windows_paths or _windows_paths)())),
                  ('PnP hardware ID REV_%04X' % MODE_BCD,
                   lambda: any(rev_want in h.lower() for h in (hardware_ids or _hardware_ids)()))]
    else:
        checks = [('USB device list',
                   lambda: any(getattr(d, 'bcdDevice', None) == MODE_BCD for d in (devices or _pyusb_devices)()))]
        if goggles is not None:
            checks.insert(0, ('bcdDevice of the opened goggles', lambda: _opened_bcd(goggles) == MODE_BCD))
    failed, hit = [], False
    for name, check in checks:
        try:
            hit = bool(check())
        except Exception as e:  # noqa: BLE001 - said in the log below; the next check decides
            failed.append('%s (%s: %s)' % (name, type(e).__name__, e))
            continue
        if hit or not win:
            break                   # a hit; or elsewhere the opened goggles (or the list) answered
    if failed and len(failed) == len(checks):
        raise LookupError('; '.join(failed))
    if failed:
        _note(log, 'tinkerglass guard: could not read %s; decided by the other check' % '; '.join(failed))
    return hit


def present(goggles=None, log=None):
    """Read-only, never raises. When no check can read the USB state: one log line, then False (the path goes on
    as before this guard). `goggles`: what the Linux/macOS launcher opened; `log`: the launcher's one-line log."""
    try:
        return bool(detect(goggles=goggles, log=log))
    except Exception as e:  # noqa: BLE001 - a broken USB stack is not a reason to stop, but it is said
        _note(log, 'tinkerglass guard: could not read the USB state (%s); going on without the guard' % e)
        return False
