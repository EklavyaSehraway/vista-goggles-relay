"""Windows Plug-and-Play helpers (ctypes, no extra packages).

What this module answers for the launcher:
  - is the goggles' USB device present, in which mode, and which driver sits on each interface;
  - where is the WinUSB device path of an interface (when it is on Microsoft's WinUSB driver);
  - bind Microsoft's own in-box WinUSB driver to an interface that has no usable driver
    (needs administrator rights, so the launcher re-runs itself elevated for this one step).

Nothing here ships a third-party driver: the only driver ever installed is winusb.sys from
C:\\Windows\\INF\\winusb.inf, which is part of Windows.

Part of Shramko Goggles Link (AGPL-3.0-or-later).
"""
import ctypes as C
import os
import subprocess
import sys
import time
from ctypes import wintypes as W

import device_profiles

VIDPID = 'VID_2CA3&PID_0020'
# Our own device-interface GUID for the goggles' DUML bulk interface on WinUSB.
SHRAMKO_GUID = '{5C1B7A0E-3B6D-4E0A-9C55-6A7B0D2E9F31}'
ADB_GUID = '{F72FE0D4-CBCB-407D-8814-9ED673D0DD6B}'

DIGCF_PRESENT = 0x02
DIGCF_ALLCLASSES = 0x04
DIGCF_DEVICEINTERFACE = 0x10
SPDRP_DEVICEDESC = 0
SPDRP_HARDWAREID = 1
SPDRP_SERVICE = 4
SPDRP_CLASS = 7
SPDRP_FRIENDLYNAME = 12
SPDRP_LOCATION_INFORMATION = 13
SPDIT_CLASSDRIVER = 1
DI_ENUMSINGLEINF = 0x00010000
DI_FLAGSEX_ALLOWEXCLUDEDDRVS = 0x00000800
DICS_FLAG_GLOBAL = 1
DIREG_DEV = 1
KEY_SET_VALUE = 0x0002
KEY_QUERY_VALUE = 0x0001
INVALID_HANDLE = C.c_void_p(-1).value
CM_PROB_FAILED_INSTALL = 28


class GUID(C.Structure):
    _fields_ = [('Data1', W.DWORD), ('Data2', W.WORD), ('Data3', W.WORD), ('Data4', C.c_ubyte * 8)]

    @classmethod
    def parse(cls, s):
        g = cls()
        if C.windll.ole32.CLSIDFromString(C.c_wchar_p(s), C.byref(g)) != 0:
            raise ValueError('bad GUID %r' % s)
        return g


class SP_DEVINFO_DATA(C.Structure):
    _fields_ = [('cbSize', W.DWORD), ('ClassGuid', GUID), ('DevInst', W.DWORD), ('Reserved', C.c_void_p)]


class SP_DEVICE_INTERFACE_DATA(C.Structure):
    _fields_ = [('cbSize', W.DWORD), ('InterfaceClassGuid', GUID), ('Flags', W.DWORD), ('Reserved', C.c_void_p)]


class SP_DRVINFO_DATA(C.Structure):
    _fields_ = [('cbSize', W.DWORD), ('DriverType', W.DWORD), ('Reserved', C.c_void_p),
                ('Description', W.WCHAR * 256), ('MfgName', W.WCHAR * 256), ('ProviderName', W.WCHAR * 256),
                ('DriverDate', W.FILETIME), ('DriverVersion', C.c_ulonglong)]


class SP_DRVINFO_DETAIL_DATA(C.Structure):
    _fields_ = [('cbSize', W.DWORD), ('InfDate', W.FILETIME), ('CompatIDsOffset', W.DWORD),
                ('CompatIDsLength', W.DWORD), ('Reserved', C.c_size_t), ('SectionName', W.WCHAR * 256),
                ('InfFileName', W.WCHAR * 260), ('DrvDescription', W.WCHAR * 256), ('HardwareID', W.WCHAR * 1)]


# Entries of C:\Windows\INF\winusb.inf by install section and hardware id. Their descriptions are
# localized ("WinUSB-Gerät" on German Windows, issue #7 by Timon-sys), these two never are.
WINUSB_INF_ENTRIES = {
    'winusb device': ('WINUSB', 'USB\\MS_COMP_WINUSB'),
    'adb device': ('ADB', 'USB\\Class_ff&SubClass_42&Prot_01'),
}


def pick_inf_entry(entries, model):
    """Index of the winusb.inf entry for `model` ('WinUsb Device' or 'ADB Device') in
    `entries` = [(description, section, hardware id)], matched by section or hardware id, never by
    the (localized) description. Raises KeyError for an unknown model, returns None if absent."""
    section, hwid = WINUSB_INF_ENTRIES[model.strip().lower()]
    both = either = None
    for i, (_desc, sec, hw) in enumerate(entries):
        s_ok = (sec or '').strip().lower() == section.lower()
        h_ok = (hw or '').strip().lower() == hwid.lower()
        if s_ok and h_ok and both is None:
            both = i
        elif (s_ok or h_ok) and either is None:
            either = i
    return both if both is not None else either


def _drv_detail(s, h, dd, drv):
    """(section name, first hardware id) of a driver entry; ('', '') if Windows does not say."""
    size = 8192
    buf = C.create_string_buffer(size)
    det = C.cast(buf, C.POINTER(SP_DRVINFO_DETAIL_DATA)).contents
    det.cbSize = C.sizeof(SP_DRVINFO_DETAIL_DATA)
    need = W.DWORD(0)
    if not s.SetupDiGetDriverInfoDetailW(h, C.byref(dd), C.byref(drv), buf, size, C.byref(need)):
        return '', ''
    hwid = C.wstring_at(C.addressof(det) + SP_DRVINFO_DETAIL_DATA.HardwareID.offset)
    return det.SectionName, hwid


class SP_DEVINSTALL_PARAMS(C.Structure):
    _fields_ = [('cbSize', W.DWORD), ('Flags', W.DWORD), ('FlagsEx', W.DWORD), ('hwndParent', W.HWND),
                ('InstallMsgHandler', C.c_void_p), ('InstallMsgHandlerContext', C.c_void_p),
                ('FileQueue', C.c_void_p), ('ClassInstallReserved', C.c_void_p), ('Reserved', W.DWORD),
                ('DriverPath', W.WCHAR * 260)]


def _api():
    s = C.WinDLL('setupapi', use_last_error=True)
    cm = C.WinDLL('cfgmgr32', use_last_error=True)
    s.SetupDiGetClassDevsW.restype = C.c_void_p
    s.SetupDiGetClassDevsW.argtypes = [C.c_void_p, C.c_wchar_p, W.HWND, W.DWORD]
    s.SetupDiCreateDeviceInfoList.restype = C.c_void_p
    s.SetupDiCreateDeviceInfoList.argtypes = [C.c_void_p, W.HWND]
    s.SetupDiDestroyDeviceInfoList.argtypes = [C.c_void_p]
    s.SetupDiEnumDeviceInfo.argtypes = [C.c_void_p, W.DWORD, C.POINTER(SP_DEVINFO_DATA)]
    s.SetupDiGetDeviceInstanceIdW.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), C.c_wchar_p, W.DWORD,
                                              C.POINTER(W.DWORD)]
    s.SetupDiGetDeviceRegistryPropertyW.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), W.DWORD,
                                                    C.POINTER(W.DWORD), C.c_void_p, W.DWORD, C.POINTER(W.DWORD)]
    s.SetupDiEnumDeviceInterfaces.argtypes = [C.c_void_p, C.c_void_p, C.POINTER(GUID), W.DWORD,
                                              C.POINTER(SP_DEVICE_INTERFACE_DATA)]
    s.SetupDiGetDeviceInterfaceDetailW.argtypes = [C.c_void_p, C.POINTER(SP_DEVICE_INTERFACE_DATA), C.c_void_p,
                                                   W.DWORD, C.POINTER(W.DWORD), C.POINTER(SP_DEVINFO_DATA)]
    s.SetupDiOpenDeviceInfoW.argtypes = [C.c_void_p, C.c_wchar_p, W.HWND, W.DWORD, C.POINTER(SP_DEVINFO_DATA)]
    s.SetupDiGetDeviceInstallParamsW.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA),
                                                 C.POINTER(SP_DEVINSTALL_PARAMS)]
    s.SetupDiSetDeviceInstallParamsW.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA),
                                                 C.POINTER(SP_DEVINSTALL_PARAMS)]
    s.SetupDiBuildDriverInfoList.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), W.DWORD]
    s.SetupDiEnumDriverInfoW.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), W.DWORD, W.DWORD,
                                         C.POINTER(SP_DRVINFO_DATA)]
    s.SetupDiGetDriverInfoDetailW.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), C.POINTER(SP_DRVINFO_DATA),
                                              C.c_void_p, W.DWORD, C.POINTER(W.DWORD)]
    s.SetupDiSetSelectedDriverW.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), C.POINTER(SP_DRVINFO_DATA)]
    s.SetupDiOpenDevRegKey.restype = C.c_void_p
    s.SetupDiOpenDevRegKey.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), W.DWORD, W.DWORD, W.DWORD, W.DWORD]
    cm.CM_Get_DevNode_Status.argtypes = [C.POINTER(W.ULONG), C.POINTER(W.ULONG), W.DWORD, W.ULONG]
    cm.CM_Disable_DevNode.argtypes = [W.DWORD, W.ULONG]
    cm.CM_Enable_DevNode.argtypes = [W.DWORD, W.ULONG]
    return s, cm


def _prop(s, h, dd, prop):
    buf = C.create_unicode_buffer(1024)
    if s.SetupDiGetDeviceRegistryPropertyW(h, C.byref(dd), prop, None, buf, C.sizeof(buf), None):
        return buf.value
    return ''


def _prop_multi(s, h, dd, prop):
    """A REG_MULTI_SZ property as a list, e.g. SPDRP_HARDWAREID: ['USB\\VID_2CA3&PID_0020&REV_0540', ...]."""
    buf = C.create_unicode_buffer(2048)
    if s.SetupDiGetDeviceRegistryPropertyW(h, C.byref(dd), prop, None, buf, C.sizeof(buf), None):
        return [x for x in buf[:].split('\0') if x]
    return []


class DEVPROPKEY(C.Structure):
    _fields_ = [('fmtid', GUID), ('pid', W.ULONG)]


def _bus_name(s, h, dd):
    """The name the device gives itself on the bus (USB product string), e.g. 'Goggles3-<serial>'."""
    key = DEVPROPKEY()
    key.fmtid = GUID.parse('{540B947E-8B40-45BC-A8A2-6A0B894CBDA2}')    # DEVPKEY_Device_BusReportedDeviceDesc
    key.pid = 4
    ptype = W.ULONG(0)
    buf = C.create_unicode_buffer(512)
    try:
        fn = s.SetupDiGetDevicePropertyW
        fn.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), C.POINTER(DEVPROPKEY), C.POINTER(W.ULONG),
                       C.c_void_p, W.DWORD, C.POINTER(W.DWORD), W.DWORD]
        if fn(h, C.byref(dd), C.byref(key), C.byref(ptype), buf, C.sizeof(buf), None, 0):
            return buf.value
    except Exception:  # noqa: BLE001
        pass
    return ''


def _ids(inst):
    """(vid, pid, mi) parsed from an instance id like USB\\VID_2CA3&PID_0020&MI_04\\..."""
    up = inst.upper()

    def hexat(tag, n):
        k = up.find(tag)
        if k < 0:
            return None
        try:
            return int(up[k + len(tag):k + len(tag) + n], 16)
        except ValueError:
            return None
    return hexat('VID_', 4), hexat('PID_', 4), hexat('&MI_', 2)


def usb_nodes(present=True):
    """Every node of the USB enumerator.

    [{'id', 'vid', 'pid', 'mi', 'service', 'cls', 'name', 'bus_name', 'problem', 'parent', 'location', 'hwids'}]
    'hwids' is the PnP hardware ID list (USB\\VID_v&PID_p&REV_r first), read whatever driver the node has or lacks.
    'mi' is the interface number or None for a whole device; 'problem' is the Device Manager
    problem code (0 = working, 28 = no driver installed, 43 = the device failed to identify itself);
    'parent' is the instance id of the node above. With present=False devices that were connected
    in the past are listed too.
    """
    if os.name != 'nt':
        return []
    s, cm = _api()
    cm.CM_Get_Parent.argtypes = [C.POINTER(W.DWORD), W.DWORD, W.ULONG]
    cm.CM_Get_Device_IDW.argtypes = [W.DWORD, C.c_wchar_p, W.ULONG, W.ULONG]
    h = s.SetupDiGetClassDevsW(None, 'USB', None, (DIGCF_PRESENT if present else 0) | DIGCF_ALLCLASSES)
    if not h or h == INVALID_HANDLE:
        return []
    out = []
    try:
        i = 0
        while True:
            dd = SP_DEVINFO_DATA()
            dd.cbSize = C.sizeof(dd)
            if not s.SetupDiEnumDeviceInfo(h, i, C.byref(dd)):
                break
            i += 1
            buf = C.create_unicode_buffer(512)
            if not s.SetupDiGetDeviceInstanceIdW(h, C.byref(dd), buf, 512, None):
                continue
            inst = buf.value
            vid, pid, mi = _ids(inst)
            status, problem = W.ULONG(0), W.ULONG(0)
            parent = ''
            if present:
                cm.CM_Get_DevNode_Status(C.byref(status), C.byref(problem), dd.DevInst, 0)
                pinst = W.DWORD(0)
                if cm.CM_Get_Parent(C.byref(pinst), dd.DevInst, 0) == 0:
                    pbuf = C.create_unicode_buffer(512)
                    if cm.CM_Get_Device_IDW(pinst, pbuf, 512, 0) == 0:
                        parent = pbuf.value
            out.append(dict(id=inst, vid=vid, pid=pid, mi=mi, service=_prop(s, h, dd, SPDRP_SERVICE),
                            cls=_prop(s, h, dd, SPDRP_CLASS),
                            name=_prop(s, h, dd, SPDRP_FRIENDLYNAME) or _prop(s, h, dd, SPDRP_DEVICEDESC),
                            bus_name=_bus_name(s, h, dd), problem=int(problem.value), parent=parent,
                            location=_prop(s, h, dd, SPDRP_LOCATION_INFORMATION),
                            hwids=_prop_multi(s, h, dd, SPDRP_HARDWAREID)))
    finally:
        s.SetupDiDestroyDeviceInfoList(h)
    return out


# DJI products that share the goggles' USB id and are certainly not goggles (start of the USB name).
_NOT_GOGGLES = ('avata', 'mavic', 'mini', 'air', 'neo', 'flip', 'inspire', 'matrice', 'phantom', 'rc',
                'osmo', 'action', 'pocket', 'mic', 'ronin', 'o3', 'o4')


def usb_kind(bus_name):
    """'goggles', 'other' (a drone, a controller, a camera) or 'unknown' from the USB product name."""
    low = (bus_name or '').strip().lower()
    if 'goggle' in low:
        return 'goggles'
    if low.startswith(_NOT_GOGGLES):
        return 'other'
    return 'unknown'


def _is_goggles_name(bus_name):
    return usb_kind(bus_name) == 'goggles'


# --goggles <bus name> / port of the launcher: which DJI device to use when several are on USB.
SELECT = {'bus_name': None, 'port': None}


def iface_tag(node):
    """'rndis', 'storage', 'adb', 'serial' or 'bulk' for one per-interface PnP node."""
    service = (node.get('service') or '').lower()
    cls = (node.get('cls') or '').lower()
    name = (node.get('name') or '').lower()
    if 'rndis' in service or 'rndis' in name or cls == 'net':
        return 'rndis'
    if service == 'usbstor' or 'mass storage' in name or cls == 'diskdrive':
        return 'storage'
    if 'adb' in name or cls == 'androidusbdevice':
        return 'adb'
    if cls == 'ports' or 'usbser' in service:
        return 'serial'
    return 'bulk'


def dji_devices(nodes=None):
    """Every DJI device with the goggles' USB id, classified from PnP data only (nothing is opened).

    [{'bus_name', 'instance_id', 'serial', 'port', 'layout', 'code', 'verdict', 'kind', 'nodes'}]
    in PnP order. 'layout' is {interface number: tag}; 'code'/'verdict' come from
    device_profiles.classify_usb; 'kind' from usb_kind (a drone or a controller is 'other')."""
    if nodes is None:
        nodes = usb_nodes()
    groups = {}
    for n in nodes:
        if VIDPID not in n['id'].upper():
            continue
        key = (n['id'] if n['mi'] is None else n['parent'] or n['id']).upper()
        groups.setdefault(key, []).append(n)
    out = []
    for key, group in groups.items():
        head = next((n for n in group if n['mi'] is None), None)
        bus = (head or {}).get('bus_name') or ''
        layout = {n['mi']: iface_tag(n) for n in group if n['mi'] is not None}
        code, verdict = device_profiles.classify_usb(bus, layout)
        inst = head['id'] if head else key
        # 'serial' is for messages only: DJI devices share one serial string and Windows hands the
        # serial-based instance id to whichever enumerates first, so nothing selects by it (D9).
        serial = inst.split('\\')[-1]
        out.append({'bus_name': bus, 'instance_id': inst, 'serial': '' if '&' in serial else serial,
                    'port': (head or {}).get('location') or '', 'layout': layout, 'code': code,
                    'verdict': verdict, 'kind': usb_kind(bus) if head else 'unknown', 'nodes': group})
    return out


def _chosen(dev, bus_name, port):
    if bus_name:
        want = bus_name.strip().lower()
        if want not in (dev['bus_name'].lower(), dev['bus_name'].split('-')[0].lower()):
            return False
    return not port or port.strip().lower() == dev['port'].lower()


def pick_device(nodes=None, bus_name=None, port=None):
    """The DJI device this program works with, or None.

    With a bus name or a port (--goggles) only that device. Otherwise a device known as
    Goggles 3 from PnP data wins (two of them raise device_profiles.TwoGoggles: the user
    names one with --goggles); then one PnP cannot classify (it gets only the identity
    request 00/ff); then one known as another model (it gets nothing and is refused). A
    device that is clearly a drone or a controller is never taken."""
    bus_name = bus_name or SELECT['bus_name'] or os.environ.get('SHRAMKO_GOGGLES')
    port = port or SELECT['port']
    devs = [d for d in dji_devices(nodes) if d['kind'] != 'other']
    if bus_name or port:
        return next((d for d in devs if _chosen(d, bus_name, port)), None)
    g3 = [d for d in devs if d['verdict'] == 'zv902']
    if len(g3) > 1:
        raise device_profiles.TwoGoggles(d['bus_name'] or d['instance_id'] for d in g3)
    if g3:
        return g3[0]
    for verdict, kind in (('unknown', 'goggles'), ('unknown', 'unknown'), ('not_zv902', None)):
        for d in devs:
            if d['verdict'] == verdict and (kind is None or d['kind'] == kind):
                return d
    return None


def list_goggles(nodes=None, bus_name=None, port=None):
    """Present PnP nodes of the chosen goggles: [{'id', 'mi', 'service', 'cls', 'name', 'bus_name', 'problem'}].

    'mi' is the interface number (int) or None for the composite parent.
    'problem' is the Device Manager problem code (0 = working, 28 = no driver installed).

    DJI uses the same USB id (2CA3:0020) for several products (Goggles 3, Goggles 2, Integra,
    drones), so the nodes are grouped by physical device and pick_device chooses one."""
    dev = pick_device(nodes, bus_name, port)
    return dev['nodes'] if dev else []


def goggles_name(nodes):
    """What the goggles call themselves on USB, without the serial number ('Goggles3'), or ''."""
    for n in nodes or []:
        if n['mi'] is None and n.get('bus_name'):
            return n['bus_name'].split('-')[0]
    return ''


def usb_devices(nodes=None):
    """Whole USB devices (no hubs, no per-interface nodes): {instance id: node}."""
    if nodes is None:
        nodes = usb_nodes()
    out = {}
    for n in nodes:
        up = n['id'].upper()
        if n['mi'] is not None or up.startswith('USB\\ROOT_HUB') or (n['service'] or '').lower().startswith('usbhub'):
            continue
        out[up] = n
    return out


def usb_failed(node):
    """True for a device Windows noticed on a port but could not identify (bad cable, loose plug)."""
    up = node['id'].upper()
    return 'VID_0000&PID_0002' in up or node['problem'] == 43 or 'unknown usb device' in (node['name'] or '').lower()


def usb_label(node):
    """Short human name of a USB device for messages."""
    dji = node['vid'] == 0x2CA3
    bus = node.get('bus_name') or ''
    name = (bus.split('-')[0] if dji else bus) or node['name'] or 'unnamed device'   # DJI appends the serial number
    if node['vid'] is None:
        return name
    return '%s (%sUSB id %04X:%04X)' % (name, 'DJI, ' if dji else '', node['vid'], node['pid'] or 0)


def other_dji(nodes=None):
    """Connected DJI devices that are not the goggles this program works with."""
    devs = usb_devices(nodes)
    try:
        mine = {n['id'].upper() for n in list_goggles(nodes)}
    except device_profiles.TwoGoggles:
        mine = set()
    return [n for k, n in devs.items() if n['vid'] == 0x2CA3 and k not in mine]


def known_goggles():
    """Names of DJI goggles this PC has seen before (connected now or not), e.g. ['Goggles3']."""
    out = []
    for n in usb_nodes(present=False):
        if n['mi'] is None and VIDPID in n['id'].upper() and _is_goggles_name(n['bus_name']):
            name = n['bus_name'].split('-')[0]
            if name not in out:
                out.append(name)
    return out


def describe(nodes):
    """One short line per node, for the log."""
    lines = []
    for n in sorted(nodes, key=lambda x: (x['mi'] is None, x['mi'] or 0)):
        lines.append('  %-8s driver=%-14s problem=%-2d %s' % (
            'parent' if n['mi'] is None else 'MI_%02X' % n['mi'], n['service'] or '(none)', n['problem'], n['name']))
    return '\n'.join(lines)


def mode(nodes):
    """'absent' | 'adb' | 'stock' from the PnP nodes.

    Stock goggles expose bulk interfaces MI_03..MI_07; in service (ADB) mode the device
    re-enumerates as a serial port (MI_00) plus the ADB interface (MI_02) only.
    """
    if not nodes:
        return 'absent'
    mis = {n['mi'] for n in nodes if n['mi'] is not None}
    if mis & {3, 4, 5, 6, 7}:
        return 'stock'
    if any(n['mi'] == 2 and (n['service'] or '').upper() == 'WINUSB' for n in nodes):
        return 'adb'
    if any('ADB' in (n['name'] or '').upper() for n in nodes):
        return 'adb'
    if mis and mis <= {0, 1, 2}:
        return 'adb'      # service-mode composition, driver for the ADB interface may still be installing
    return 'stock'


def interface_guids(instance_id):
    """DeviceInterfaceGUIDs registered for a device node (read-only, no admin needed)."""
    import winreg
    path = r'SYSTEM\CurrentControlSet\Enum\%s\Device Parameters' % instance_id
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            for name in ('DeviceInterfaceGUIDs', 'DeviceInterfaceGUID'):
                try:
                    v, _t = winreg.QueryValueEx(k, name)
                except OSError:
                    continue
                for g in (v if isinstance(v, (list, tuple)) else [v]):
                    if g and g not in out:
                        out.append(g)
    except OSError:
        pass
    return out


def interface_path(guid, instance_id):
    """Win32 device path of the interface `guid` exposed by device node `instance_id`, or None."""
    s, _cm = _api()
    g = GUID.parse(guid)
    h = s.SetupDiGetClassDevsW(C.byref(g), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not h or h == INVALID_HANDLE:
        return None
    try:
        i = 0
        while True:
            ifd = SP_DEVICE_INTERFACE_DATA()
            ifd.cbSize = C.sizeof(ifd)
            if not s.SetupDiEnumDeviceInterfaces(h, None, C.byref(g), i, C.byref(ifd)):
                return None
            i += 1
            need = W.DWORD(0)
            dd = SP_DEVINFO_DATA()
            dd.cbSize = C.sizeof(dd)
            s.SetupDiGetDeviceInterfaceDetailW(h, C.byref(ifd), None, 0, C.byref(need), C.byref(dd))
            buf = C.create_string_buffer(need.value + 16)
            C.cast(buf, C.POINTER(W.DWORD))[0] = 8 if C.sizeof(C.c_void_p) == 8 else 6
            if not s.SetupDiGetDeviceInterfaceDetailW(h, C.byref(ifd), buf, need.value, None, C.byref(dd)):
                continue
            path = C.wstring_at(C.addressof(buf) + 4)
            ibuf = C.create_unicode_buffer(512)
            s.SetupDiGetDeviceInstanceIdW(h, C.byref(dd), ibuf, 512, None)
            if ibuf.value.upper() == instance_id.upper():
                return path
    finally:
        s.SetupDiDestroyDeviceInfoList(h)


def is_admin():
    try:
        return bool(C.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------------------------------
# Administrator part: put Microsoft's in-box WinUSB driver on one interface of the goggles.
# ---------------------------------------------------------------------------------------------

def bind_winusb(instance_id, model='WinUsb Device', guid=SHRAMKO_GUID, log=print):
    """Install the in-box WinUSB driver on `instance_id` and register `guid` as its interface.

    Same as Device Manager -> Update driver -> Let me pick -> Universal Serial Bus devices ->
    WinUsb Device, done through SetupAPI. Must run elevated. Returns True on success.
    `model` is the entry of C:\\Windows\\INF\\winusb.inf to use ('WinUsb Device' or 'ADB Device').
    """
    s, cm = _api()
    newdev = C.WinDLL('newdev', use_last_error=True)
    newdev.DiInstallDevice.argtypes = [W.HWND, C.c_void_p, C.POINTER(SP_DEVINFO_DATA), C.POINTER(SP_DRVINFO_DATA),
                                       W.DWORD, C.POINTER(W.BOOL)]
    inf = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'INF', 'winusb.inf')
    h = s.SetupDiCreateDeviceInfoList(None, None)
    if not h or h == INVALID_HANDLE:
        raise OSError('SetupDiCreateDeviceInfoList failed: %d' % C.get_last_error())
    try:
        dd = SP_DEVINFO_DATA()
        dd.cbSize = C.sizeof(dd)
        if not s.SetupDiOpenDeviceInfoW(h, instance_id, None, 0, C.byref(dd)):
            raise OSError('cannot open device %s: error %d' % (instance_id, C.get_last_error()))
        # A class-driver list is built for the class of the device. winusb.inf belongs to the
        # USBDevice class, so the node is moved to that class first (what "Let me pick" does).
        usbdev = '{88BAE032-5A81-49F0-BC3D-A4FF138216D6}'
        cbuf = C.create_unicode_buffer(usbdev)
        s.SetupDiSetDeviceRegistryPropertyW.argtypes = [C.c_void_p, C.POINTER(SP_DEVINFO_DATA), W.DWORD,
                                                        C.c_void_p, W.DWORD]
        if not s.SetupDiSetDeviceRegistryPropertyW(h, C.byref(dd), 8, cbuf, C.sizeof(cbuf)):   # SPDRP_CLASSGUID
            log('note: could not move the node to the USBDevice class (error %d)' % C.get_last_error())
        dd2 = SP_DEVINFO_DATA()
        dd2.cbSize = C.sizeof(dd2)
        if s.SetupDiEnumDeviceInfo(h, 0, C.byref(dd2)):
            dd = dd2
        ip = SP_DEVINSTALL_PARAMS()
        ip.cbSize = C.sizeof(ip)
        if not s.SetupDiGetDeviceInstallParamsW(h, C.byref(dd), C.byref(ip)):
            raise OSError('SetupDiGetDeviceInstallParams failed: %d' % C.get_last_error())
        ip.Flags |= DI_ENUMSINGLEINF
        ip.FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS
        ip.DriverPath = inf
        if not s.SetupDiSetDeviceInstallParamsW(h, C.byref(dd), C.byref(ip)):
            raise OSError('SetupDiSetDeviceInstallParams failed: %d' % C.get_last_error())
        if not s.SetupDiBuildDriverInfoList(h, C.byref(dd), SPDIT_CLASSDRIVER):
            raise OSError('SetupDiBuildDriverInfoList failed: %d' % C.get_last_error())
        # matched by INF section / hardware id, not by the localized description (issue #7)
        drivers, entries = [], []
        i = 0
        while True:
            drv = SP_DRVINFO_DATA()
            drv.cbSize = C.sizeof(drv)
            if not s.SetupDiEnumDriverInfoW(h, C.byref(dd), SPDIT_CLASSDRIVER, i, C.byref(drv)):
                break
            i += 1
            drivers.append(drv)
            entries.append((drv.Description,) + _drv_detail(s, h, dd, drv))
        k = pick_inf_entry(entries, model)
        if k is None:
            found = ', '.join(f'{d} [{sec}]' for d, sec, _hw in entries) or 'nothing'
            raise OSError(f'winusb.inf has no "{model}" entry (found: {found})')
        chosen = drivers[k]
        if not s.SetupDiSetSelectedDriverW(h, C.byref(dd), C.byref(chosen)):
            raise OSError('SetupDiSetSelectedDriver failed: %d' % C.get_last_error())
        reboot = W.BOOL(0)
        if not newdev.DiInstallDevice(None, h, C.byref(dd), C.byref(chosen), 0, C.byref(reboot)):
            raise OSError('DiInstallDevice failed: error %d (0x%08X)' % (C.get_last_error(),
                                                                         C.get_last_error() & 0xFFFFFFFF))
        log('WinUSB driver installed on %s' % instance_id)
        if model.lower() == 'winusb device':
            hk = s.SetupDiOpenDevRegKey(h, C.byref(dd), DICS_FLAG_GLOBAL, 0, DIREG_DEV,
                                        KEY_SET_VALUE | KEY_QUERY_VALUE)
            if not hk or hk == INVALID_HANDLE:
                raise OSError('SetupDiOpenDevRegKey failed: %d' % C.get_last_error())
            adv = C.WinDLL('advapi32', use_last_error=True)
            adv.RegSetValueExW.argtypes = [C.c_void_p, C.c_wchar_p, W.DWORD, W.DWORD, C.c_void_p, W.DWORD]
            adv.RegCloseKey.argtypes = [C.c_void_p]
            data = C.create_unicode_buffer(guid + '\0')          # REG_MULTI_SZ: string, NUL, NUL
            rc = adv.RegSetValueExW(hk, 'DeviceInterfaceGUIDs', 0, 7, data, C.sizeof(data))
            adv.RegCloseKey(hk)
            if rc:
                raise OSError('cannot register the interface GUID: Windows error %d' % rc)
            log('interface GUID registered')
            # restart the node so winusb.sys publishes the new interface
            r1 = cm.CM_Disable_DevNode(dd.DevInst, 0)
            time.sleep(0.5)
            r2 = cm.CM_Enable_DevNode(dd.DevInst, 0)
            if r1 or r2:
                subprocess.run(['pnputil', '/restart-device', instance_id], capture_output=True)
            log('device restarted (%d/%d)' % (r1, r2))
        return True
    finally:
        s.SetupDiDestroyDeviceInfoList(h)


# run_elevated() results that are not an exit code.
ELEVATION_DECLINED = 'declined'     # the person chose No in the Windows prompt
ELEVATION_NO_ANSWER = 'no-answer'   # the prompt closed without an answer (nobody at the PC, it timed out)
ELEVATION_UNFINISHED = 'unfinished'  # Yes was chosen, but the elevated step did not finish in time
ELEVATION_FAILED = 'failed'         # Windows could not start the elevated step at all
ERROR_CANCELLED = 1223              # ShellExecuteEx: "The operation was canceled by the user" (No)
# Windows closes an unanswered prompt by itself after about 2 minutes; a "cancelled" that comes that late
# is that timeout, not a No (seen live 2026-12-01: the run waited ~2 min and nobody was at the PC).
PROMPT_TIMEOUT_S = 100


def elevation_failure(err, elapsed_s):
    """Name why ShellExecuteEx('runas') returned no process: Windows error code and seconds it took."""
    if err == ERROR_CANCELLED:
        return ELEVATION_NO_ANSWER if elapsed_s >= PROMPT_TIMEOUT_S else ELEVATION_DECLINED
    if err == 1460:                 # ERROR_TIMEOUT
        return ELEVATION_NO_ANSWER
    return ELEVATION_FAILED


def run_elevated(args, wait_s=120):
    """Run this program again with administrator rights (one Windows prompt) and wait for it.

    Returns the exit code, or one of ELEVATION_DECLINED / ELEVATION_NO_ANSWER / ELEVATION_UNFINISHED /
    ELEVATION_FAILED.
    """
    class SHELLEXECUTEINFO(C.Structure):
        _fields_ = [('cbSize', W.DWORD), ('fMask', W.ULONG), ('hwnd', W.HWND), ('lpVerb', C.c_wchar_p),
                    ('lpFile', C.c_wchar_p), ('lpParameters', C.c_wchar_p), ('lpDirectory', C.c_wchar_p),
                    ('nShow', C.c_int), ('hInstApp', W.HINSTANCE), ('lpIDList', C.c_void_p),
                    ('lpClass', C.c_wchar_p), ('hkeyClass', W.HKEY), ('dwHotKey', W.DWORD),
                    ('hIcon', W.HANDLE), ('hProcess', W.HANDLE)]
    if getattr(sys, 'frozen', False):
        exe, params = sys.executable, subprocess.list2cmdline(args)
    else:
        exe = sys.executable
        params = subprocess.list2cmdline([os.path.abspath(sys.argv[0])] + list(args))
    sei = SHELLEXECUTEINFO()
    sei.cbSize = C.sizeof(sei)
    sei.fMask = 0x00000040  # SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = 'runas'
    sei.lpFile = exe
    sei.lpParameters = params
    sei.nShow = 0
    shell32 = C.WinDLL('shell32', use_last_error=True)
    t0 = time.monotonic()
    if not shell32.ShellExecuteExW(C.byref(sei)):
        return elevation_failure(C.get_last_error(), time.monotonic() - t0)
    if not sei.hProcess:
        return ELEVATION_FAILED
    k32 = C.windll.kernel32
    waited = k32.WaitForSingleObject(W.HANDLE(sei.hProcess), int(wait_s * 1000))
    code = W.DWORD(0)
    k32.GetExitCodeProcess(W.HANDLE(sei.hProcess), C.byref(code))
    k32.CloseHandle(W.HANDLE(sei.hProcess))
    if waited != 0:                 # WAIT_TIMEOUT / WAIT_FAILED: the exit code would be STILL_ACTIVE (259)
        return ELEVATION_UNFINISHED
    return int(code.value)


# ---------------------------------------------------------------------------------------------
# Programs that keep the goggles' USB link to themselves (DJI Assistant 2)
# ---------------------------------------------------------------------------------------------

DJI_PROCESS_NAMES = ('dji assistant 2.exe', 'djiservice.exe', 'djiservicecore.exe', 'djibrowser.exe')


def _processes():
    class PROCESSENTRY32W(C.Structure):
        _fields_ = [('dwSize', W.DWORD), ('cntUsage', W.DWORD), ('th32ProcessID', W.DWORD),
                    ('th32DefaultHeapID', C.c_void_p), ('th32ModuleID', W.DWORD), ('cntThreads', W.DWORD),
                    ('th32ParentProcessID', W.DWORD), ('pcPriClassBase', C.c_long), ('dwFlags', W.DWORD),
                    ('szExeFile', W.WCHAR * 260)]
    k32 = C.WinDLL('kernel32', use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = C.c_void_p
    k32.Process32FirstW.argtypes = [C.c_void_p, C.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.argtypes = [C.c_void_p, C.POINTER(PROCESSENTRY32W)]
    k32.CloseHandle.argtypes = [C.c_void_p]
    snap = k32.CreateToolhelp32Snapshot(2, 0)
    if not snap or snap == INVALID_HANDLE:
        return []
    out = []
    pe = PROCESSENTRY32W()
    pe.dwSize = C.sizeof(pe)
    ok = k32.Process32FirstW(snap, C.byref(pe))
    while ok:
        out.append((int(pe.th32ProcessID), pe.szExeFile))
        ok = k32.Process32NextW(snap, C.byref(pe))
    k32.CloseHandle(snap)
    return out


def _process_path(pid):
    k32 = C.WinDLL('kernel32', use_last_error=True)
    k32.OpenProcess.restype = C.c_void_p
    k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k32.QueryFullProcessImageNameW.argtypes = [C.c_void_p, W.DWORD, C.c_wchar_p, C.POINTER(W.DWORD)]
    k32.CloseHandle.argtypes = [C.c_void_p]
    h = k32.OpenProcess(0x1000, False, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return ''
    buf = C.create_unicode_buffer(1024)
    n = W.DWORD(1024)
    ok = k32.QueryFullProcessImageNameW(h, 0, buf, C.byref(n))
    k32.CloseHandle(h)
    return buf.value if ok else ''


def dji_assistant_processes():
    """[(pid, name, path)] of running DJI Assistant 2 programs (any edition)."""
    out = []
    for pid, name in _processes():
        if name.lower() in DJI_PROCESS_NAMES:
            path = _process_path(pid)
            if name.lower() == 'dji assistant 2.exe' or 'assistant' in path.lower() or not path:
                out.append((pid, name, path))
    return out


def _post_wm_close(pids):
    """Post WM_CLOSE to every top-level window of `pids` (a polite "please close"). Returns the count."""
    u32 = C.WinDLL('user32', use_last_error=True)
    proto = C.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)
    u32.EnumWindows.argtypes = [proto, W.LPARAM]
    u32.GetWindowThreadProcessId.argtypes = [W.HWND, C.POINTER(W.DWORD)]
    u32.PostMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
    want = set(pids)
    sent = [0]

    def each(hwnd, _lp):
        pid = W.DWORD(0)
        u32.GetWindowThreadProcessId(hwnd, C.byref(pid))
        if pid.value in want and u32.PostMessageW(hwnd, 0x0010, 0, 0):     # WM_CLOSE
            sent[0] += 1
        return True

    u32.EnumWindows(proto(each), 0)
    return sent[0]


def _terminate(pid):
    k32 = C.WinDLL('kernel32', use_last_error=True)
    k32.OpenProcess.restype = C.c_void_p
    k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k32.TerminateProcess.argtypes = [C.c_void_p, W.UINT]
    k32.CloseHandle.argtypes = [C.c_void_p]
    h = k32.OpenProcess(0x0001, False, pid)    # PROCESS_TERMINATE
    if not h:
        return False
    ok = bool(k32.TerminateProcess(h, 0))
    k32.CloseHandle(h)
    return ok


def close_dji_assistant(log=print, wait_s=5.0):
    """Ask DJI Assistant 2 to close (WM_CLOSE), wait up to `wait_s`, and only then end what is
    still running, so it lets go of the goggles. Returns (closed, still_running)."""
    procs = dji_assistant_processes()
    if not procs:
        return 0, 0
    _post_wm_close([pid for pid, _n, _p in procs])
    end = time.monotonic() + wait_s
    left = procs
    while left and time.monotonic() < end:
        time.sleep(0.5)
        left = dji_assistant_processes()
    closed = len(procs) - len(left)
    if left:
        log(f'DJI Assistant did not close within {wait_s:.0f} s; ending it')
        closed += sum(1 for pid, _n, _p in left if _terminate(pid))
        time.sleep(1.5)
    return closed, len(dji_assistant_processes())


def display_adapters():
    """Names of the graphics adapters, for the log."""
    class DISPLAY_DEVICEW(C.Structure):
        _fields_ = [('cb', W.DWORD), ('DeviceName', W.WCHAR * 32), ('DeviceString', W.WCHAR * 128),
                    ('StateFlags', W.DWORD), ('DeviceID', W.WCHAR * 128), ('DeviceKey', W.WCHAR * 128)]
    names = []
    try:
        i = 0
        while True:
            dd = DISPLAY_DEVICEW()
            dd.cb = C.sizeof(dd)
            if not C.windll.user32.EnumDisplayDevicesW(None, i, C.byref(dd), 0):
                break
            i += 1
            if dd.DeviceString and dd.DeviceString not in names:
                names.append(dd.DeviceString)
    except Exception:  # noqa: BLE001
        pass
    return names


if __name__ == '__main__':
    everything = usb_nodes()
    nodes = list_goggles(everything)
    print('mode:', mode(nodes), '| name:', goggles_name(nodes) or '-')
    print(describe(nodes))
    for n in nodes:
        if (n['service'] or '').upper() == 'WINUSB':
            print(n['id'], interface_guids(n['id']))
    print('other DJI devices:', [usb_label(n) for n in other_dji(everything)] or 'none')
    print('goggles seen on this PC before:', known_goggles() or 'none')
    print('USB devices now:')
    for n in usb_devices(everything).values():
        print('  %s%s' % (usb_label(n), '  <- not identified by Windows' if usb_failed(n) else ''))
