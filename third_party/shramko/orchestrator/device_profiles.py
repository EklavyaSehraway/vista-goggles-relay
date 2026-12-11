"""Device registry: which DJI goggles this program may touch and how.

The one place that defines model tables (contract 5 of the T1 plan). Pure data and
lookups: no USB, no ADB, no device I/O. Other modules (duml, goggles_usb, the launcher)
import from here and never keep their own model lists.

Rule (device-safety rule 2): service mode (DUML cmd 0x64) and the Goggles 3 handshake
are allowed only for a device identified as zv902 (DJI Goggles 3). Everything else is
refused for service mode; Goggles 2 / Integra are marked for the separate `bridge` path,
which is not supported in this release.

The idea of a conservative registry that refuses anything not explicitly identified as
Goggles 3 comes from Zethrus (branch explore-goggles-n3-video-port), rewritten here.

AGPL-3.0-or-later.
"""
import re
from collections import namedtuple

ISSUE_N3 = 'https://github.com/AndriiShramko/shramko-goggles-link/issues/7'
ROADMAP = 'https://github.com/AndriiShramko/shramko-goggles-link/discussions/18'

# path: 'receiver' = our receiver deployed via service mode (Goggles 3);
#       'bridge'   = goggles-bridge style path, no service mode (not supported yet);
#       'refused'  = nothing is sent beyond identification.
# why: one calm line for the person (where to follow the work); service mode is never used on
# any of these, whatever the text says.
Profile = namedtuple('Profile', 'code name path service_mode_allowed supported why')

PROFILES = {
    'zv902': Profile('zv902', 'DJI Goggles 3', 'receiver', True, True, ''),
    'zv901': Profile('zv901', 'DJI Goggles Integra', 'bridge', False, False,
                     'Support for Goggles Integra is being worked on; follow it here: ' + ROADMAP),
    'zv900': Profile('zv900', 'DJI Goggles 2', 'bridge', False, False,
                     'Support for Goggles 2 is being worked on; follow it here: ' + ROADMAP),
    'zv300': Profile('zv300', 'DJI Goggles N3', 'refused', False, False,
                     'Goggles N3 is not supported; the research is here: ' + ISSUE_N3),
}

SUPPORTED_TEXT = 'This version works with DJI Goggles 3 (zv902) only.'

# The experimental Goggles 2 / Integra path (orchestrator/bridge_goggles2.py). Only with this launcher flag
# does a 'bridge' profile get anything beyond the identity request; zv900 / zv901 stay supported=False and
# service_mode_allowed=False until the live gate of t4 passes.
BRIDGE_FLAG = '--experimental-bridge'


def bridge_codes():
    """Model codes whose path is 'bridge' (zv900, zv901)."""
    return {code for code, p in PROFILES.items() if p.path == 'bridge'}


def dispatch(code, verdict, experimental=False):
    """Which launcher path one DJI USB device takes, from classify_usb's (code, verdict), before any packet.

    'receiver': the Goggles 3 path of 1.3.1 (zv902 by name and layout; also a device PnP cannot classify
    at all, which that path asks for its identity and refuses unless it answers zv902).
    'bridge': only with `experimental` (BRIDGE_FLAG), for a device known by name as a bridge model
    (zv900 / zv901) or one whose USB layout is the Goggles 2 / Integra layout and whose name says no model
    (the bridge path reads the identity first and streams only to E3T ZV900 / ZV901; one whose name says no
    model and that answers E3T ZV902 is handed over to the Goggles 3 path, hand_over.py).
    'refused': everything else known not to be a Goggles 3 (zv300, other named models), and every bridge
    candidate without the flag: nothing is sent to it. Without the flag the result is exactly 1.3.1."""
    if verdict == 'zv902':
        return 'receiver'
    if verdict == 'unknown':
        return 'receiver'
    if experimental and (code is None or code in bridge_codes()):
        return 'bridge'
    return 'refused'


def _unknown(device_id):
    shown = device_id or 'no identity'
    return Profile(None, f'unknown device ({shown})', 'refused', False, False,
                   f'This program does not know device {shown}, so nothing is sent to it.')


def code_of(device_id):
    """Model code (e.g. 'zv902') found in a device id / product string, or None."""
    if not device_id:
        return None
    low = str(device_id).lower()
    hits = [code for code in PROFILES if code in low]
    # Conflicting identity strings never resolve in favour of any model.
    return hits[0] if len(hits) == 1 else None


def lookup(device_id):
    """Profile for a device id such as 'e3t_zv902' or a </dji> id attribute.

    Unknown, empty or ambiguous ids give a refused profile (code None)."""
    code = code_of(device_id)
    return PROFILES[code] if code else _unknown(device_id)


class TwoGoggles(RuntimeError):
    """More than one DJI Goggles 3 on USB and none chosen with --goggles <bus name>."""

    def __init__(self, names):
        self.names = list(names)
        super().__init__(f'two or more DJI Goggles 3 on USB: {", ".join(self.names)}')


# Interface tags (from Windows PnP or USB descriptors): 'rndis', 'storage', 'adb', 'serial', 'bulk'.
# Goggles 2 / Integra (ZV900/ZV901) show MI_00 RNDIS + MI_02 mass storage + bulk MI_03..07 and no ADB;
# Goggles 3 shows MI_00 serial + MI_02 ADB in service mode; in stock mode some firmware shows bulk
# MI_03..07 only and some (seen train-1-fix 16:07, bus name Goggles3-753XN9N702FSPF) the same RNDIS +
# storage + bulk layout as the Integra. So that layout alone does not say "not Goggles 3": the bus name
# decides, and adb is still guarded by model_gate (getprop e3t_zv902).
def _name_code(bus_name):
    """Model code read from the USB product / bus name, or None."""
    low = (bus_name or '').split('-')[0].lower().replace(' ', '').replace('_', '')
    if 'integra' in low:
        return 'zv901'
    if 'n3' in low:
        return 'zv300'
    if re.search(r'goggles3(?!\d)', low):
        return 'zv902'
    if re.search(r'goggles2(?!\d)', low):
        return 'zv900'
    return None


def classify_usb(bus_name, tags):
    """(code, verdict) of one DJI USB device before any packet is sent to it.

    tags: {interface number: tag}. verdict is 'zv902' (Goggles 3 by the name alone: the layout is
    not checked, because our own Goggles 3 shows the bridge layout in stock mode on Windows; lead
    decision 2026-12-04, t3-e-small.md), 'not_zv902' (layout or name of another model: nothing is
    sent to it) or 'unknown' (it may get the identity request 00/ff only)."""
    code = _name_code(bus_name)
    bridge_layout = tags.get(0) == 'rndis' or tags.get(2) == 'storage'
    if code == 'zv902':
        return code, 'zv902'
    if bridge_layout:
        return code, 'not_zv902'
    if code:
        return code, 'not_zv902'
    return None, 'unknown'


def model_names():
    """code -> marketing name, for display tables (duml.MODELS)."""
    return {code: p.name for code, p in PROFILES.items()}
