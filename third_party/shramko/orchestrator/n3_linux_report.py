#!/usr/bin/env python3
"""Linux runner of the experimental N3 readiness report (lane n3-a): the same flow, checks and judges as
`--experimental-n3-report` on Windows (n3_report.run), with the two Windows-only parts replaced:
  - identity: `lsusb -d 2ca3:` (reads the USB list only, opens nothing) instead of the Windows PnP list;
  - adb: the plain `adb` binary on PATH (or --adb), `adb -s <serial> shell <cmd>`.
Everything else is n3_report itself: the consent text and a Y from the person, the refusal when the USB list is
not exactly one DJI Goggles N3, the adb-server-version check (an adb client of another version would restart
a server that belongs to another program), the model gate (the first read is ro.product.device: anything but
zv300 stops the report), the fixed read-only command whitelist, the deadline, and the masked report saved
to <folder>/n3-readiness-YYYYmmdd-HHMMSS.txt and shown on screen. Nothing is written to the goggles.

This program never opens adb on a DJI Goggles N3 and sends no DUML packet: adb on the goggles must already be
open (adb devices lists it). Not confirmed beyond the goggles it was run on.

Usage: python3 orchestrator/n3_linux_report.py --experimental-n3-report [-s SERIAL] [--adb PATH] [--out DIR]

AGPL-3.0-or-later.
"""
import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import device_profiles  # noqa: E402
import n3_report  # noqa: E402

DJI_VID = '2ca3'
NO_LSUSB = ('`lsusb` was not found (package usbutils), so the goggles cannot be identified on USB; nothing was '
            'read and nothing was sent.')
NEED_FLAG = ('This runs the experimental N3 readiness report and needs the flag %s, so that it is never started '
             'by accident. Nothing was read and nothing was sent.' % n3_report.FLAG)
_LSUSB_LINE = re.compile(r'^Bus \d+ Device \d+: ID %s:[0-9a-f]{4}\s*(.*)$' % DJI_VID, re.I)


def usb_devices(lsusb_output=None):
    """[(bus name, model code)] of the DJI devices on USB from `lsusb -d 2ca3:` (a read of the USB list; nothing is
    opened or sent). None when lsusb is missing. The bus name is the product string, e.g. 'Goggles_N3 -<serial>'."""
    if lsusb_output is None:
        try:
            lsusb_output = subprocess.run(['lsusb', '-d', DJI_VID + ':'], capture_output=True, text=True,
                                          timeout=15).stdout
        except (OSError, subprocess.SubprocessError):
            return None
    out = []
    for ln in lsusb_output.splitlines():
        m = _LSUSB_LINE.match(ln.strip())
        if m:
            name = re.sub(r'^DJI Technology Co\.?,? Ltd\.?\s*', '', m.group(1)).strip()   # the vendor name of usb.ids
            out.append((name, device_profiles._name_code(name)))
    return out


class Adb:
    """The little of deploy_goggles3.Adb that n3_report needs, over the adb binary of this Linux system."""

    def __init__(self, adb='adb', only_serial=None):
        self.adb, self.serial, self.transport, self.only = adb, None, None, only_serial

    def devices(self):
        out = subprocess.run([self.adb, 'devices', '-l'], capture_output=True, text=True, timeout=30).stdout
        rows = [tuple((ln.split(None, 2) + [''])[:3]) for ln in out.splitlines()[1:] if len(ln.split()) >= 2]
        return [r for r in rows if not self.only or r[0] == self.only]

    def shell(self, cmd, timeout=20):
        base = [self.adb] + (['-s', self.serial] if self.serial else [])
        try:
            p = subprocess.run(base + ['shell', cmd], capture_output=True, text=True, timeout=timeout,
                               errors='replace')
        except subprocess.TimeoutExpired:
            return 'adb timed out after %d s' % timeout
        out = (p.stdout or '') + (p.stderr or '')     # the device's error text ("No such file") is an answer too
        if p.returncode != 0 and not out.strip():
            return 'adb: exit code %d, no output' % p.returncode
        return out


def launcher_version():
    try:
        text = (Path(__file__).resolve().parent.parent / 'shramko_goggles_link.py').read_text(encoding='utf-8')
        return re.search(r"^__version__\s*=\s*['\"]([^'\"]+)", text, re.M).group(1)
    except (OSError, AttributeError):
        return 'unknown version'


def main(argv=None, ask=input, say=print, usb=None):
    ap = argparse.ArgumentParser(description='Experimental, read-only N3 readiness report over an adb connection '
                                             'that is already open.')
    ap.add_argument(n3_report.FLAG, dest='flag', action='store_true', help='required: confirms what this runs')
    ap.add_argument('-s', '--serial', help='adb serial, when more than one adb device is listed')
    ap.add_argument('--adb', default=os.environ.get('ADB', 'adb'), help='adb binary (default: adb, or $ADB)')
    ap.add_argument('--out', help='folder of the report (default: ~/ShramkoGogglesLink/logs)')
    a = ap.parse_args(argv)
    if not a.flag:
        say(NEED_FLAG)
        return 2
    if usb is None:
        usb = usb_devices()
        if usb is None:
            say(NO_LSUSB)
            return 1
    return n3_report.run(usb, lambda: Adb(a.adb, a.serial), ask, say, launcher_version(),
                         folder=a.out)[0]


if __name__ == '__main__':
    sys.exit(main())
