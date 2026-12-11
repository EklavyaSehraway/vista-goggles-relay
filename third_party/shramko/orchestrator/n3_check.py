"""Experimental N3 readiness checker (behind `--experimental-n3-check`).

The N3 is not supported and the team cannot test on one, so an owner runs this on their own PC. It answers two
questions in one click, in order, and writes nothing to the goggles at any point:
  1. are the goggles in the state the read needs (the one-time preparation step already done by the owner, with the
     community tool), shown as a calm line even when they are not, and where the same facts can be collected by hand;
  2. when they are in that state, the fixed read-only checks of lane n3-a (`n3_report.CHECKS`) over the diagnostic
     session that is already open, with the same consent, the same progress line and the same masked report.

It never opens the diagnostic session itself and never sends a DUML packet, service mode or any USB write. It only
looks at the PC (the Windows USB list, the network adapter the community tool adds, an attempt to reach port 4444)
and at the local adb server that the owner already started. Nothing here has been run against a real N3.

AGPL-3.0-or-later.
"""
import os
import time
from pathlib import Path

import n3_report as nr

FLAG = '--experimental-n3-check'
PORT = 4444
# The addresses the community tool can put on the DJI adapter; tried in order, a short attempt each, nothing sent
# beyond a connect to PORT. Overridable with N3_HOST so an owner can point at one address directly.
# 192.168.60.2 is the goggles; 192.168.60.1 is the PC's own address after --experimental-n3-adb.
HOSTS = ('192.168.60.2', '192.168.60.1', '192.168.42.1', '192.168.137.1')
CONNECT_TIMEOUT_S = 1.5

# -- what the owner is told, in the calm, plain words the rest of the program uses (no loaded terms) ----------
READY = ('A DJI Goggles N3 is on USB and its diagnostic session is open, so it is in the state the read needs. '
         'The check below only reads.')
NO_ADAPTER = (
    'A DJI Goggles N3 is on USB, but the one-time preparation step is not active on this PC right now: the small\n'
    '  network adapter the check uses to reach the goggles is not there yet.\n'
    '  To bring the goggles to the state the check needs: close DJI Assistant 2, run the community tool for the N3\n'
    '  ("Find N3" then "Start") as Administrator once, wait until it says the session is open, and run this again.\n'
    '  Nothing is changed in the goggles themselves: a power cycle returns them to their normal state.')
ADAPTER_NO_SESSION = (
    'The preparation adapter is on this PC, but the goggles are not answering on port %d yet, so the diagnostic\n'
    '  session is not open. In the community tool press Stop and then Start once, keep DJI Assistant 2 closed, and\n'
    '  run this again. A power cycle of the goggles also clears this, because nothing is changed in their boot files.'
    % PORT)
SESSION_NO_ADB = (
    'The goggles answer on port %d, but the local adb does not list them yet, so the check cannot read them.\n'
    '  In the community tool press "Connect" once (this points adb at the goggles), then run this again. Nothing was\n'
    '  read and nothing was sent.' % PORT)
NOT_SURE = (
    'A DJI Goggles N3 is on USB, but this check cannot tell whether it is in the state it needs, so nothing was read.\n'
    '  Run the community tool for the N3 ("Find N3" then "Start") as Administrator, wait until it says the session is\n'
    '  open, and run this again; or collect the facts by hand (below).')
MANUAL = (
    'If you would rather not run the check, the same facts can be collected by hand in the diagnostic session the\n'
    '  community tool opens, and nothing is written either way:\n'
    '    the model name   ->  getprop ro.product.device\n'
    '    the SELinux line ->  getenforce\n'
    '    the vendor line  ->  mount   (the line that names /vendor)\n'
    '    free space       ->  df -k /vendor   and   df -k /data/local/tmp\n'
    '  The tool also shows its own status (USB found / adapter up / session open), which is the same first answer.')


def rndis_present():
    """True when a DJI device on USB also exposes the network adapter the check uses; False when none does;
    None off Windows. Reads Windows PnP data only, opens and sends nothing."""
    if os.name != 'nt':
        return None
    try:
        import winpnp
        for d in winpnp.dji_devices():
            if 'rndis' in (d.get('layout') or {}).values():
                return True
    except Exception:  # noqa: BLE001 - an unreadable USB view is "unknown", never a crash
        return None
    return False


def open_host(host, port=PORT, timeout=CONNECT_TIMEOUT_S):
    """True when a TCP connection to host:port succeeds; False otherwise. A connect attempt only: nothing is
    written and the socket is closed at once."""
    import socket
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return False
    try:
        return True
    finally:
        sock.close()


def find_host(hosts=HOSTS, timeout=CONNECT_TIMEOUT_S):
    """The first address that answers on PORT, or None when none does."""
    for host in hosts:
        if open_host(host, PORT, timeout):
            return host
    return None


def readiness_note(rndis, host):
    """The calm line for a goggles that is not yet in the state the read needs, from what the PC can see."""
    if rndis is False:
        return NO_ADAPTER
    if host:
        return SESSION_NO_ADB
    if rndis:
        return ADAPTER_NO_SESSION
    return NOT_SURE


def run(usb, make_adb, ask, say, version, *, rndis=None, host=None, ctx=None, fctx=None, folder=None, now=None,
        server_check=nr.server_problem, clock=time.monotonic, deadline=nr.DEADLINE_S):
    """The whole mode. `usb` is [(bus name, code)] (see n3_report.usb_devices); `rndis` and `host` are what the PC
    can see of the preparation step (see rndis_present / find_host). Returns (rc, saved report path or None).
    Nothing but the local adb listing is touched before the consent; only the whitelisted reads of n3_report reach
    the goggles, and only once the session is known to be open."""
    why = nr.refuse_before_adb(usb)
    if why:
        say(why)
        return 1, None
    adb = make_adb()
    why = server_check(adb)          # leave another program's adb server alone (n3_report r22 F2)
    if why:
        say(why)
        return 1, None
    picked = nr.pick_adb(adb.devices())
    if picked is None:               # not in the state yet: guide, do not read, offer the manual path
        say(readiness_note(rndis, host))
        say(MANUAL)
        return 0, None
    if isinstance(picked, str):      # more than one device, or one that is not an N3
        say(picked)
        return 1, None
    say(READY)
    say(nr.CONSENT)
    try:
        answer = ask(nr.ASK)
    except (EOFError, KeyboardInterrupt):
        answer = ''
    if (answer or '').strip().lower() not in ('y', 'yes'):
        say(nr.STOPPED)
        return 0, None
    adb.serial, adb.transport = picked
    rows, why = nr.read_all(adb, ctx if ctx is not None else nr.default_ctx(), deadline=deadline, clock=clock,
                            say=say)
    if why:
        say(why)
        return 1, None
    t = now if now is not None else time.time()
    text = nr.mask(nr.render(version, picked[0], rows, time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t))), fctx,
                   secrets=(picked[0],))
    path = Path(folder or nr.logs_dir()) / ('n3-check-%s.txt' % time.strftime('%Y%m%d-%H%M%S', time.localtime(t)))
    import feedback
    feedback._atomic_write(path, text.encode('utf-8'))
    for ln in text.splitlines():
        say(ln)
    say('Saved on this PC: %s' % path)
    return 0, path


def probe(env=None):
    """(rndis, host) as the PC can see them now: the DJI adapter presence and the first address answering on
    PORT. N3_HOST (or the host the community tool reports) points the port attempt at one address directly."""
    env = os.environ if env is None else env
    forced = (env.get('N3_HOST') or '').strip()
    if forced:
        return rndis_present(), (forced if open_host(forced, PORT, CONNECT_TIMEOUT_S) else None)
    return rndis_present(), find_host()
