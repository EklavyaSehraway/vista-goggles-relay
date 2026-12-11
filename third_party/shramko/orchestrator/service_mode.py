"""The way to service mode over libusb-1.0, shared by mac/goggles_link_mac.py and the Mac app (mac-app/backend).

Goggles that were just switched on are on USB several seconds before they answer (and goggles that are off but
charging show all their interfaces and never answer), so a silent device is asked again every 2 s instead of
failing at once, like the Windows launcher does. (#62, IIIEBA)

Read-only until the goggles answered the Goggles 3 handshake: the tinkerglass guard runs before any adb query or
DUML packet. Nothing here starts a receiver, so whoever gets Refused has nothing of ours to stop.

Part of Shramko Goggles Link (AGPL-3.0-or-later).
"""
import sys
import time

import goggles_usb
import tinkerglass_guard

POLL_S = 2.0
SILENT_HINT_S = 25      # on USB but silent this long: most likely switched off and only charging
SILENT_MAX_S = 180      # then give up
BUSY_MAX_ROUNDS = 150   # another program holds the goggles: asked every 2 s, about 5 minutes
ADB_WAIT_S = 60

BUSY_TEXT = ('Another program is using the goggles over USB. Quit DJI Assistant 2 and any other DJI '
             'program - this continues by itself.')
BUSY_END_TEXT = ('Another program keeps the goggles busy. Quit DJI Assistant 2, or restart the Mac, '
                 'and try again.')


class Refused(RuntimeError):
    """Service mode was not reached; `code` says why (one of CODES), the text is for the user."""

    CODES = ('tinkerglass', 'usb_busy', 'goggles_silent', 'not_goggles3', 'service_mode_failed', 'adb_never_online')

    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def _park_if_stopping():
    """As the Windows launcher: once dead-man fired nothing more is sent (deadman.park_if_stopping)."""
    park = getattr(sys.modules.get('deadman'), 'park_if_stopping', None)
    if park is not None:
        park()


def _ignore(*_a):
    pass


class BusyWait:
    """Another program holds the goggles: say it, keep asking every 2 s, end plainly after a few minutes."""

    def __init__(self, say, on_state=_ignore, sleep=time.sleep):
        self.say, self.on_state, self.sleep = say, on_state, sleep
        self.rounds = 0

    def __call__(self):
        self.rounds += 1
        if self.rounds == 1 or self.rounds % 10 == 0:
            self.on_state('usb_busy')
            self.say(BUSY_TEXT)
        if self.rounds > BUSY_MAX_ROUNDS:
            raise Refused('usb_busy', BUSY_END_TEXT)
        self.sleep(POLL_S)


def reach(adb, wait_for_goggles, say, on_state=_ignore, on_device=_ignore, sleep=time.sleep, clock=time.monotonic,
          usb=goggles_usb, guard=tinkerglass_guard):
    """Wait until the goggles answer on USB, turn on service mode, wait for adb. Raises Refused.

    wait_for_goggles() -> an open goggles_usb.Goggles; say(line); on_state(name) for a program that shows states:
    'usb_busy', 'goggles_silent', 'enabling_service', 'waiting_adb'; on_device(detect() answer) once known.
    Returns the detect() answer, None when the goggles were in service mode already."""
    silent_since, hinted = None, False
    busy = BusyWait(say, on_state, sleep)
    while True:
        _park_if_stopping()
        g = wait_for_goggles()
        if guard.present(g, log=say):   # read-only; before any adb query or DUML packet (tinkerglass_guard.py)
            raise Refused('tinkerglass', guard.GUARD_TEXT)
        if silent_since is None:
            say('Goggles found (%s).' % (getattr(g, 'driver', None) or 'libusb-1.0'))
        if adb.online():        # first, also when USB shows service mode: it pins adb to the goggles (device-safety rule 2);
            say('Already in service mode.')     # a bare `adb shell` reaches whatever else answers adb on this Mac
            return None
        if g.adb_mode:          # in service mode on USB, adb does not list them (yet): wait for it below
            info = None
            break
        try:
            info = g.detect()
        except usb.UsbBusy:
            busy()
            continue
        if info.get('handshake_ok'):
            on_device(info)
            say('Model: %s, firmware: %s' % (info.get('model'), info.get('firmware')))
            say('Enabling temporary service mode (undone by rebooting the goggles)...')
            on_state('enabling_service')
            _park_if_stopping()
            try:
                enabled = g.enable(log=say)
            except usb.UsbBusy:
                busy()
                continue
            if not enabled:
                raise Refused('service_mode_failed', 'The goggles did not switch to service mode.')
            break
        if info.get('refused'):
            raise Refused('not_goggles3',
                          'This is not a DJI Goggles 3 (%s): %s' % (info.get('model'), info.get('why')))
        now = clock()
        if silent_since is None:
            silent_since = now
            on_state('goggles_silent')
            say('The goggles are connected but not answering yet (they may still be starting up). Waiting...')
        quiet = now - silent_since
        if quiet >= SILENT_HINT_S and not hinted:
            hinted = True
            say('The goggles are on USB but have been silent for %d seconds. Most likely they are switched '
                'off and only charging: switch them on. If they are on, switch them off and on again.' % quiet)
        if quiet >= SILENT_MAX_S:
            raise Refused('goggles_silent', 'The goggles are on USB but never answered. Switch them on (or off and '
                                            'on again) and try again.')
        sleep(POLL_S)
    on_state('waiting_adb')
    say('Waiting for adb...')
    for _ in range(ADB_WAIT_S):
        sleep(1)
        if adb.online():
            say('adb sees the goggles.')
            return info
    raise Refused('adb_never_online', 'adb never saw the goggles%s. Try: adb devices' % _listed(adb))


def tie_before_stop(adb):
    """Before a Stop: adb tied to the goggles by the transport id they have now. A replugged cable or a restarted adb
    server gives them another one, and a Stop sent to the old one reaches nothing (linux/goggles_link_linux.py has the
    same). Not found, or two of them: the old tie stays, so that the Stop never becomes a bare `adb shell` that some
    other device on this Mac answers. Read-only. Never raises, also not on a second Ctrl+C: the Stop comes next."""
    tie = getattr(adb, 'serial', None), getattr(adb, 'transport', None)
    try:
        if any(tie):
            from deploy_goggles3 import GOGGLES3_PRODUCT
            if adb.product_of(*tie) == GOGGLES3_PRODUCT:
                return
        if adb.online():
            return
    except (Exception, KeyboardInterrupt):  # noqa: BLE001 - the Stop itself says what it could not do
        pass
    adb.serial, adb.transport = tie


def _listed(adb):
    """What adb lists instead of a Goggles 3 (Adb.find_goggles keeps it): the models only, never a serial."""
    seen = (getattr(adb, 'seen', None) or {}).get('adb') or ()
    names = sorted({product or state for _serial, state, product in seen})
    return ' (it lists: %s)' % ', '.join(names) if names else ''
