#!/usr/bin/env python3
"""macOS launcher for Shramko Goggles Link (DJI Goggles 3).

Does on a Mac what shramko_goggles_link.py does on Windows, minus all the Windows driver work
(winpnp.py). macOS needs no USB driver: libusb-1.0 talks to the goggles directly, and
goggles_usb.Goggles.open() already has a libusb-1.0 path for macOS/Linux.

Steps:
  1. wait for the goggles on USB (VID 2CA3 PID 0020)
  2. if they are not in service (ADB) mode yet: DUML handshake + enable  (temporary root, gone on reboot)
  3. wait for adb to see them
  4. deploy the receiver onto the goggles (deploy_goggles3.deploy, same as Windows)
  5. stream the screen (eyepiece_pc: AVFoundation capture + VideoToolbox or x264)

    python3 mac/goggles_link_mac.py                # full run
    python3 mac/goggles_link_mac.py --detect       # read-only: is it the goggles, which firmware
    python3 mac/goggles_link_mac.py --source test  # stream a test pattern instead of the screen

Part of Shramko Goggles Link (AGPL-3.0-or-later). Mac port by Dean.
"""
import argparse
import functools
import json
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT / 'orchestrator', ROOT / 'eyepiece-pc'):
    sys.path.insert(0, str(p))

import goggles_usb  # noqa: E402
import deploy_goggles3 as deploy  # noqa: E402
import instance_guard  # noqa: E402
import service_mode  # noqa: E402
from _paths import resource_path  # noqa: E402
import tinkerglass_guard  # noqa: E402,F401 - tests reach it through this module
from service_mode import BUSY_MAX_ROUNDS, SILENT_MAX_S  # noqa: E402,F401 - the limits of the wait


def say(msg):
    print(msg, flush=True)


class NoGoggles(SystemExit):
    """No goggles came: the text is for the person, and there is nothing of ours to stop."""


def wait_for_goggles(timeout_s=120):
    """Open the goggles over libusb-1.0, waiting until they appear."""
    t0, told = time.monotonic(), False
    while time.monotonic() - t0 < timeout_s:
        try:
            return goggles_usb.Goggles.open()
        except goggles_usb.NotConnected:
            if not told:
                say('Waiting for the goggles on USB... (switch them on AFTER plugging the cable in)')
                told = True
            time.sleep(1)
        except goggles_usb.UsbBusy:
            say('Another app holds the goggles (DJI Assistant 2?). Quit it and try again.')
            time.sleep(2)
    raise NoGoggles('Goggles not found on USB. Check the cable (data, not charge-only) and power them on.')


def reach_service_mode(adb, sleep=time.sleep, clock=time.monotonic):
    """Wait until the goggles answer on USB, then turn on service mode and wait for adb: service_mode.reach,
    which the Mac app (mac-app/backend) uses as well.
    Called inside main()'s try/finally: a SystemExit here leaves nothing of ours to stop."""
    try:
        service_mode.reach(adb, wait_for_goggles, say, sleep=sleep, clock=clock)
    except service_mode.Refused as e:
        raise SystemExit(str(e)) from None


REPO = 'https://github.com/AndriiShramko/shramko-goggles-link'
COMMUNITY_LIST = 'gui/ui/community/snapshot.json'       # the people: the list the windows show (the .spec ships it)


def people_count():
    """How many people the list of contributors names; None when it cannot be read."""
    try:
        with open(resource_path(COMMUNITY_LIST), encoding='utf-8') as f:
            people = json.load(f)['people']
        return sum(1 for p in people if sum(p['kinds'].values())) or None
    except Exception:  # noqa: BLE001 - a line of thanks must never become an error message
        return None


def people_note():
    """An empty line and three more: who built this, what needs Mac people, and where they can start."""
    print('\n%s people built this with me. Their names: %s/blob/main/CONTRIBUTORS.md\n'
          "Two new things need people with a Mac: a recorder for the goggles' picture, and analog FPV in the goggles.\n"
          'Will you help me? One task takes ten minutes and no code: %s/issues/58'
          % (people_count() or 'Many', REPO, REPO), flush=True)


def with_people_note(run):
    """The note about the people comes last, and only after a session that ended as it should (`run` says True) or
    when no goggles came: never between a person and an error message, never during a stream."""
    @functools.wraps(run)
    def noted():
        try:
            ended_well = run()
        except NoGoggles as e:
            print(e, file=sys.stderr, flush=True)
            people_note()
            raise SystemExit(1) from None
        if ended_well:
            people_note()
    return noted


@with_people_note
def main():
    p = argparse.ArgumentParser(description='Mirror the Mac screen into DJI Goggles 3.')
    p.add_argument('--detect', action='store_true', help='only identify the goggles, change nothing')
    p.add_argument('--stop-receiver', action='store_true',
                   help='stop the receiver and restore the goggles, then exit')
    p.add_argument('--adb')
    p.add_argument('--no-stream', action='store_true')
    p.add_argument('--no-restore', action='store_true',
                   help='leave the receiver installed and the watchdog running when the stream ends')
    p.add_argument('--source', choices=('desktop', 'test'), default='desktop')
    args, rest = p.parse_known_args()

    if args.detect:
        g = wait_for_goggles()
        say('Interfaces: %s' % '; '.join(g.iface_summary))
        say('Detect: %s' % g.detect())
        return

    adb = deploy.Adb(deploy.find_adb(args.adb))
    if args.stop_receiver:
        service_mode.tie_before_stop(adb)
        result = deploy.stop_receiver(adb, log=say, warn=say)
        if result != 'finished':
            raise SystemExit('receiver cleanup is incomplete (%s)' % result)
        return

    # One copy per Mac (contract 1), as the Windows launcher and the Mac app (mac-app/): two of them would install,
    # stop and restore the same goggles at once. --stop-receiver and --detect above never ask.
    guard = instance_guard.acquire(log=say)
    if guard is None:
        say(SECOND_COPY_TEXT)
        raise SystemExit(SECOND_COPY_RC)

    # The goggles' watchdog acts when the keep-alive stops (defect D, gate 5); a receiver left by an earlier
    # run (already_deployed) has its watchdog too, so this run keeps it alive and stops it on SIGHUP as well.
    import deadman
    adopted, streamed, stopped = False, False, 'finished'
    try:
        adopted = already_deployed(adb)
        deadman.install(adb, active=lambda: adopted or deadman.session_active(deploy.SESSION), log=say)
        if adopted:
            say('Goggles already set up \u2014 starting video...')
            adb.forward(deploy.EP_PORT)      # ensure the port forward is in place (idempotent)
        else:
            reach_service_mode(adb)
            deploy.deploy(adb, log=deadman.marking(say))
        if args.no_stream:
            say('Deployed. Stream with: python3 eyepiece-pc/eyepiece_pc.py --headtrack')
            return
        say('Streaming to the goggles (Ctrl+C to stop)...')
        import eyepiece_pc

        # SIGTERM (the app's Stop) should unwind cleanly like Ctrl+C does
        def _on_sigterm(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, _on_sigterm)
        try:
            deadman.run_stream(eyepiece_pc, ['--source', args.source, '--headtrack', *rest])
        except KeyboardInterrupt:
            pass
        except eyepiece_pc.GogglesLost as e:
            # #153: the Windows launcher's line (stream_rounds); this launcher has no reconnect round, so the run
            # ends here with exit 0 like the Windows `--once` run, and the finally below gives the goggles back
            say('')
            say(LOST_TEXT % lost_cause(e))
        streamed = True
    finally:
        # Stop only when something of ours runs, as stop_once does in shramko_goggles_link.py: a run that
        # never reached the goggles has nothing to give back and must not print the power-cycle line.
        ours = adopted or any(deploy.SESSION.get(k) for k in ('receiver_started', 'selinux_wrote', 'unrestorable'))
        if ours and not args.no_restore and not args.no_stream:
            service_mode.tie_before_stop(adb)
            stopped = deploy.stop_receiver(adb, log=say, warn=say)
        guard.release()
    return streamed and stopped == 'finished'


SECOND_COPY_RC = 3      # as the Windows launcher
SECOND_COPY_TEXT = ('Shramko Goggles Link is already running on this Mac (the app or another Terminal window).\n'
                    'Stop it there first, then start this one again. Nothing was sent to the goggles.')

LOST_TEXT = ('The connection to the goggles ended (%s).\n'
             'For the picture again: connect the goggles, switch them on and start this program again.')


def lost_cause(e):
    """#153: the connection's own reason (eyepiece_pc.GogglesLost.cause), not ffmpeg's last stderr line."""
    return getattr(e, 'cause', None) or str(e) or 'connection closed'


def already_deployed(adb):
    """True if the receiver bridge is already running on the goggles, so the slow 6-step
    deploy can be skipped and we can jump straight to streaming."""
    try:
        if not adb.online():
            return False
        tcp = adb.shell('cat /proc/net/tcp 2>/dev/null') or ''
        # u164-fix F3 (#154): the bridge's socket 127.0.0.1:42420 in state LISTEN, not just the address (a TIME_WAIT
        # or CLOSE_WAIT of an earlier session keeps it in the table while no bridge listens)
        return deploy.bridge_listening(tcp)
    except Exception:  # noqa: BLE001
        return False


if __name__ == '__main__':
    main()
