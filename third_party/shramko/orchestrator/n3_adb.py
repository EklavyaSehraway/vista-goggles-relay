"""Lane n3-b: wake the N3 up over USB and switch it to the USB composition
that answers adb, so the PC can push video to the goggles.

The N3 answers the DUML port but refuses the bridge (`device_profiles.py`
keeps it `refused` until this lane has been measured on real hardware). It
does expose a command channel: the log-export service runs a shell command
that arrives in a `0x19/0x31` packet, so this module

  1. opens the DUML port through libusb (any driver),
  2. starts a command listener on 192.168.60.2:4444,
  3. pushes three readable .sh files and runs one of them detached,
  4. checks that the goggles answer adb afterwards.

Everything it changes is temporary: `stock_usb.sh` puts the stock USB
composition back, and a reboot does the same by itself (the boot script
writes the composition at start). Nothing is written outside /data.
"""
import base64
import os
import socket
import sys
import time

import duml


SHELL_HOST = '192.168.60.2'
SHELL_PORT = 4444
DUML_EPS = (0x04, 0x85)          # the log-export port of the N3
TMP = '/data/local/tmp'

# The stock N3 boot script sets this composition; stock_usb.sh restores it.
USB_NO_ADB = 'rndis,mass_storage,bulk,acm'
USB_ADB = USB_NO_ADB + ',adb'

REACH_S = 20.0        # wait for the command port to answer
ADB_S = 45.0          # wait for the gadget to come back with adb
CHUNK = 700           # base64 bytes per command; the listener line-buffers

USB_ADB_SH = """#!/system/bin/sh
# Switch the USB gadget to the composition that carries adb, check that the
# adb daemon came up, and go back to the stock composition if it did not.
# Started detached:  setsid sh %(here)s/usb_adb.sh >%(here)s/usb_adb.out 2>&1 &
# A reboot reverts too: the boot script writes the stock composition.
LOG=%(here)s/usb_adb.log
USBADB=%(adb)s
USBNOADB=%(noadb)s

echo "=== $(date) usb_adb start ===" >> "$LOG"

# root adbd (this is what gives us the su domain); the reference sets both before
# switching the composition, otherwise adbd comes up as a non-root shell.
setprop service.adb.root 1
setprop service.adb.tcp.port 5555

# The daemon must not be started while an adb client server holds 5037.
/system/bin/adb kill-server 2>/dev/null
for p in $(ps -A | grep -E ' adb$' | tr -s ' ' | cut -d' ' -f2); do
    kill -9 "$p" 2>/dev/null
done
sleep 1

# Unbind the gadget, then bind it again with adb in the composition.
setprop sys.usb.config none
sleep 2
setprop sys.usb.config "$USBADB"

i=0
ok=0
while [ "$i" -lt 25 ]; do
    sleep 1
    st=$(getprop init.svc.adbd)
    us=$(getprop sys.usb.state)
    if [ "$st" = "running" ] && [ "$us" = "$USBADB" ] && [ -e /dev/usb-ffs/adb/ep2 ]; then
        ok=1
        break
    fi
    i=$((i + 1))
done

echo "adbd=$st usb_state=$us ok=$ok waited=${i}s" >> "$LOG"

if [ "$ok" != "1" ]; then
    echo "adb composition failed; reverting to $USBNOADB" >> "$LOG"
    setprop sys.usb.config none
    sleep 2
    setprop sys.usb.config "$USBNOADB"
    sleep 2
    echo "revert state=$(getprop sys.usb.state) adbd=$(getprop init.svc.adbd)" >> "$LOG"
fi

echo "=== $(date) usb_adb end ===" >> "$LOG"
""" % {'here': TMP, 'adb': USB_ADB, 'noadb': USB_NO_ADB}

STOCK_USB_SH = """#!/system/bin/sh
# Put the stock USB composition back: the DUML ports return, adb stops.
setprop sys.usb.config none
sleep 2
setprop sys.usb.config %s
""" % USB_NO_ADB

STOP_ROOT_SH = """#!/system/bin/sh
# Close the command listener: kill the "nc -l" listener AND its respawn wrapper, so the
# listener does not come back. They run in the dji_services PID namespace, where their
# PID is not visible (the column is '-'), so they are matched by command line, exactly
# like the DUML stop command does; the loop covers re-arming nc mid-kill. Then remove itself.
i=0
while [ "$i" -lt 3 ]; do
    pkill -9 -f 'nc -l' 2>/dev/null
    sleep 1
    i=$((i + 1))
done
rm -f %s/stop_root.sh
""" % TMP

STOP_REVERT_SH = """#!/system/bin/sh
D=%s
# --stop: kill the command listener (nc + its respawn wrapper) and restore the stock
# USB composition. Detached: the composition change drops RNDIS mid-run, and the
# leading sleep lets the "started" reply reach the PC before the link drops.
# The listener and its wrapper run in the dji_services PID namespace, where their PID
# is not visible (the column is '-'), so they are killed by command line, exactly like
# the DUML stop command does; the loop covers re-arming nc mid-kill.
sleep 2
i=0
while [ "$i" -lt 3 ]; do
    pkill -9 -f 'nc -l' 2>/dev/null
    sleep 1
    i=$((i + 1))
done
setprop service.adb.root 0
setprop sys.usb.config none
sleep 2
setprop sys.usb.config %s
# leave no helper files behind (larynai's test-2 report): everything the activation pushed
rm -f $D/usb_adb.sh $D/usb_adb.sh.b64 $D/stock_usb.sh $D/stock_usb.sh.b64 $D/stop_root.sh $D/stop_root.sh.b64 $D/stop_revert.sh.b64 $D/usb_adb.log $D/usb_adb.out $D/stock_usb.out $D/stop_revert.out
rm -f $D/stop_revert.sh
""" % (TMP, USB_NO_ADB)

SCRIPTS = (('usb_adb.sh', USB_ADB_SH), ('stock_usb.sh', STOCK_USB_SH),
           ('stop_root.sh', STOP_ROOT_SH))


N3 = 'zv300'


class ActivationError(RuntimeError):
    pass


def say(text):
    print(text, flush=True)


def push_script(name, text, log=say, one_shot=None):
    """Write a script into TMP with base64 (no quoting hazards, no dd)."""
    shot = one_shot or (lambda c: globals()['one_shot'](c))
    raw = '%s/%s.b64' % (TMP, name)
    dst = '%s/%s' % (TMP, name)
    # /data/local/tmp does not exist on some stock N3 firmware; mkdir -p is a no-op
    # when it is already there.
    shot('mkdir -p %s; rm -f %s %s' % (TMP, dst, raw))
    b64 = base64.b64encode(text.encode('utf-8')).decode('ascii')
    for i in range(0, len(b64), CHUNK):
        shot("printf '%s' '%s' >> %s" % ('%s', b64[i:i + CHUNK], raw))
    out = shot('base64 -d %s > %s && chmod 755 %s && wc -c < %s'
               % (raw, dst, dst, dst))
    want = len(text.encode('utf-8'))
    got = ''
    for line in out.splitlines():
        line = line.strip()
        if line.isdigit():
            got = line
    if not got or int(got) != want:
        log('[n3] %s: expected %d bytes, the goggles wrote %r'
            % (name, want, got or '?'))
        return None
    log('[n3] %s: %d bytes -> %s' % (name, want, dst))
    return dst


def spawn_shell(link, log=say, drain_ms=250, wait_ms=2500, sleeper=time.sleep):
    """Ask the log-export service for a command listener on TCP 4444.

    Sends the stop command first so two listener loops never compete for the
    same port, exactly like the reference tools do. The reply bytes are logged
    (ack + payload hex) so a failure is self-diagnosing: the handler answers 00
    when system() returned 0 (the command ran), e8 when the "busybox df | grep"
    probe found no usable SD (the shell still ran), e0 when there is no handler.
    """
    for _ in range(64):
        if not link.read(65536, drain_ms):
            break

    def send_and_collect(cmd, ms):
        link.write(duml.n3_cmd_pkt(cmd), timeout_ms=1500)
        deadline = time.monotonic() + ms / 1000.0
        raw = b''
        while time.monotonic() < deadline:
            chunk = link.read(65536, 250)
            if not chunk:
                continue
            raw += chunk
        return raw

    stop_reply = duml.describe_n3_replies(send_and_collect(duml.N3_STOP_CMD, wait_ms))
    log('[n3] stop command: %s' % (stop_reply or 'no reply'))
    sleeper(0.6)
    shell_reply = duml.describe_n3_replies(send_and_collect(duml.N3_SHELL_CMD, wait_ms))
    log('[n3] listener command: %s' % (shell_reply or 'no reply (still listening?)'))
    return bool(shell_reply)


def one_shot(cmd, host=SHELL_HOST, port=SHELL_PORT, timeout=8.0, connector=None):
    """Run one command on the command listener, return what it printed."""
    open_it = connector or (lambda a, timeout: socket.create_connection(a, timeout=timeout))
    conn = open_it((host, port), timeout=timeout)
    marker = '__GGL_DONE_%d_' % (int(time.time() * 1000) % 100000000)
    want = marker.encode('utf-8')
    buf = b''
    try:
        conn.sendall(('%s\necho %s\n' % (cmd, marker)).encode('utf-8'))
        deadline = time.monotonic() + timeout
        while want not in buf:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                conn.settimeout(left)
                chunk = conn.recv(4096)
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            buf += chunk
    finally:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()
    return buf.decode('utf-8', 'replace').split(marker)[0].strip()


def wait_for_shell(host=SHELL_HOST, timeout=REACH_S, connector=None, log=say):
    """Wait until the command listener accepts a connection."""
    open_it = connector or (lambda a, timeout: socket.create_connection(a, timeout=timeout))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = open_it((host, SHELL_PORT), timeout=4)
            conn.close()
            return True
        except OSError:
            time.sleep(1.0)
    log('[n3] %s:%d did not answer in %d s' % (host, SHELL_PORT, int(timeout)))
    return False


def run_detached(path, log=say, one_shot=None):
    """Start a script so it survives the connection closing."""
    shot = one_shot or globals()['one_shot']
    out = shot('setsid sh %s >%s.out 2>&1 < /dev/null & sleep 1; echo started' % (path, path))
    log('[n3] %s: %s' % (path, out or 'no reply'))
    return 'started' in out


def verify_adb(timeout=ADB_S, log=say, one_shot=None, sleeper=time.sleep, deadline=None):
    """After the gadget came back, check that the goggles answer adb."""
    shot = one_shot or globals()['one_shot']
    when = deadline if deadline is not None else time.monotonic() + timeout
    last = ''
    while time.monotonic() < when:
        try:
            last = shot('getprop init.svc.adbd; getprop sys.usb.state; '
                        'ls /dev/usb-ffs/adb/ep2 2>/dev/null')
        except OSError:
            last = ''
        rows = [line.strip() for line in last.splitlines() if line.strip()]
        if 'running' in rows and USB_ADB in rows:
            log('[n3] adbd=running, usb_state=%s' % USB_ADB)
            return True
        log('[n3] waiting for adb: %s' % (' '.join(rows) or 'the port is closed yet'))
        sleeper(2.0)
    log('[n3] adb did not come up: %s' % (last or 'no answer'))
    return False


# fw 06 does not DHCP the host, so the goggles' RNDIS link stays at APIPA (169.254.x.x) and
# 192.168.60.2 is unreachable; fw 09 hands the PC a 192.168.60.x address by itself. Give the DJI
# adapter 192.168.60.1/24 when the PC has no address on that subnet, so activation works on both
# firmware lines. Adapted from Prepare-Usb.ps1 of goggle-3-liveview by knpuma (MIT License, Copyright (c) 2026
# Goggle 3 LiveView contributors; https://github.com/knpuma/goggle-3-liveview, the notice is in THIRD_PARTY.md).
_PS_HOST_IP = r'''
$ErrorActionPreference = 'Stop'
try {
    $devices = @(Get-CimInstance Win32_NetworkAdapter | Where-Object {
        $_.PNPDeviceID -match '^USB\\VID_2CA3&PID_0020(?:&|\\)'
    })
    if ($devices.Count -eq 0) { Write-Output 'RESULT=NOTFOUND'; exit 0 }
    if ($devices.Count -gt 1) { Write-Output 'RESULT=MULTIPLE'; exit 0 }
    $device = $devices[0]
    if ($device.ConfigManagerErrorCode -ne 0) { Write-Output 'RESULT=INACTIVE'; exit 0 }
    $adapter = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid.ToString().Trim('{}') -eq $device.GUID.Trim('{}') }
    if (@($adapter).Count -ne 1) { Write-Output 'RESULT=NOTREADY'; exit 0 }
    $index = $adapter.ifIndex
    $has = @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like '192.168.60.*' })
    if ($has.Count -gt 0) { Write-Output 'RESULT=HASIP'; exit 0 }
    $conflict = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq '192.168.60.1' -and $_.InterfaceIndex -ne $index }
    if ($conflict) { Write-Output 'RESULT=CONFLICT'; exit 0 }
    New-NetIPAddress -InterfaceIndex $index -IPAddress '192.168.60.1' -PrefixLength 24 -AddressFamily IPv4 | Out-Null
    Write-Output 'RESULT=SET'
    exit 0
}
catch {
    Write-Output 'RESULT=ERROR'
    exit 0
}
'''


def ensure_host_ip(log=say):
    """Make the PC reachable on the goggles' 192.168.60.x subnet before the command port is used.

    fw 09 DHCPs the host an address there by itself; fw 06 does not, so the RNDIS link stays at
    APIPA and 192.168.60.2:4444 is unreachable. This gives the DJI adapter 192.168.60.1/24 only
    when the PC has no address on that subnet. Returns the outcome ('SET', 'HASIP', 'NOTFOUND',
    'ERROR', ...) so the caller can stop early on a dead end with the specific hint it just
    logged; never raises."""
    if sys.platform != 'win32':
        return 'SKIP'
    try:
        import subprocess
        encoded = base64.b64encode(_PS_HOST_IP.encode('utf-16-le')).decode('ascii')
        out = subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
                             capture_output=True, text=True, timeout=60)
        result = ''
        for line in (out.stdout or '').splitlines():
            if line.startswith('RESULT='):
                result = line.strip()[len('RESULT='):]
        if result == 'SET':
            log('[n3] the PC had no 192.168.60.x address (fw 06 does not DHCP one); set 192.168.60.1/24 on the goggles adapter')
        elif result == 'NOTFOUND':
            log('[n3] no DJI network adapter was found: the RNDIS interface of the goggles has no network driver. Device Manager must list a "Remote NDIS based Internet Sharing Device" for the goggles (Windows installs that driver by itself); fix it, then run again')
        elif result == 'ERROR':
            log('[n3] the host address was not set: giving the DJI adapter 192.168.60.1/24 needs Administrator. Run again as Administrator, or set that address on the DJI adapter by hand')
        elif result not in ('HASIP', ''):
            log('[n3] the host address was not set automatically (%s); if the port below does not answer, run as Administrator or set 192.168.60.1/24 on the DJI adapter by hand' % result)
        return result
    except Exception as exc:  # noqa: BLE001 - a host-side nicety never breaks the activation
        log('[n3] host address check skipped (%s)' % type(exc).__name__)
        return ''


def activate(link, log=say, connector=None, one_shot=None, sleeper=time.sleep):
    """Full sequence on a link the caller opened: listener -> scripts -> adb."""
    spawn_shell(link, log=log, sleeper=sleeper)
    try:
        link.close()
    except Exception:
        pass
    # NOTFOUND / ERROR are dead ends (no adapter / no route): the 20 s wait below could only time
    # out, so stop here and let the specific hint ensure_host_ip just logged be the whole answer.
    if ensure_host_ip(log=log) in ('NOTFOUND', 'ERROR'):
        return 1
    if not wait_for_shell(connector=connector, log=log):
        log('[n3] the command port never answered. Is the PC on 192.168.60.1?')
        return 1
    shot = one_shot or (lambda c: globals()['one_shot'](c, connector=connector))
    # The listener shell can need a moment after nc comes up and wait_for_shell's probe connection
    # closed; retry so the channel line shows the uid, not a misleading "no reply" (koderkolyok).
    who = ''
    for _ in range(3):
        try:
            who = shot('id')
        except OSError:
            who = ''
        if who:
            break
        sleeper(0.5)
    log('[n3] command channel: %s' % (who.splitlines()[0] if who else 'no reply'))
    for name, text in SCRIPTS:
        if push_script(name, text, log=log, one_shot=shot) is None:
            return 1
    run_detached('%s/usb_adb.sh' % TMP, log=log, one_shot=shot)
    # The gadget unbinds while switching, so the command port drops with it.
    return 0 if verify_adb(log=log, one_shot=shot, sleeper=sleeper) else 1


def revert(log=say, connector=None, one_shot=None):
    """Put the stock USB composition back over the command channel."""
    shot = one_shot or (lambda c: globals()['one_shot'](c, connector=connector))
    push_script('stock_usb.sh', STOCK_USB_SH, log=log, one_shot=shot)
    run_detached('%s/stock_usb.sh' % TMP, log=log, one_shot=shot)
    return 0


def stop_listener(log=say, connector=None, one_shot=None):
    shot = one_shot or (lambda c: globals()['one_shot'](c, connector=connector))
    push_script('stop_root.sh', STOP_ROOT_SH, log=log, one_shot=shot)
    run_detached('%s/stop_root.sh' % TMP, log=log, one_shot=shot)
    return 0


def stop_and_revert(log=say, connector=None, one_shot=None):
    """--stop: kill the command listener and restore the stock USB composition.

    Goes over the command listener (TCP), not the DUML port: after a successful
    activation the goggles are already in the adb composition, where open_link()
    refuses to run. If the listener is not reachable there is nothing to stop.
    """
    ensure_host_ip(log=log)
    shot = one_shot or (lambda c: globals()['one_shot'](c, connector=connector))
    try:
        who = shot('id')
    except OSError as exc:
        log('[n3] command listener not reachable (%s); nothing to stop.' % exc)
        log('[n3] if you changed the USB composition, power-cycle the goggles to be sure.')
        return 1
    log('[n3] command channel: %s' % (who.splitlines()[0] if who else 'no reply'))
    if push_script('stop_revert.sh', STOP_REVERT_SH, log=log, one_shot=shot) is None:
        return 1
    run_detached('%s/stop_revert.sh' % TMP, log=log, one_shot=shot)
    return 0


def open_link(log=say):
    """Open the N3 log-export port on Windows, whatever driver it has.

    `Goggles.open()` refuses the N3 on purpose (the bridge is not verified
    there), so this lane picks the port out of libusb itself: every libusb0
    driver DLL that is installed gets a look, and the interface with
    endpoints 0x04/0x85 is the one we need.
    """
    if sys.platform != 'win32':
        raise ActivationError('run this on Windows: the N3 libusb driver must be installed there')
    import goggles_usb
    wanted = {DUML_EPS}
    dlls = []
    try:
        import winpnp
        node = winpnp.pick_device(winpnp.usb_nodes())
        service = (node.get('service') or '').lower()
        found = goggles_usb._system32(service + '.dll') if service else ''
        if found:
            dlls.append(found)
    except Exception as exc:
        log('[n3] looking for the driver ourselves: %s' % exc)
    for path in goggles_usb.libusb0_dlls():
        if os.path.basename(path).lower() not in [os.path.basename(d).lower() for d in dlls]:
            dlls.append(path)
    for dll in dlls:
        try:
            links, _summary, adb_links, _count, _layout = goggles_usb._libusb0_links(dll, wanted)
        except Exception as exc:
            log('[n3] %s: %s' % (os.path.basename(dll), type(exc).__name__))
            continue
        if adb_links:
            raise ActivationError(
                'the goggles are already in the USB composition with adb, so the command is not needed; see python orchestrator/status.py')
        for link in links:
            log('[n3] port %s' % link.label)
            link.open()
            return link
    raise ActivationError(
        'the N3 does not answer over DUML. Check the cable and the driver (Zadig -> libusb0), '
        'then repeat. The goggles must be turned on.')


NOT_ALONE_N3 = ('This mode is only for a DJI Goggles N3 that is the one DJI device on USB. %s '
                'Nothing was sent to it.')


def refuse_usb(usb=None):
    """None when the one DJI device on USB is a DJI Goggles N3, by its name on the bus; otherwise the refusal.

    The Goggles 3, the Integra and the N3 share the USB id and some interface layouts, so `open_link`, which finds
    the port by its endpoints, cannot tell them apart. Asked before the port is opened: until it says None, no packet
    leaves (review of #235)."""
    if usb is None:
        try:
            import winpnp
            usb = [(d.get('bus_name') or '', d.get('code')) for d in winpnp.dji_devices()]
        except Exception as exc:  # noqa: BLE001 - an unreadable USB list is a refusal, never a guess
            return NOT_ALONE_N3 % ('The USB list could not be read (%s).' % type(exc).__name__)
    if not usb:
        return NOT_ALONE_N3 % 'No DJI device was found.'
    import device_profiles
    names = [device_profiles.lookup(code).name if code else 'an unknown DJI device' for _name, code in usb]
    if len(usb) > 1:
        return NOT_ALONE_N3 % ('%d DJI devices were found (%s): disconnect the others.' % (len(usb), ', '.join(names)))
    return None if usb[0][1] == N3 else NOT_ALONE_N3 % ('Found: %s.' % names[0])


def run(log=say, stop=False, usb=None):
    """Entry point for --experimental-n3-adb. `usb`: [(bus name, model code)] instead of the Windows list (tests)."""
    log('[n3] wake-up: 0x%04x -> 0x%04x' % (duml.VID, duml.PID))
    if stop:
        # --stop goes over the command listener (TCP), not the DUML port: the goggles
        # are usually already in the adb composition here, and open_link() refuses it.
        return stop_and_revert(log=log)
    why = refuse_usb(usb)
    if why:
        log('[n3] %s' % why)
        return 1
    try:
        link = open_link(log)
    except ActivationError as exc:
        log('[n3] %s' % exc)
        return 1
    except Exception as exc:
        log('[n3] %s: %s' % (type(exc).__name__, exc))
        return 1
    try:
        return activate(link, log=log)
    except OSError as exc:
        log('[n3] connection lost: %s' % exc)
        return 1
    finally:
        try:
            link.close()
        except Exception:
            pass
