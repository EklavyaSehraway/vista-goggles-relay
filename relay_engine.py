#!/usr/bin/env python3
"""Vista -> V1 goggles -> Mac -> Goggles 3.

Both goggles plug into this Mac. They are not plugged into each other.
The V1 already decodes the Vista picture. This program taps that clear
H.264 and hands it to the Shramko Eyepiece receiver on the Goggles 3.

This is a USB relay. It does not receive Vista radio on the Goggles 3.
DJI Goggles 2 and Integra are recognized and then left alone.
"""
from __future__ import annotations

import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SHRAMKO = ROOT / "third_party" / "shramko"
V1_TAP = ROOT / "payload" / "v1_tap"
SUPPORT = Path.home() / "Library" / "Application Support" / "VistaG3Relay"
PID_FILE = SUPPORT / "engine.pid"
STOP_FILE = SUPPORT / "stop"
LOG_FILE = SUPPORT / "engine.log"

EP_PORT = 42420
EP_VIDEO = 0x01
EP_PING = 0x02
EP_STREAM = 0x04
WIDTH, HEIGHT, FPS = 1280, 720, 30

_HDR = struct.Struct("<BBBBI")
_STREAM = struct.Struct("<HHBBH")
_VIDEO = struct.Struct("<QBBBB")


def log(msg: str) -> None:
    line = msg.rstrip()
    print(line, flush=True)
    try:
        SUPPORT.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def adb_bin() -> str:
    for candidate in (
        os.environ.get("ADB"),
        "/opt/homebrew/bin/adb",
        "/usr/local/bin/adb",
    ):
        if candidate and Path(candidate).exists():
            return candidate
    from shutil import which
    found = which("adb")
    if not found:
        raise SystemExit("adb is not installed. Install it with: brew install android-platform-tools")
    return found


def run(args: list[str], timeout: int = 60, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=check)


def devices() -> list[dict]:
    out = run([adb_bin(), "devices", "-l"], timeout=20).stdout
    rows = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 2:
            continue
        row = {"serial": parts[0], "state": parts[1], "transport": None, "product": None}
        for part in parts:
            if part.startswith("transport_id:"):
                row["transport"] = part.split(":", 1)[1]
            elif part.startswith("product:"):
                row["product"] = part.split(":", 1)[1]
        rows.append(row)
    return rows


def find_product(name: str) -> dict | None:
    for row in devices():
        if row["state"] == "device" and row["product"] == name and row["transport"]:
            return row
    return None


def shell(transport: str, command: str, timeout: int = 30) -> str:
    result = run([adb_bin(), "-t", transport, "shell", command], timeout=timeout)
    return (result.stdout or "") + (result.stderr or "")


def bridge_listening(transport: str) -> bool:
    tcp = shell(transport, "cat /proc/net/tcp 2>/dev/null")
    want = "0100007F:%04X" % EP_PORT
    for line in tcp.splitlines():
        fields = line.split()
        if len(fields) > 3 and fields[1].upper() == want and fields[3].upper() == "0A":
            return True
    return False


def refuse_other_goggles() -> None:
    """Stop before service mode when Goggles 2 or Integra is what is plugged in.

    Those models use the same USB product id as Goggles 3. Rooted or not, they
    are not given the receiver, the V1 tap, or the adb command.
    """
    from goggles2 import GOGGLES2, INTEGRA, adb_block, describe_usb, refusal

    adb_hit = adb_block([row.get("product") for row in devices()])
    if adb_hit:
        raise SystemExit(refusal(adb_hit))
    rows = [row for row in describe_usb() if row["product_id"] == 0x0020]
    blocked = [row for row in rows if row["kind"] in (GOGGLES2, INTEGRA)]
    usable = [row for row in rows if row["kind"] not in (GOGGLES2, INTEGRA)]
    if blocked and not usable:
        raise SystemExit(refusal(blocked[0]["kind"]))


def ensure_g3_adb() -> dict:
    found = find_product("e3t_zv902")
    if found:
        return found
    refuse_other_goggles()
    log("Goggles 3 is not in adb yet. Sending the one-time service-mode command.")
    from duml_adb import enable
    enable(0x0020)
    deadline = time.time() + 25
    while time.time() < deadline:
        time.sleep(1)
        found = find_product("e3t_zv902")
        if found:
            log("Goggles 3 adb is up.")
            return found
    raise SystemExit("Goggles 3 did not appear in adb. Plug it into this Mac and power it on, then press Start again.")


def ensure_v1() -> dict:
    found = find_product("full_pigeon_wm150_gls")
    if found:
        return found
    log("V1 goggles are not in adb yet. Sending the one-time service-mode command.")
    from duml_adb import enable
    try:
        enable(0x001F)
    except SystemExit as exc:
        raise SystemExit(f"V1 goggles were not found in adb. Plug them into this Mac and power them on. ({exc})") from exc
    deadline = time.time() + 25
    while time.time() < deadline:
        time.sleep(1)
        found = find_product("full_pigeon_wm150_gls")
        if found:
            log("V1 adb is up.")
            return found
    raise SystemExit("V1 goggles did not appear in adb.")


def usb_mode(transport: str) -> str:
    return shell(transport, "getprop sys.usb.config").strip()


def deploy_receiver(g3: dict) -> None:
    if usb_mode(g3["transport"]) == "tinkerglass":
        raise SystemExit(
            "These Goggles 3 are in Tinkerglass USB mode. Power them off, then on, "
            "leave the cable in the Mac, and press Start again."
        )
    if bridge_listening(g3["transport"]):
        log("Goggles 3 receiver is already listening.")
        return
    launcher = SHRAMKO / "mac" / "goggles_link_mac.py"
    if not launcher.exists():
        raise SystemExit(f"Missing receiver installer at {launcher}")
    log("Installing the Goggles 3 receiver. This takes about half a minute.")
    result = subprocess.run(
        [sys.executable, str(launcher), "--adb", adb_bin(), "--no-stream"],
        cwd=str(SHRAMKO),
        text=True,
    )
    if result.returncode != 0:
        raise SystemExit(f"Receiver install failed (exit {result.returncode}).")
    # The installer's own keep-alive ends when it exits. Touch ours immediately.
    shell(g3["transport"], "touch /data/local/tmp/natartos_watchdog.alive")
    if not bridge_listening(g3["transport"]):
        raise SystemExit("Receiver install finished, but nothing is listening on the goggles.")
    log("Goggles 3 receiver is listening.")


def forward_port(g3: dict) -> None:
    adb = adb_bin()
    run([adb, "-t", g3["transport"], "forward", "--remove", f"tcp:{EP_PORT}"], timeout=15)
    result = run([adb, "-t", g3["transport"], "forward", f"tcp:{EP_PORT}", f"tcp:{EP_PORT}"], timeout=15)
    if result.returncode != 0:
        raise SystemExit(f"Could not forward the video port: {result.stderr.strip()}")
    log(f"Video port {EP_PORT} is forwarded to the Goggles 3.")


def install_tap(v1: dict) -> None:
    if not V1_TAP.exists():
        raise SystemExit(f"Missing {V1_TAP}")
    remote = "/data/local/tmp/v1_tap"
    result = run([adb_bin(), "-t", v1["transport"], "push", str(V1_TAP), remote], timeout=60)
    if result.returncode != 0:
        raise SystemExit(f"Could not copy the V1 tap: {result.stderr.strip()}")
    shell(v1["transport"], f"chmod 755 {remote}")
    log("V1 tap is installed.")


def free_v1_video(v1: dict) -> None:
    shell(v1["transport"], "killall v1_tap 2>/dev/null; setprop ctl.stop dji_glasses")
    time.sleep(1)
    log("V1 screen is paused so the tap can read the Vista picture.")


def restore_v1(v1_transport: str | None) -> None:
    if not v1_transport:
        return
    shell(v1_transport, "killall v1_tap 2>/dev/null; setprop ctl.start dji_glasses")
    log("V1 screen service started again.")


def stop_g3_receiver() -> None:
    launcher = SHRAMKO / "mac" / "goggles_link_mac.py"
    g3 = find_product("e3t_zv902")
    if not g3 or not launcher.exists():
        return
    log("Stopping the Goggles 3 receiver and returning its own screen.")
    subprocess.run(
        [sys.executable, str(launcher), "--adb", adb_bin(), "--stop-receiver"],
        cwd=str(SHRAMKO),
        text=True,
        timeout=90,
    )


def keepalive(stop: threading.Event) -> None:
    while not stop.wait(4):
        g3 = find_product("e3t_zv902")
        if g3:
            shell(g3["transport"], "touch /data/local/tmp/natartos_watchdog.alive")


def read_exact(stream, size: int, stop: threading.Event) -> bytes | None:
    buf = b""
    while len(buf) < size:
        if stop.is_set():
            return None
        chunk = stream.read(size - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def stream_msg() -> bytes:
    body = _STREAM.pack(WIDTH, HEIGHT, 0, FPS, 0)
    return _HDR.pack(ord("E"), ord("P"), EP_STREAM, 0, len(body)) + body


def video_msg(access_unit: bytes, pts_us: int, key: bool) -> bytes:
    meta = _VIDEO.pack(pts_us & 0xFFFFFFFFFFFFFFFF, 0, 0, 0, 0)
    body = meta + access_unit
    flags = 1 if key else 0
    return _HDR.pack(ord("E"), ord("P"), EP_VIDEO, flags, len(body)) + body


def ping_msg() -> bytes:
    body = struct.pack("<Q", int(time.time() * 1_000_000) & 0xFFFFFFFFFFFFFFFF)
    return _HDR.pack(ord("E"), ord("P"), EP_PING, 0, len(body)) + body


def relay(v1: dict, stop: threading.Event) -> None:
    tap = subprocess.Popen(
        [adb_bin(), "-t", v1["transport"], "exec-out", "sh", "-c",
         "/data/local/tmp/v1_tap - 102 2>/data/local/tmp/v1_tap.err"],
        stdout=subprocess.PIPE,
    )
    sock = socket.create_connection(("127.0.0.1", EP_PORT), timeout=8)
    sock.settimeout(0.2)
    sent = 0
    last_ping = 0.0
    try:
        assert tap.stdout is not None
        sock.sendall(stream_msg())
        log(f"Told the Goggles 3 to expect {WIDTH}x{HEIGHT} H.264.")
        while not stop.is_set():
            hdr = read_exact(tap.stdout, 8, stop)
            if hdr is None:
                err = shell(v1["transport"], "tail -n 5 /data/local/tmp/v1_tap.err 2>/dev/null")
                raise SystemExit(f"The V1 tap stopped.\n{err.strip()}")
            size, seq = struct.unpack("<II", hdr)
            if size == 0 or size > 2_000_000:
                raise SystemExit(f"The V1 tap sent a bad frame (size {size}).")
            au = read_exact(tap.stdout, size, stop)
            if au is None:
                raise SystemExit("The V1 tap closed in the middle of a frame.")
            now = time.time()
            if now - last_ping > 1:
                sock.sendall(ping_msg())
                last_ping = now
            key = seq == 0 or b"\x00\x00\x00\x01\x65" in au[:80]
            sock.sendall(video_msg(au, sent * 33333, key))
            sent += 1
            if sent == 1 or sent % 100 == 0:
                log(f"Sent {sent} frames.")
            try:
                sock.recv(8192)
            except socket.timeout:
                pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
        tap.kill()
        log(f"Stream ended after {sent} frames.")


def write_pid() -> None:
    SUPPORT.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(str(os.getpid()))


def clear_pid() -> None:
    try:
        if PID_FILE.exists() and PID_FILE.read_text().strip() == str(os.getpid()):
            PID_FILE.unlink()
    except OSError:
        pass


def running_pid() -> int | None:
    try:
        pid = int(PID_FILE.read_text().strip())
    except (OSError, ValueError):
        return None
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    return pid


def report_other_usb() -> None:
    from goggles2 import GOGGLES2, INTEGRA, describe_usb

    try:
        rows = describe_usb()
    except Exception as exc:
        log(f"Could not read USB names: {exc}")
        return
    for row in rows:
        if row["kind"] not in (GOGGLES2, INTEGRA):
            continue
        label = row["labels"][0] if row["labels"] else row["kind"]
        name = "Goggles 2" if row["kind"] == GOGGLES2 else "Goggles Integra"
        log(f"{name} on USB ({label}). Nothing is installed on it and no video is sent to it.")


def cmd_status() -> int:
    pid = running_pid()
    log("Relay process: " + (f"running ({pid})" if pid else "stopped"))
    report_other_usb()
    try:
        rows = devices()
    except SystemExit as exc:
        log(str(exc))
        return 1
    if not rows:
        log("No adb devices. Plug the V1 goggles and the Goggles 3 into this Mac.")
        return 0
    from goggles2 import GOGGLES2, INTEGRA, kind_of
    for row in rows:
        log(f"  {row['product'] or row['serial']}  transport {row['transport']}  {row['state']}")
        kind = kind_of(row.get("product"))
        if kind in (GOGGLES2, INTEGRA):
            name = "Goggles 2" if kind == GOGGLES2 else "Goggles Integra"
            log(f"  {name} is in adb. It is not used as a video source or a display.")
    g3 = find_product("e3t_zv902")
    if g3:
        mode = usb_mode(g3["transport"]) or "unknown"
        listen = "listening" if bridge_listening(g3["transport"]) else "not listening"
        log(f"Goggles 3 USB mode: {mode}; receiver {listen}")
    else:
        log("Goggles 3 is not in adb.")
    if not find_product("full_pigeon_wm150_gls"):
        log("V1 goggles are not in adb.")
    return 0


def cmd_start() -> int:
    if running_pid():
        log("Already running. Press Stop first.")
        return 1
    STOP_FILE.unlink(missing_ok=True)
    write_pid()
    stop = threading.Event()

    def on_signal(_signum, _frame):
        stop.set()

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    v1_transport = None
    keeper = threading.Thread(target=keepalive, args=(stop,), daemon=True)
    try:
        log("Plug the V1 goggles and the Goggles 3 into this Mac. Do not plug them into each other.")
        g3 = ensure_g3_adb()
        if usb_mode(g3["transport"]) == "tinkerglass":
            raise SystemExit(
                "These Goggles 3 are in Tinkerglass USB mode. Power them off, then on, and press Start again."
            )
        v1 = ensure_v1()
        v1_transport = v1["transport"]
        deploy_receiver(g3)
        keeper.start()
        forward_port(g3)
        install_tap(v1)
        free_v1_video(v1)
        log("Streaming. The Vista picture should appear in the Goggles 3. The V1 screen stays blank while this runs.")
        relay(v1, stop)
        return 0
    except SystemExit as exc:
        log(str(exc))
        return 1
    except Exception as exc:  # noqa: BLE001 - show it in the window
        log(f"Failed: {exc}")
        return 1
    finally:
        stop.set()
        restore_v1(v1_transport)
        try:
            stop_g3_receiver()
        except Exception as exc:  # noqa: BLE001
            log(f"Goggles 3 cleanup: {exc}")
        clear_pid()
        log("Stopped.")


def cmd_stop() -> int:
    pid = running_pid()
    SUPPORT.mkdir(parents=True, exist_ok=True)
    STOP_FILE.write_text("stop")
    if not pid:
        log("Relay is not running.")
        v1 = find_product("full_pigeon_wm150_gls")
        if v1:
            restore_v1(v1["transport"])
        return 0
    log(f"Stopping {pid}.")
    os.kill(pid, signal.SIGTERM)
    for _ in range(40):
        if not running_pid():
            log("Stopped.")
            return 0
        time.sleep(0.5)
    os.kill(pid, signal.SIGKILL)
    log("Stopped.")
    return 0


def main() -> int:
    SUPPORT.mkdir(parents=True, exist_ok=True)
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "start":
        return cmd_start()
    if cmd == "stop":
        return cmd_stop()
    if cmd == "status":
        return cmd_status()
    log("usage: relay_engine.py start|stop|status")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
