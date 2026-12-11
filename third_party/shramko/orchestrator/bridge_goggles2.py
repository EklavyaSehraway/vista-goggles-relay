"""Goggles 2 / Integra path ("path A" in docs/ARCHITECTURE.md): the PC screen into stock DJI Goggles 2
(zv900) or DJI Goggles Integra (zv901) while they show More > DJI Virtual Flight, through goggles-bridge
(Ammaar-Alam, GPL-3.0). The goggles keep their firmware; nothing is written to them.

Experimental. The launcher reaches this module only with --experimental-bridge (device_profiles.BRIDGE_FLAG).
Without the flag it behaves as 1.3.1: these models are refused and nothing is sent to them.

What this path sends, and nothing else: whole packets of TEMPLATES (heartbeat 00/00, identity 00/ff,
simulator mode 0b/1a, video 0b/53, each with its fixed route, flags and payload). GuardedTransport reads every
outgoing USB write and refuses anything else; on a new open only the identity request goes out (stage 1),
the rest only after the goggles named themselves (stage 2). So no service mode (cmd 0x64), no ADB, no
command scan, no file ever reaches a device on this path. The device is
chosen by its USB bus name / port from PnP data, never "the first DJI device" (two DJI devices share 2ca3:0020).
The PC's driver is never changed here: the DJI driver 5.0.0.7 (libusb0_device, from DJI Assistant 2
Consumer Drones Series) is required and WinUSB is not bound for these models.

Frame guard: a frame of about 65 KB or more can leave the goggles' screen black until they are power-cycled.
goggles-bridge caps the encoder buffer at MAX_FRAME_BYTES (56 000 bytes) and skips larger frames on Windows;
GuardedTransport measures every frame across writes on every OS: a larger frame of which nothing went out is
dropped whole and sending goes on from the next keyframe in the same session; three such drops within 10 s,
no keyframe within 3 s of a drop, or a frame that grows past the limit after part of it was written, stop the
stream. These limits are never raised.

goggles-bridge is a dependency: scripts/fetch_upstreams.ps1 puts it in _upstream/goggles-bridge at the commit
in THIRD_PARTY.md. It is not copied into this tree and its files keep their licence. The installer carries the
files the manifest lists, unmodified, under BUNDLE_DIR (packaging/ShramkoGogglesLink-Setup.spec calls
bundle_datas, which refuses the build on any difference); the frozen program checks them again before import.

No head tracking on this path: Virtual Flight sends no pose to the PC.

The ffmpeg command (train 1.6.1): goggles-bridge builds it; bridge_command() is the one place that edits it (ddagrab
in one -filter_complex graph; NVENC keyframes: three IDRs in the first 0.3 s, a 1 s intra-refresh wave, a safety IDR
every 30 s) and check_settings() checks the edited list. Before the goggles are contacted the encoder is warmed with
that exact command (prewarm_encoder: upstream's check_encoder, one frame); a failure falls back to 60 fps, then to
60 fps at 16 Mbps, and with none passing the run ends before any packet (stage C). Test switches for the live A/B
(not user options): SHRAMKO_BRIDGE_ENC=new|160|new60, SHRAMKO_BRIDGE_F1=off|restart and
SHRAMKO_BRIDGE_PREWARM=on|off. A Goggles 2 (ZV900) gets the picture
only with the window's risk-box consent (contract C1, --goggles2-consent); the Integra (ZV901) never needs it.

Part of Shramko Goggles Link, AGPL-3.0-or-later.
"""
import collections
import errno
import hashlib
import importlib.abc
import importlib.machinery
import importlib.util
import os
import re
import struct
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import _paths
import device_profiles
import duml

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
FLAG = device_profiles.BRIDGE_FLAG
UPSTREAM_ENV = 'SHRAMKO_GOGGLES_BRIDGE'           # another checkout of goggles-bridge (source runs only; D8)
UPSTREAM_DIR = REPO / '_upstream' / 'goggles-bridge'
UPSTREAM_PACKAGE = 'goggles_bridge'
PINNED_COMMIT = 'f15306426c0ba063daec9acf4dfdcf4538f5be69'      # THIRD_PARTY.md: goggles-bridge 0.3.2
MANIFEST_NAME = 'goggles_bridge.sha256'
MANIFEST = HERE / MANIFEST_NAME                   # SHA-256 of every file of goggles_bridge/ at PINNED_COMMIT (D13)
BUNDLE_DIR = 'goggles-bridge'                     # in the frozen bundle: <bundle>/goggles-bridge/goggles_bridge/...
UPSTREAM_GUI = UPSTREAM_PACKAGE + '/app/'         # upstream's window program: bundled as data, never imported here
FETCH_HINT = 'powershell -ExecutionPolicy Bypass -File scripts\\fetch_upstreams.ps1'      # source runs only
BUNDLE_HINT = 'Download the installer again from the project page.'                      # frozen build
DJI_ASSISTANT = 'https://www.dji.com/downloads/softwares/dji-assistant-2-consumer-drones-series'
DRIVER_SERVICE = 'libusb0_device'                 # DJI driver 5.0.0.7 on the control interface MI_04

MAX_FRAME_BYTES = 56_000                          # = goggles_bridge.engine.MAX_FRAME_BYTES; never raised
MAX_VBV_BITS = MAX_FRAME_BYTES * 8
# DUML V1 on the wire: 1023-byte packets, 13 bytes framing + 32 bytes video metadata, 978 encoded bytes each
V1_PACKET, V1_FRAMING, V1_CHUNK = 1023, 45, 978
V1_HEADER = 13
VIDEO_HEADER, VIDEO_LAST = 32, 2                  # video payload: 32-byte header, byte 2 = 1 on a frame's last packet

HEARTBEAT, IDENTITY, SIM_MODE, VIDEO = (0x00, 0x00), (0x00, 0xFF), (0x0B, 0x1A), (0x0B, 0x53)
# Addresses: type in the low 5 bits, index in the high 3. Flags byte: response bit 0x80, ack type in bits 5-6,
# encryption in bits 0-2; control packets go out with ack 2 (0x40), video with 0, never a response or encrypted.
HOST_ADDR = 10 | (1 << 5)                         # the PC, 10/1
GOGGLES_0, GOGGLES_1 = 28, 28 | (1 << 5)          # the goggles, 28/0 and 28/1
FLAGS_CONTROL, FLAGS_VIDEO = 0x40, 0x00
Template = collections.namedtuple('Template', 'cmd receiver flags payload')     # payload None: video, checked by size
# The whole packets this path ever sends (sender 10/1, version 1, both CRCs valid), by name.
TEMPLATES = {
    'heartbeat': Template(HEARTBEAT, GOGGLES_0, FLAGS_CONTROL, bytes.fromhex('000020000000')),
    'identity': Template(IDENTITY, GOGGLES_1, FLAGS_CONTROL, b'\x00'),
    'simulator mode': Template(SIM_MODE, GOGGLES_0, FLAGS_CONTROL, bytes.fromhex('01010000')),
    'video': Template(VIDEO, GOGGLES_1, FLAGS_VIDEO, None),
}
# Stage 1: a new open, the goggles have not named themselves. Stage 2: exact Goggles 2 / Integra identity.
# (A lead amendment N1 would add 'heartbeat' to stage 1 for the probe only: see the lane plan, S7.)
STAGE_TEMPLATES = {1: ('identity',), 2: ('heartbeat', 'identity', 'simulator mode', 'video')}
ALLOWED = {t.cmd: name for name, t in TEMPLATES.items()}       # (cmd_set, cmd_id) -> name, for counting and logs
MODELS = {'ZV900': 'DJI Goggles 2', 'ZV901': 'DJI Goggles Integra'}      # identity codes this path streams to

FPS_CHOICES = (60, 100)                           # only what ran live on Goggles 2 (t4-c r1 m1)
STOP_TEXT = '\nStopped. Nothing more is sent to the goggles.'      # Ctrl+C: what the program did, nothing more
BITRATE_CHOICES = (8, 10, 12, 16, 20, 24, 30, 32, 40)
ENCODERS = {'nvenc': 'nvenc', 'h264_nvenc': 'nvenc', 'amf': 'amf', 'h264_amf': 'amf'}
CAPTURES = ('gfxcapture', 'ddagrab')
# t4-c r2 R2: the bridge path's default capture. goggles-bridge f153064 defaults NVENC to gfxcapture, whose pacing
# filter (select + setpts=N/...) sends no picture while the screen is still; its engine then restarts the capture
# after SILENT_SECONDS = 5 (engine.py, "FFmpeg 9.0 sends no pictures on a still screen"). ddagrab sends at the asked
# rate on a still screen (live: Integra 01.09 on RTX 4070, 3,122 frames in 60 s, no restart; Integra 03.12 on a
# hybrid laptop, 1,246.9 s), and it is the capture that works where gfxcapture + NVENC cannot open the encoder.
DEFAULT_CAPTURE = 'ddagrab'
STILL_SCREEN_TEXT = ('The screen is still: gfxcapture sends no picture then, so the capture restarts about every '
                     '5 s; the goggles keep the last picture.\n  For a steady picture start with --capture=ddagrab '
                     '(the default).')
SECONDS_STOP_TEXT = '\nStopped after %d s (--bridge-seconds). Nothing more is sent to the goggles.'
VALUE_OPTIONS = ('--fps', '--encoder', '--capture', '--bridge-bitrate-mbps', '--bridge-seconds')
PROBE_FLAG = '--bridge-probe'                     # diagnostic (D16): one identity request, print the reply, exit
BRIDGE_FLAGS = (PROBE_FLAG,)                      # bare flags of this path, accepted only with FLAG
# Identity probe (D12): one identity write per attempt, replies read for up to 1.5 s in 500 ms reads; at most
# 3 attempts without a valid reply per run, counted across reconnects and never reset.
PROBE_ATTEMPTS, PROBE_WINDOW_S, PROBE_READ_MS, PROBE_MAX_READS = 3, 1.5, 500, 30
PROBE_SEQ = 0x2700                                # sequence of attempt k is PROBE_SEQ + k
RESPONSE_BIT = 0x80
IDENTITY_TEXT = re.compile(rb'E3T (ZV90[01])(?= |\x00|\Z)')     # D11: byte-exact, case-sensitive, at the start
GOGGLES3_TEXT = re.compile(r'E3T ZV902(?= |\Z)')    # 1.6.7 F3: on Identity.text (it ends at the first NUL)
HINT_AFTER_S, REMIND_EVERY_S = 12.0, 25.0

EXPERIMENTAL_NOTICE = ('Experimental: DJI Goggles 2 / Goggles Integra path (--experimental-bridge). The goggles keep '
                       'their firmware;\n  this program sends them only the Virtual Flight handshake and the picture. '
                       'No head tracking on this path.')
VIRTUAL_FLIGHT_HINT = ('On the goggles, open More > DJI Virtual Flight and leave that screen showing.\n'
                       '  The goggles answer, but outside that screen they do not take the picture. '
                       'This window keeps waiting.')
READY_TEXT = 'READY: the first frame was sent to the goggles (no head tracking on this path).'
READY_STOP = 'Put the goggles on. Leave this window open; close it or press Ctrl+C to stop.'
LOST_TEXT = 'The goggles left USB (cable pulled or switched off). Waiting for them to come back...'
BACK_TEXT = 'The goggles are back on USB.'


class BridgeError(RuntimeError):
    """The bridge path cannot run or had to stop; the message is for the window."""


class ForbiddenPacket(BridgeError):
    """A write held a DUML command this path never sends (device-safety rule 2)."""


class FrameTooLarge(BridgeError):
    """A frame over MAX_FRAME_BYTES could not be dropped whole, or such frames kept coming (hard safety rule 2)."""


class Refused(BridgeError):
    """The run stops, nothing more is sent, and the factory refuses every later open (not retried)."""


class IdentityRefused(Refused):
    """The device named another model, or gave no valid identity reply PROBE_ATTEMPTS times."""


class Goggles3Answered(IdentityRefused):
    """The device answered "E3T ZV902" (1.6.7 F3): not for this path, which ends as for any other model. The launcher
    may hand it over to the Goggles 3 path (hand_over.py), which asks it again; anyone else sees the refusal."""


class DeviceRefused(Refused):
    """More than one DJI device on USB, or the one device is not the launcher's pick (D5): refused before any
    write, checked at every open."""


class ConsentRefused(Refused):
    """Contract C1: the identity says DJI Goggles 2 and the session carries no risk-box consent. Nothing but the
    identity request was sent. `code` lets the window open the risk box."""
    code = 'goggles2_needs_consent'


GOGGLES2_CONSENT_FLAG = '--goggles2-consent'      # the launcher passes it only after the window's risk box
GOGGLES2_CONSENT_CODE = ConsentRefused.code
GOGGLES2_CONSENT_TEXT = ('These are DJI Goggles 2 (experimental): open the Goggles screen and confirm the risk box '
                         'first.')


class BusyClaim(Refused):
    """Another program (most likely DJI Assistant 2) holds interface 4: the run stops with BUSY_TEXT (D17), no
    waiting loop, no attempt counted, nothing written."""


BUSY_TEXT = ("Another program holds the goggles' USB link, most likely DJI Assistant 2. Close DJI Assistant 2, "
             'then start again.\n  Nothing was sent to the goggles.')
LIBUSB_ERROR_BUSY = -6                            # libusb1 code
LIBUSB0_ERROR_BUSY = -errno.EBUSY                 # libusb0 returns -errno (PyUSB: backend_error_code)
ERROR_BUSY = 170                                  # Windows: "The requested resource is in use."
LIBUSB0_CLAIM = 'could not claim interface'      # libusb0's own English prefix, then "win error: <Windows text>"


def windows_message(code):
    """The text Windows gives for `code` in the language of this Windows (FormatMessage); '' elsewhere."""
    try:
        import ctypes
        return ctypes.FormatError(code).strip().rstrip('.').strip()
    except Exception:  # noqa: BLE001 - no Windows, no text
        return ''


def ansi_encoding():
    """The code page libusb0 writes its messages in (the ANSI code page of this Windows)."""
    return 'mbcs' if os.name == 'nt' else 'latin-1'


def error_texts(exc):
    """str(exc) and every text argument; bytes (libusb0's message through PyUSB) decoded from the ANSI code page."""
    texts = [str(exc)]
    for a in getattr(exc, 'args', ()):
        if isinstance(a, (bytes, bytearray)):
            texts.append(bytes(a).decode(ansi_encoding(), errors='replace'))
        elif isinstance(a, str):
            texts.append(a)
    return [t.lower() for t in texts]


def is_busy_claim(exc):
    """True when `exc` (or an exception it was raised from) is a busy claim of the USB interface. By code first:
    errno EBUSY, the libusb1 / libusb0 busy codes, Windows ERROR_BUSY (winerror 170), or libusb0's claim message
    carrying the Windows text of ERROR_BUSY in this Windows' own language (FormatMessage, so a French or German
    Windows matches too). English words ("busy", "in use") only as the last fallback. libusb0 itself maps
    ERROR_BUSY to a general code (not checked against its source here), so its text is the code it gives."""
    busy_text = windows_message(ERROR_BUSY).lower()
    seen = 0
    while exc is not None and seen < 8:
        if (getattr(exc, 'errno', None) == errno.EBUSY or getattr(exc, 'winerror', None) == ERROR_BUSY
                or getattr(exc, 'backend_error_code', None) in (LIBUSB_ERROR_BUSY, LIBUSB0_ERROR_BUSY)):
            return True
        texts = error_texts(exc)
        if busy_text and any(LIBUSB0_CLAIM in t and busy_text in t for t in texts):
            return True
        if any('busy' in t or 'in use' in t for t in texts):
            return True
        exc, seen = exc.__cause__ or exc.__context__, seen + 1
    return False


# ---------------------------------------------------------------------------------------------
# The guard: what may go out, and how large a frame may be
# ---------------------------------------------------------------------------------------------

Packet = collections.namedtuple('Packet', 'sender receiver seq flags cmd payload')


def parse_packets(data):
    """Every DUML V1 packet of one USB write, in order, as Packet.

    Checks the 0x55 start, the 10-bit length, version 1, the header CRC-8 and the packet CRC-16; anything
    else raises ForbiddenPacket, so bytes that are not whole, valid V1 packets never go out either."""
    data = bytes(data)
    k, out = 0, []
    while k < len(data):
        if len(data) - k < V1_HEADER or data[k] != 0x55:
            raise ForbiddenPacket('not a DUML V1 packet at byte %d of the write' % k)
        word = struct.unpack_from('<H', data, k + 1)[0]
        size, version = word & 0x3FF, word >> 10
        if size < V1_HEADER or k + size > len(data):
            raise ForbiddenPacket('bad DUML V1 length at byte %d of the write' % k)
        if version != 1:
            raise ForbiddenPacket('DUML version %d at byte %d of the write: this path sends only V1' % (version, k))
        pkt = data[k:k + size]
        if duml.crc8(pkt[:3]) != pkt[3] or duml.crc16(pkt[:-2]) != struct.unpack_from('<H', pkt, size - 2)[0]:
            raise ForbiddenPacket('bad DUML V1 checksum at byte %d of the write' % k)
        out.append(Packet(pkt[4], pkt[5], struct.unpack_from('<H', pkt, 6)[0], pkt[8], (pkt[9], pkt[10]),
                          pkt[11:-2]))
        k += size
    return out


def packets_in(data):
    """(cmd_set, cmd_id) of every DUML V1 packet in one USB write, in order (see parse_packets)."""
    return [p.cmd for p in parse_packets(data)]


def template_of(pkt):
    """The name of the TEMPLATES entry this packet matches as a whole, or None."""
    for name, t in TEMPLATES.items():
        if (pkt.sender, pkt.receiver, pkt.flags, pkt.cmd) != (HOST_ADDR, t.receiver, t.flags, t.cmd):
            continue
        if t.payload is not None:
            return name if pkt.payload == t.payload else None
        size = len(pkt.payload) - VIDEO_HEADER                 # video: 32-byte header + 1 to 978 encoded bytes
        return name if 1 <= size <= V1_CHUNK else None
    return None


def build_packet(name, seq):
    """The bytes of a control template (heartbeat, identity, simulator mode) with sequence `seq`."""
    t = TEMPLATES[name]
    if t.payload is None:
        raise ValueError('%s has no fixed payload' % name)
    body = bytes([HOST_ADDR, t.receiver, seq & 0xFF, (seq >> 8) & 0xFF, t.flags, t.cmd[0], t.cmd[1]]) + t.payload
    return duml.frame(body)


def packet_spans(data):
    """(start, end) of every DUML V1 packet of a write already checked by check_outgoing, in order."""
    data = bytes(data)
    k, spans = 0, []
    while k < len(data):
        size = struct.unpack_from('<H', data, k + 1)[0] & 0x3FF
        spans.append((k, k + size))
        k += size
    return spans


def starts_keyframe(payload):
    """True when the first video packet of a frame carries an SPS (7) or IDR slice (5): a picture the
    decoder can start from. The NAL headers follow Annex-B start codes in the encoded bytes."""
    body = bytes(payload[VIDEO_HEADER:])
    k = body.find(b'\0\0\1')
    while k != -1 and k + 3 < len(body):
        if body[k + 3] & 0x1F in (5, 7):
            return True
        k = body.find(b'\0\0\1', k + 3)
    return False


def check_outgoing(data, stage=1):
    """The packets of one write; ForbiddenPacket unless every packet is a whole template of `stage`
    (STAGE_TEMPLATES) and video is not mixed with control packets in the same write."""
    if stage not in STAGE_TEMPLATES:
        raise ForbiddenPacket('unknown guard stage %r' % (stage,))
    allowed = STAGE_TEMPLATES[stage]
    pkts = parse_packets(data)
    for p in pkts:
        name = template_of(p)
        if name is None:
            raise ForbiddenPacket('refused to send DUML %02x/%02x from %02x to %02x, flags %02x, %d payload bytes: '
                                  'not one of the packets this path sends (%s)'
                                  % (p.cmd[0], p.cmd[1], p.sender, p.receiver, p.flags, len(p.payload),
                                     ', '.join(TEMPLATES)))
        if name not in allowed:
            raise ForbiddenPacket('refused to send %s (DUML %02x/%02x) in guard stage %d: before the goggles named '
                                  'themselves only %s goes out' % (name, p.cmd[0], p.cmd[1], stage, ', '.join(allowed)))
    kinds = {p.cmd == VIDEO for p in pkts}
    if len(kinds) > 1:
        raise ForbiddenPacket('refused a write that mixes video with control packets')
    return pkts


def wire_limit(frame_bytes=MAX_FRAME_BYTES):
    """Bytes one video frame of `frame_bytes` takes on the wire once packetized (978 encoded bytes a packet)."""
    full, rest = divmod(frame_bytes, V1_CHUNK)
    return full * V1_PACKET + (rest + V1_FRAMING if rest else 0)


class GuardedTransport:
    """The upstream USB transport behind the whole-packet guard and the frame guard.

    Stage 1 (every new transport): only the identity template goes out. open_stage2() is called by the
    wrapper's identity probe after an exact Goggles 2 / Integra reply on this open; then the four templates
    of STAGE_TEMPLATES[2] go out. A reconnect builds a new transport, so it starts in stage 1 again.

    write(): every packet must be a whole template of the current stage; a write never mixes video with
    control packets. The frame guard adds the encoded bytes of the video packets across writes until the
    packet with the last-fragment flag. A frame over MAX_FRAME_BYTES of which nothing has gone out yet is
    dropped whole (its packets are not written; the 'frame_dropped' event reports it), and the frames after it
    are dropped until one that starts with a keyframe (later frames reference the dropped one); the session
    is kept (live, Goggles 2 rejected simulator mode with d6 after a reconnect). DROP_LIMIT drops within
    DROP_WINDOW_S, or a frame that grows past the limit after part of it was written (bytes that went out
    cannot be taken back), raise FrameTooLarge, and every later write is refused.
    The wait for that keyframe is bounded: a frame that starts RESYNC_LIMIT_S or more after the drop while no
    keyframe has gone out stops the stream exactly as the first oversize frame did before resync existed (same
    message, same 'frame_guard' event), so the picture never stays frozen with the session open.
    On Windows goggles-bridge skips such frames before they get here; on other systems this is the only guard."""

    DROP_LIMIT, DROP_WINDOW_S = 3, 10.0
    # Keyframes come every 1 s on this path (goggles-bridge's AVFoundation settings and the libx264 candidates
    # in docs/research/goggles2: 6 keyframes in a 6 s clip), so a healthy stream offers one within about 1 s;
    # 3 s is three GOPs, fps-independent (60 and 100 fps), and well inside DROP_WINDOW_S.
    RESYNC_LIMIT_S = 3.0

    def __init__(self, inner, on_event=None, limit=MAX_FRAME_BYTES, stage=1, clock=time.monotonic, on_frame=None):
        if stage not in STAGE_TEMPLATES:
            raise ValueError('unknown guard stage %r' % (stage,))
        self.inner = inner
        self.on_event = on_event or (lambda event, **fields: None)
        self.on_frame = on_frame          # stage C log: on_frame(frame_bytes, keyframe, sent) once a frame is complete
        self.frame_key = False            # the frame in progress started with a keyframe
        self.limit = limit
        self.stage = stage
        self.frame_bytes = 0              # encoded bytes of the video frame in progress
        self.frame_written = False        # part of the frame in progress already went out in an earlier write
        self.frame_dropping = False       # the frame in progress is being dropped
        self.resync = False               # drop frames until one starts with a keyframe
        self.resync_since = None          # clock time of the drop that started the resync
        self.resync_frame = (0, 0)        # (wire bytes, frame bytes) of that dropped frame, for the stop event
        self.drops = []                   # clock times of dropped oversize frames
        self.clock = clock
        self.stopped = None               # the FrameTooLarge message once the guard stopped the stream
        self.sent = {}                    # (cmd_set, cmd_id) -> packets written

    def open_stage2(self):
        """The goggles named themselves as Goggles 2 / Integra on this open: heartbeat, simulator mode and
        video may go out from now on. Only the identity probe calls this."""
        self.stage = 2

    def write(self, data):
        data = bytes(data)
        if self.stopped:
            raise FrameTooLarge(self.stopped)
        pkts = check_outgoing(data, self.stage)
        if not pkts or pkts[0].cmd != VIDEO:              # control write (never mixed with video)
            self.inner.write(data)
            for p in pkts:
                self.sent[p.cmd] = self.sent.get(p.cmd, 0) + 1
            return
        spans = packet_spans(data)
        keep = []                                         # indexes of the packets that go out
        frame, written, dropping = self.frame_bytes, self.frame_written, self.frame_dropping
        start = len(keep)                                 # first kept packet of the frame in progress
        done = []                                         # (frame bytes, keyframe, sent) of frames completed here
        for i, p in enumerate(pkts):
            if frame == 0 and not dropping:               # a new frame starts with this packet
                start = len(keep)
                written = False
                self.frame_key = starts_keyframe(p.payload)
                if self.resync:
                    self._resync_bound()
                    if not starts_keyframe(p.payload):
                        dropping = True
            frame += len(p.payload) - VIDEO_HEADER
            if not dropping and frame > self.limit:
                if written:
                    self._stop(len(data), frame, 'A frame grew past %d bytes after part of it was written'
                               % self.limit)
                del keep[start:]                          # nothing of this frame goes out
                dropping, self.resync = True, True
                self._dropped(len(data), frame)
            if not dropping:
                keep.append(i)
            if p.payload[VIDEO_LAST] == 1:
                if not dropping and self.resync:
                    self.resync = False                  # this frame started with a keyframe and was sent whole
                    self.resync_since = None
                done.append((frame, self.frame_key, not dropping))
                frame, written, dropping = 0, False, False
        if keep:
            self.inner.write(b''.join(data[spans[i][0]:spans[i][1]] for i in keep))
            for i in keep:
                self.sent[pkts[i].cmd] = self.sent.get(pkts[i].cmd, 0) + 1
        self.frame_bytes, self.frame_dropping = frame, dropping
        self.frame_written = bool(frame) and not dropping and (written or bool(keep[start:]))
        if self.on_frame is not None:
            for frame_bytes, key, sent in done:
                try:
                    self.on_frame(frame_bytes, key, sent)
                except Exception:  # noqa: BLE001 - a log hook never stops the stream
                    pass

    def _resync_bound(self):
        """A frame starts while resyncing: stop if no keyframe went out within RESYNC_LIMIT_S of the drop, with
        the message and event of the stop at the first oversize frame (main before resync)."""
        if self.resync_since is None or self.clock() - self.resync_since < self.RESYNC_LIMIT_S:
            return
        wire_bytes, frame_bytes = self.resync_frame
        self.stopped = ('A frame larger than the goggles accept (over %d bytes) reached the guard; it was '
                        'not sent. The stream stopped; lower the bitrate (--bridge-bitrate-mbps=16)' % self.limit)
        self.on_event('frame_guard', wire_bytes=wire_bytes, frame_bytes=frame_bytes, limit=self.limit, dropped=1)
        raise FrameTooLarge(self.stopped)

    def _dropped(self, wire_bytes, frame_bytes):
        now = self.clock()
        if self.resync_since is None:
            self.resync_since, self.resync_frame = now, (wire_bytes, frame_bytes)
        self.drops = [t for t in self.drops if now - t < self.DROP_WINDOW_S] + [now]
        self.on_event('frame_dropped', wire_bytes=wire_bytes, frame_bytes=frame_bytes, limit=self.limit,
                      dropped=len(self.drops))
        if len(self.drops) >= self.DROP_LIMIT:
            self._stop(wire_bytes, frame_bytes, '%d frames over %d bytes within %d s'
                       % (len(self.drops), self.limit, self.DROP_WINDOW_S))

    def _stop(self, wire_bytes, frame_bytes, why):
        self.stopped = ('%s; they were not sent. The stream stopped; lower the bitrate (--bridge-bitrate-mbps=16)'
                        % why)
        self.on_event('frame_guard', wire_bytes=wire_bytes, frame_bytes=frame_bytes, limit=self.limit,
                      dropped=max(1, len(self.drops)))
        raise FrameTooLarge(self.stopped)

    def read(self, timeout_ms=100):
        return self.inner.read(timeout_ms)

    def close(self):
        close = getattr(self.inner, 'close', None)
        if close is not None:
            close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        exit_ = getattr(self.inner, '__exit__', None)
        if exit_ is not None:
            return exit_(*exc)
        self.close()
        return False


# ---------------------------------------------------------------------------------------------
# The identity probe: stage 1 of every open (D3, D11, D12)
# ---------------------------------------------------------------------------------------------

Identity = collections.namedtuple('Identity', 'code text')      # code 'ZV900' / 'ZV901', or None: another model


def incoming_packets(data):
    """Every CRC-valid DUML V1 packet found in bytes read from the device, as Packet; anything else is skipped."""
    data = bytes(data)
    k, out = 0, []
    while k <= len(data) - V1_HEADER:
        if data[k] != 0x55:
            k += 1
            continue
        word = struct.unpack_from('<H', data, k + 1)[0]
        size, version = word & 0x3FF, word >> 10
        pkt = data[k:k + size]
        if (version != 1 or size < V1_HEADER or len(pkt) < size or duml.crc8(pkt[:3]) != pkt[3]
                or duml.crc16(pkt[:-2]) != struct.unpack_from('<H', pkt, size - 2)[0]):
            k += 1
            continue
        out.append(Packet(pkt[4], pkt[5], struct.unpack_from('<H', pkt, 6)[0], pkt[8], (pkt[9], pkt[10]),
                          pkt[11:-2]))
        k += size
    return out


def reply_text(body):
    """The identity text of a reply body (after the status byte) for the window: up to the first NUL, printable."""
    raw = bytes(body).split(b'\x00', 1)[0][:80]
    return ''.join(chr(c) if 32 <= c < 127 else '?' for c in raw)


def match_identity(reply, seq):
    """Identity of the goggles' reply to our identity request `seq` found in `reply` (bytes read), or None.

    A reply counts only as a CRC-valid V1 packet with the response bit, command 00/ff, sender 28/1, receiver
    10/1, sequence `seq` and status 00. Its code is 'ZV900' or 'ZV901' only when the text starts byte-exact
    and case-sensitive with 'E3T ZV900' / 'E3T ZV901' followed by a space, NUL or the end (D11); any other
    text gives code None (another model: the caller stops)."""
    for p in incoming_packets(reply):
        if (p.cmd != IDENTITY or not p.flags & RESPONSE_BIT or p.sender != GOGGLES_1 or p.receiver != HOST_ADDR
                or p.seq != seq & 0xFFFF or not p.payload or p.payload[0] != 0):
            continue
        body = p.payload[1:]
        m = IDENTITY_TEXT.match(body)
        return Identity(m.group(1).decode('ascii') if m else None, reply_text(body))
    return None


def probe_identity(inner, seq, *, clock=time.monotonic):
    """Stage 1 of one open: write the identity template with sequence `seq` once through `inner` (the stage-1
    GuardedTransport), then read for up to PROBE_WINDOW_S in PROBE_READ_MS reads. Returns the Identity of the
    reply (see match_identity) or None when no valid reply came. Writes exactly one packet; never opens stage 2."""
    inner.write(build_packet('identity', seq))
    buf, deadline = b'', clock() + PROBE_WINDOW_S
    for _ in range(PROBE_MAX_READS):
        buf = (buf + bytes(inner.read(PROBE_READ_MS) or b''))[-8192:]
        found = match_identity(buf, seq)
        if found is not None or clock() >= deadline:
            return found
    return None


def ask_model_first(dev, pnp, open_inner, dll, log_only, *, clock=time.monotonic):
    """1.6.7 F3: one identity request before the encoder test, so that the run knows which goggles it has even on a PC
    whose video card cannot encode for this path. The same request in the same form as at every later open
    (transport_factory): the one-device rule first, then open, the stage-1 guard, probe_identity, close.

    ZV900, ZV901, silence, no device or a failed open: the run goes on as it always did, with all of the engine's
    PROBE_ATTEMPTS (review of F3: goggles still starting up at this request keep their three tries after the encoder
    test). Refused when there is another DJI device or a busy claim; IdentityRefused for any other model
    (Goggles3Answered for ZV902)."""
    if check_one_device(pnp, dev.get('bus_name') or '', dev.get('port') or '') is False:
        return                            # gone from USB: the engine waits for it, as before
    try:
        inner = open_inner(dll)
    except BridgeError:
        raise
    except Exception as e:                # before any write: the engine tries again
        log_only('bridge path: identity request before the encoder test: not opened (%s)' % e)
        return
    guarded = GuardedTransport(inner)
    try:
        found = probe_identity(guarded, PROBE_SEQ, clock=clock)
    except BridgeError:
        raise
    except Exception as e:
        log_only('bridge path: identity request before the encoder test failed (%s)' % e)
        return
    finally:
        try:
            guarded.close()
        except Exception as e:  # noqa: BLE001 - e.g. unplugged right now: the engine's own open finds that out
            log_only('bridge path: identity request before the encoder test: the link did not close (%s)' % e)
    if found is None:
        log_only('bridge path: identity request before the encoder test: no valid reply')
        return
    log_only('bridge path: identity before the encoder test: "%s"' % found.text)
    if found.code not in MODELS:
        raise (Goggles3Answered if is_goggles3(found) else IdentityRefused)(refused_text(found))


def is_goggles3(identity):
    """True for an answer that starts exactly with "E3T ZV902" and names no other model."""
    return bool(GOGGLES3_TEXT.match(identity.text)) and device_profiles.code_of(identity.text) == 'zv902'


def refused_text(identity):
    return ('The device answered the identity request as "%s", not as DJI Goggles 2 (E3T ZV900) or Goggles '
            'Integra (E3T ZV901).\n  This path does not stream to it. Only the identity request was sent to it.' % identity.text)


def no_reply_text(attempts):
    return ('The goggles did not answer the identity request (%d tries). Only the identity request was sent to them.\n'
            '  Switch them off and on, plug the cable in again and start again.' % attempts)


# ---------------------------------------------------------------------------------------------
# goggles-bridge, the dependency
# ---------------------------------------------------------------------------------------------

def upstream_root():
    """The goggles-bridge checkout: UPSTREAM_ENV in a source run, else UPSTREAM_DIR. A frozen build ignores the
    environment (D8) and uses the copy in its bundle (BUNDLE_DIR)."""
    if _paths.frozen():
        return Path(_paths.resource_path(BUNDLE_DIR))
    return Path(os.environ.get(UPSTREAM_ENV) or UPSTREAM_DIR)


def manifest_path():
    """The manifest the loader checks against: MANIFEST in a source run, the copy in the bundle when frozen."""
    if _paths.frozen():
        return Path(_paths.resource_path(BUNDLE_DIR + '/' + MANIFEST_NAME))
    return MANIFEST


def _hint():
    return BUNDLE_HINT if _paths.frozen() else 'Fetch it again: ' + FETCH_HINT


def read_manifest(path=None):
    """{'goggles_bridge/<file>': sha256 hex} from a sha256sum-style manifest ('#' lines are comments)."""
    out = {}
    for line in Path(path or manifest_path()).read_text(encoding='ascii').splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            digest, name = line.split(None, 1)
            out[name.strip().lstrip('*')] = digest.lower()
    return out


def verified_sources(root, manifest=None):
    """Bytes of every file under root/goggles_bridge, checked against the manifest before anything is imported.

    CRLF is read as LF (a Windows checkout); `__pycache__` folders are skipped (the loader never reads bytecode).
    BridgeError when a file is changed, missing or extra. Returns {'goggles_bridge/<file>': bytes}."""
    expected = read_manifest(manifest)
    pkg = Path(root) / UPSTREAM_PACKAGE
    found = {}
    for p in sorted(pkg.rglob('*')):
        if '__pycache__' in p.relative_to(pkg).parts or p.is_dir():
            continue
        found[p.relative_to(root).as_posix()] = p.read_bytes().replace(b'\r\n', b'\n')
    changed = sorted(n for n in expected if n in found and hashlib.sha256(found[n]).hexdigest() != expected[n])
    missing = sorted(set(expected) - set(found))
    extra = sorted(set(found) - set(expected))
    if changed or missing or extra:
        what = ['%s: %s' % (k, ', '.join(v[:3]) + (' ...' if len(v) > 3 else ''))
                for k, v in (('changed', changed), ('missing', missing), ('extra', extra)) if v]
        raise BridgeError('goggles-bridge at %s is not the pinned commit %s (%s). Nothing was imported or sent.\n'
                          '  %s' % (root, PINNED_COMMIT[:7], '; '.join(what), _hint()))
    return found


def upstream_imports(sources):
    """Absolute module names the checked goggles-bridge files import (read with ast, nothing run). PyInstaller
    does not look inside data files, so the build lists them as hidden imports. `from m import n` gives m and
    m.n (n may be a submodule); relative imports and goggles_bridge itself are left out. Files of upstream's
    own window program (UPSTREAM_GUI: pywebview, winreg, update download) are left out too: this program never
    imports them, and a GUI package found in the build Python would enter every run of the installer with its
    PyInstaller hooks, also a run without --experimental-bridge (review r22 M1)."""
    import ast
    names = set()
    for name, data in sources.items():
        if not name.endswith('.py') or name.startswith(UPSTREAM_GUI):
            continue
        for node in ast.walk(ast.parse(data, name)):
            if isinstance(node, ast.Import):
                names.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                names.add(node.module)
                names.update(node.module + '.' + a.name for a in node.names if a.name != '*')
    return sorted(n for n in names if n.split('.')[0] != UPSTREAM_PACKAGE)


def bundle_datas(root=None, manifest=None):
    """For the installer build (packaging/ShramkoGogglesLink-Setup.spec): the PyInstaller `datas` entries of
    goggles-bridge and the modules it imports. Every file is checked with verified_sources first (the same check
    the frozen loader does), so a changed, missing or extra file stops the build with BridgeError. Only the files
    the manifest lists go in, plus the manifest itself, all under BUNDLE_DIR. Reads files only."""
    root = Path(root or upstream_root())
    manifest = Path(manifest or manifest_path())
    if not (root / UPSTREAM_PACKAGE / 'engine.py').is_file():
        raise BridgeError('goggles-bridge is not fetched (%s).\n  Run: %s' % (root, FETCH_HINT))
    sources = verified_sources(root, manifest)
    datas = [(str(root / name), str(Path(BUNDLE_DIR, name).parent)) for name in sorted(read_manifest(manifest))]
    datas.append((str(manifest), BUNDLE_DIR))
    return datas, upstream_imports(sources)


def bundle_line():
    """--selfcheck of the frozen program: one line, whether the bundled goggles-bridge matches its manifest.
    None in a source run (the per-device line there names the fetched checkout). Reads files only."""
    if not _paths.frozen():
        return None
    try:
        n = len(verified_sources(upstream_root(), manifest_path()))
    except (BridgeError, OSError, ValueError) as e:
        return 'FAIL  goggles-bridge in this build does not match its manifest: %s' % str(e).splitlines()[0]
    return 'PASS  goggles-bridge in this build: %d files match the manifest of %s' % (n, PINNED_COMMIT[:7])


class _VerifiedLoader(importlib.abc.Loader):
    """Runs the checked bytes, never the file read again and never bytecode."""

    def __init__(self, path, source):
        self.path, self.source = path, source

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        exec(compile(self.source, self.path, 'exec', dont_inherit=True), module.__dict__)


class _VerifiedFinder(importlib.abc.MetaPathFinder):
    """Finds goggles_bridge and its submodules among the checked sources only; nothing goes on sys.path."""

    def __init__(self, root, sources):
        self.root, self.sources = Path(root), sources

    def find_spec(self, name, path=None, target=None):
        if name != UPSTREAM_PACKAGE and not name.startswith(UPSTREAM_PACKAGE + '.'):
            return None
        rel = name.replace('.', '/')
        for key, is_pkg in ((rel + '/__init__.py', True), (rel + '.py', False)):
            if key in self.sources:
                origin = str(self.root / key)
                spec = importlib.machinery.ModuleSpec(name, _VerifiedLoader(origin, self.sources[key]),
                                                      origin=origin, is_package=is_pkg)
                spec.has_location = True        # __file__ = origin; __path__ stays [] so no other finder looks
                return spec
        raise ModuleNotFoundError('%s is not in the checked goggles-bridge files' % name, name=name)


def _inside(path, root):
    if not path:
        return False
    try:
        return Path(path).resolve().is_relative_to(Path(root).resolve())
    except (OSError, TypeError, ValueError):
        return True


def load_pyusb(root):
    """PyUSB (usb.core, usb.util, usb.backend.libusb0) from the Python install, never from the upstream folder."""
    if 'usb' not in sys.modules:
        try:
            spec = importlib.util.find_spec('usb')
        except (ImportError, ValueError):
            spec = None
        if spec is None:
            raise BridgeError('PyUSB is missing: python -m pip install pyusb. Nothing was sent.')
        if _inside(spec.origin or '', root) or any(_inside(p, root) for p in spec.submodule_search_locations or ()):
            raise BridgeError('A "usb" package inside %s would replace PyUSB; refused before import.' % root)
    import usb.backend.libusb0
    import usb.core
    import usb.util  # noqa: F401 - imported first, before goggles-bridge (D13)
    if _inside(getattr(usb, '__file__', None) or '', root):
        raise BridgeError('PyUSB was loaded from inside %s (%s); refused.' % (root, usb.__file__))
    return usb


def load_upstream(root=None, *, manifest=None):
    """Import goggles-bridge from its fetched checkout (frozen: from the bundle), every file checked against the
    manifest first (D13). No folder is put on sys.path: the package is served by a meta path finder from the
    checked bytes. BridgeError when it is not there, differs from the pin, PyUSB is missing or shadowed, or its
    frame limit differs; nothing is imported or sent then."""
    root = Path(root or upstream_root())
    manifest = manifest or manifest_path()
    if not (root / UPSTREAM_PACKAGE / 'engine.py').is_file():
        if _paths.frozen():
            raise BridgeError('goggles-bridge is missing from this build (%s). Nothing was imported or sent.\n'
                              '  %s' % (root, BUNDLE_HINT))
        raise BridgeError('goggles-bridge is not fetched (%s).\n  Run: %s' % (root, FETCH_HINT))
    sources = verified_sources(root, manifest)
    load_pyusb(root)
    for name in [n for n in sys.modules if n == UPSTREAM_PACKAGE or n.startswith(UPSTREAM_PACKAGE + '.')]:
        del sys.modules[name]
    sys.meta_path[:] = [f for f in sys.meta_path if not isinstance(f, _VerifiedFinder)]
    sys.meta_path.insert(0, _VerifiedFinder(root, sources))
    import goggles_bridge.engine as engine
    import goggles_bridge.session as session
    import goggles_bridge.usb_transport as usb
    if engine.MAX_FRAME_BYTES != MAX_FRAME_BYTES:
        raise BridgeError('goggles-bridge at %s limits frames at %d bytes; this program expects %d. %s'
                          % (root, engine.MAX_FRAME_BYTES, MAX_FRAME_BYTES, _hint()))
    return types.SimpleNamespace(engine=engine, session=session, usb=usb, root=root)


def upstream_commit(root=None):
    """The checked-out goggles-bridge commit (short), from its .git, or '' when unknown or frozen. Reads files
    only."""
    if _paths.frozen():
        return ''
    root = Path(root or upstream_root())
    try:
        head = (root / '.git' / 'HEAD').read_text(encoding='ascii').strip()
        if head.startswith('ref: '):
            head = (root / '.git' / head[5:]).read_text(encoding='ascii').strip()
        return head[:7]
    except OSError:
        return ''


def find_ffmpeg():
    """FFmpeg for this path. Frozen: the ffmpeg.exe in the bundle (it has h264_nvenc and ddagrab). Else, and when
    the bundle has none: SHRAMKO_FFMPEG, GOGGLES_FFMPEG, the absolute folders of PATH in order, or winget's
    links folder; else None. No shutil.which: on Windows it looks in the current folder first (m5), and a
    relative PATH entry ('.', '') is skipped for the same reason."""
    bundled = _paths.bundled_exe('ffmpeg.exe')
    if bundled and Path(bundled).is_file():
        return str(Path(bundled))
    for env in ('SHRAMKO_FFMPEG', 'GOGGLES_FFMPEG'):
        p = os.environ.get(env, '')
        if p and Path(p).is_file():
            return str(Path(p))
    folders = os.environ.get('PATH', '').split(os.pathsep)
    folders.append(str(Path(os.environ.get('LOCALAPPDATA', ''), 'Microsoft', 'WinGet', 'Links')))
    name = 'ffmpeg.exe' if os.name == 'nt' else 'ffmpeg'
    for folder in folders:
        folder = folder.strip().strip('"')
        if not folder or not os.path.isabs(folder):
            continue
        p = Path(folder) / name
        if p.is_file():
            return str(p)
    return None


def parse_options(argv):
    """Stream options from the launcher's argv (--name=value), checked here so a typo never starts a run."""
    opts = dict(fps=None, bitrate_mbps=None, seconds=0, capture=None, encoder=None, once='--once' in argv,
                probe=PROBE_FLAG in argv)
    for a in argv:
        if '=' not in a or not a.startswith(VALUE_OPTIONS):
            continue
        name, value = a.split('=', 1)
        if name == '--fps':
            if not value.isdigit() or int(value) not in FPS_CHOICES:
                raise BridgeError('--fps on this path: %s' % ', '.join(map(str, FPS_CHOICES)))
            opts['fps'] = int(value)
        elif name == '--bridge-bitrate-mbps':
            if not value.isdigit() or int(value) not in BITRATE_CHOICES:
                raise BridgeError('--bridge-bitrate-mbps: %s' % ', '.join(map(str, BITRATE_CHOICES)))
            opts['bitrate_mbps'] = int(value)
        elif name == '--bridge-seconds':
            if not value.isdigit() or not 0 <= int(value) <= 3600:
                raise BridgeError('--bridge-seconds: 0 (no limit) to 3600')
            opts['seconds'] = int(value)
        elif name == '--encoder':
            if value.lower() not in ENCODERS:
                raise BridgeError('--encoder on this path: nvenc (NVIDIA) or amf (AMD); the processor and Intel '
                                  'encoders of the Goggles 3 path are not available here')
            opts['encoder'] = ENCODERS[value.lower()]
        elif name == '--capture':
            if value.lower() not in CAPTURES:
                raise BridgeError('--capture on this path: %s' % ' or '.join(CAPTURES))
            opts['capture'] = value.lower()
    return opts


def make_settings(up, opts, dll, ffmpeg):
    kw = {k: v for k, v in opts.items() if k in ('fps', 'bitrate_mbps', 'capture', 'encoder') and v is not None}
    kw.setdefault('capture', DEFAULT_CAPTURE)     # R2: not upstream's gfxcapture (restarts on a still screen)
    try:
        return up.engine.BridgeSettings(Path(dll), Path(ffmpeg), **kw)
    except ValueError as e:
        raise BridgeError(str(e)) from None


# ---------------------------------------------------------------------------------------------
# The ffmpeg command and the test switches of train 1.6.1 (lane u161-f1 stage B; evidence: review-27/f1/stage-a.md
# sections 2-4, review-27/perf/stage-a.md fix 1)
# ---------------------------------------------------------------------------------------------
ENC_ENV = 'SHRAMKO_BRIDGE_ENC'                    # test switch for the owner's live A/B, not a user option
ENC_MODES = ('new', '160', 'new60')               # new (default) | 160: the 1.6.0 command unchanged | new60: new at 60 fps
F1_ENV = 'SHRAMKO_BRIDGE_F1'                      # test switch: off (default) | restart (stage C removed settle)
F1_MODES = ('restart',)
F1_RESTART_S = 3.0                                # restart: the first streaming session ends once after this
F1_RESTART_TEXT = 'Test switch %s=restart: the first session restarts once' % F1_ENV
KEYFRAME_START_IDRS = 3                           # IDRs in the first 0.3 s of every encoder start (every fps/10 frames)
KEYFRAME_SAFETY_S = 30                            # then one IDR every 30 s; the intra-refresh wave (-g) is 1 s
BRIDGE_VBV_BITS = {60: 384_000, 100: 400_000}     # NVENC buffer measured under the cap (largest 52.5 / 44.3 KB)


def enc_mode(environ=None):
    value = ((os.environ if environ is None else environ).get(ENC_ENV) or 'new').strip().lower()
    if value not in ENC_MODES:
        raise BridgeError('%s (test switch): %s' % (ENC_ENV, ', '.join(ENC_MODES)))
    return value


def f1_modes(environ=None):
    value = ((os.environ if environ is None else environ).get(F1_ENV) or 'off').strip().lower()
    if value == 'off':
        return frozenset()
    modes = frozenset(p.strip() for p in value.replace('+', ',').split(','))
    if not modes <= set(F1_MODES):
        raise BridgeError('%s (test switch): off or restart' % F1_ENV)
    return modes


# ---------------------------------------------------------------------------------------------
# Stage C: warm the encoder with the session's exact command before the goggles are contacted (owner 05.12: find
# the cause, no crutches; cause analysis review-27/f1/stage-a.md "По журналам Андрея (lead 28)": the first FFmpeg of
# a window process started cold AFTER the goggles had acked simulator mode). RULE: the goggles get simulator mode
# only after an encode on this PC has succeeded with the exact settings of the session.
# ---------------------------------------------------------------------------------------------
PREWARM_ENV = 'SHRAMKO_BRIDGE_PREWARM'            # test switch for the owner's live A/B: on (default) | off
PREWARM_TIMEOUT_S = 20                            # one test encode (upstream's own check: 30 s); duration logged
PREWARM_FALLBACK_FPS = 60                         # P-20 (Goggles 2, GTX 970): the person's run worked with
PREWARM_FALLBACK_MBPS = 16                        # --fps=60 --bridge-bitrate-mbps=16
PREWARM_TAIL_LINES = 6                            # encoder log lines in the error text
PREWARM_TEXT = 'Testing the video encoder on this PC; no picture is sent to the goggles yet.'
PREWARM_FALLBACK_TEXT = 'The encoder could not run at %d fps, %d Mbps on this PC; using %d fps, %d Mbps.'
PREWARM_SLOW_TEXT = 'The encoder test at %d fps, %d Mbps did not finish in time on this PC; using %d fps, %d Mbps.'
# 1.6.7 F4: what is tried once when the session's own settings failed (prewarm_spares); never a default
SPARE_CAPTURE = 'gfxcapture'                      # R2: it restarts on a still screen, so only where ddagrab cannot grab
SPARE_CAPTURE_TEXT = 'The usual screen capture did not work on this PC; using another one (%s).'
SPARE_ENCODER_TEXT = 'The %s encoder did not work on this PC; using %s.'
# 1.6.7 F3: the identity request goes out before the encoder test, so these texts no longer say "nothing"
ONLY_IDENTITY_SENT = 'Nothing but the identity request was sent to the goggles.'
PREWARM_STOPPED_TEXT = 'Stopped during the encoder test. ' + ONLY_IDENTITY_SENT
FIRST_FRAMES_N = 20                               # the 'first_frames' row: the first frames of every session
_PROCESS = dict(t0=time.monotonic(), spawns=0, runs=0)   # per process: ffmpeg spawns and bridge runs (A/B fields)


def prewarm_on(environ=None):
    value = ((os.environ if environ is None else environ).get(PREWARM_ENV) or 'on').strip().lower()
    if value not in ('on', 'off'):
        raise BridgeError('%s (test switch): on or off' % PREWARM_ENV)
    return value == 'on'


def next_spawn():
    """The index of an ffmpeg start in this process (prewarm encodes and session encoders alike), from 1."""
    _PROCESS['spawns'] += 1
    return _PROCESS['spawns']


def file_age_s(path):
    """Seconds since the file was created (Windows; last change elsewhere): a fresh _MEI copy is seconds old."""
    try:
        st = os.stat(str(path))
    except OSError:
        return None
    return round(time.time() - (st.st_ctime if os.name == 'nt' else st.st_mtime), 1)


def _text(value):
    if value is None:
        return ''
    return value.decode('utf-8', 'replace') if isinstance(value, bytes) else str(value)


class _PrewarmTimeout(Exception):
    pass


class PrewarmProcs:
    """subprocess.run for the encoder tests that keeps each test ffmpeg's process handle while it runs (review 28
    D1): kill(), called by the console close handler, ends a running test through its handle and refuses new ones."""

    def __init__(self, popen=subprocess.Popen):
        self.popen, self.live, self.killed, self.lock = popen, [], False, threading.Lock()

    def __call__(self, cmd, *, timeout=None, capture_output=False, **kw):
        if capture_output:
            kw['stdout'] = kw['stderr'] = subprocess.PIPE
        with self.lock:
            if self.killed:
                raise OSError('the run is stopping')
        with self.popen(cmd, **kw) as p:
            with self.lock:
                self.live.append(p)
                if self.killed:           # kill() came between the check and the start
                    p.kill()
            try:
                out, err = p.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                p.kill()
                out, err = p.communicate()
                raise subprocess.TimeoutExpired(p.args, timeout, output=out, stderr=err) from None
            except BaseException:         # e.g. the window's Stop (KeyboardInterrupt): as subprocess.run does
                p.kill()
                raise
            finally:
                with self.lock:
                    self.live.remove(p)
        return subprocess.CompletedProcess(p.args, p.returncode, out, err)

    def kill(self):
        with self.lock:
            self.killed = True
            live = list(self.live)
        for p in live:
            try:
                p.kill()
            except OSError:
                pass


def prewarm_encoder(up, settings, mode, *, run=subprocess.run, timeout_s=PREWARM_TIMEOUT_S, log_file=None,
                    clock=time.perf_counter):
    """One test encode on this PC before any packet: upstream's check_encoder(settings, run=...) with the command
    this session runs (bridge_command of encoder_command(settings, frames=1): same ffmpeg, capture, encoder and
    options; one frame to null). Bounded by `timeout_s`; the encoder's stderr goes to `log_file`. Returns
    dict(ok, ms, fps, bitrate_mbps, spawn, problem, tail)."""
    seen = {}

    def runner(cmd, **kw):
        cmd = bridge_command(cmd, settings, mode)
        kw['timeout'] = timeout_s
        seen['spawn'] = next_spawn()
        try:
            result = run(cmd, **kw)
        except subprocess.TimeoutExpired as e:
            seen['stderr'] = _text(e.stderr)
            raise _PrewarmTimeout() from None
        seen['stderr'] = _text(getattr(result, 'stderr', ''))
        return result
    t0 = clock()
    try:
        problem = up.engine.check_encoder(settings, run=runner)
    except _PrewarmTimeout:
        problem = 'No frame was encoded within %d s' % timeout_s
        seen['timed_out'] = True
    except OSError as e:                  # the exe did not start (missing, blocked)
        problem = 'FFmpeg did not start: %s' % e
    ms = round((clock() - t0) * 1000)
    stderr = seen.get('stderr') or ''
    written = None                        # R5: the log is named only once it exists
    if log_file is not None and stderr:
        try:
            Path(log_file).parent.mkdir(parents=True, exist_ok=True)
            Path(log_file).write_text(stderr, encoding='utf-8')
            written = str(log_file)
        except OSError:
            pass
    capture = getattr(settings, 'capture', None)
    return dict(ok=problem is None, ms=ms, fps=settings.fps, bitrate_mbps=settings.bitrate_mbps,
                spawn=seen.get('spawn'), problem=problem, tail=stderr.strip().splitlines()[-PREWARM_TAIL_LINES:],
                capture=capture, log=written,
                hint='' if problem is None else encoder_log_hint(stderr, capture) or nvenc_old_driver_text('', problem),
                timed_out=bool(seen.get('timed_out')), grab=grab_failed(stderr) and not seen.get('timed_out'))


def grab_failed(stderr):
    """F4: a test encode that failed before any encoder spoke: FFmpeg printed errors, none of them from the codec
    itself ("[h264_nvenc @ ..."; "[vost#0:0/h264_nvenc ... Could not open encoder before EOF" only says that no picture
    came). Seen on two hybrid laptops and an AMD PC as "Generic error in an external library"."""
    return bool(stderr.strip()) and not any('[%s @' % c in stderr for c in ('h264_nvenc', 'h264_amf'))


def prewarm_spares(up, opts, dll, ffmpeg, own, grab, other_encoder=None):
    """F4: [settings] tried once after the session's own failed twice: another way to grab the screen (`grab`: the
    grab itself failed), then the other encoder (`other_encoder(own.encoder)` -> 'nvenc'/'amf' when that card is in
    this PC, else None). A choice the person made (--capture, --encoder) is never replaced."""
    kinds = []
    if grab and getattr(own, 'capture', None) != SPARE_CAPTURE and not opts.get('capture'):
        kinds.append(dict(capture=SPARE_CAPTURE))
    if other_encoder is not None and not opts.get('encoder'):
        other = other_encoder(getattr(own, 'encoder', None))
        if other:
            kinds.append(dict(encoder=other))
    out = []
    for kw in kinds:
        try:
            out.append(make_settings(up, dict(opts, **kw), dll, ffmpeg))
        except BridgeError:
            pass
    return out


def second_encoder(encoder, cards, dlls):
    """F4: the other encoder of this path when its card and its driver's DLL are in this PC, else None."""
    other, vendor = {'nvenc': ('amf', 'amd'), 'amf': ('nvenc', 'nvidia')}.get(encoder, (None, None))
    return other if other and dlls.get(other) and any(v == vendor for _, v in cards) else None


def prewarm_candidates(up, opts, dll, ffmpeg):
    """The session's settings, then the same encoder at PREWARM_FALLBACK_FPS (its default bitrate if the chosen one
    is too high there), then at PREWARM_FALLBACK_MBPS if that is lower; repeats are skipped."""
    out = [make_settings(up, opts, dll, ffmpeg)]

    def add(**kw):
        try:
            s = make_settings(up, dict(opts, **kw), dll, ffmpeg)
        except BridgeError:
            return False
        if all((s.fps, s.bitrate_mbps) != (o.fps, o.bitrate_mbps) for o in out):
            out.append(s)
        return True
    if out[0].fps != PREWARM_FALLBACK_FPS and not add(fps=PREWARM_FALLBACK_FPS):
        add(fps=PREWARM_FALLBACK_FPS, bitrate_mbps=None)
    if PREWARM_FALLBACK_MBPS < min(s.bitrate_mbps for s in out):
        add(fps=PREWARM_FALLBACK_FPS, bitrate_mbps=PREWARM_FALLBACK_MBPS)
    return out


def encoder_name(settings):
    return 'AMD AMF' if getattr(settings, 'encoder', None) == 'amf' else 'NVIDIA NVENC'


def spare_words(settings, own):
    """F4: how `settings` differs from the session's own capture and encoder, for the log and the error; '' = it does not."""
    if getattr(settings, 'encoder', None) != getattr(own, 'encoder', None):
        return ' with %s' % encoder_name(settings)
    if getattr(settings, 'capture', None) != getattr(own, 'capture', None):
        return ' with %s' % settings.capture
    return ''


def prewarm_failed_text(tries, log_file):
    own = [t for t in tries if not t.get('spare')] or tries
    last = own[-1]                        # F4: the reason is that of the session's own capture and encoder
    tried = ', '.join(dict.fromkeys('%d fps %d Mbps%s' % (t['fps'], t['bitrate_mbps'], t.get('spare') or '')
                                    for t in tries))
    # R4: the bridge's own action for this failure (as in the session); upstream's line never names the capture
    # that just failed as the one to try
    first = (last['problem'] or '').splitlines()[0] if last['problem'] else ''
    first = first.replace(', or try --capture %s' % last.get('capture'), '')
    lines = ['The video encoder (%s) could not encode on this PC (tried %s). %s'
             % (last['encoder'], tried, ONLY_IDENTITY_SENT), last.get('hint') or first]
    if last['tail']:
        lines.append('Encoder log, last lines:')
        lines.extend(last['tail'])
    logs = [t['log'] for t in tries if t.get('log') and Path(t['log']).is_file()]   # R5: only logs that exist
    if logs:
        lines.append('Encoder log: %s' % logs[-1])
    return '\n  '.join(line for line in lines if line)


def choose_settings(up, opts, dll, ffmpeg, mode, say, log_only, log_path, run=subprocess.run,
                    timeout_s=PREWARM_TIMEOUT_S, stopped=None, other_encoder=None):
    """The settings of the session: the first of prewarm_candidates() whose test encode passes on this PC (each
    checked by check_settings first), with prewarm_spares() between and after them (F4). Returns (settings, the 'prewarm' row); none passing raises BridgeError naming
    the encoder with the tail of its log. Runs before the engine exists: nothing has gone to the goggles.
    `stopped()` true (the console close handler) raises BridgeError(PREWARM_STOPPED_TEXT) before the next try."""
    say(PREWARM_TEXT)
    tries, log_file = [], None
    candidates = prewarm_candidates(up, opts, dll, ffmpeg)
    own = candidates[0]                   # R6: the session's own settings twice (the first ffmpeg of a process can
    queue, k, spares = [own] + candidates, 0, None  # start cold) before any fallback
    while queue:
        s, k = queue.pop(0), k + 1
        spare = spare_words(s, own)
        if stopped is not None and stopped():
            raise BridgeError(PREWARM_STOPPED_TEXT)
        if k == 2 and s is own:
            log_only('bridge path: encoder test again at the same settings (a first start can be cold)')
        try:
            check_settings(up, s, mode)
        except BridgeError as e:
            if not spare:
                raise
            log_only('bridge path: not tried%s: %s' % (spare, e))
            continue
        log_file = Path(log_path).with_name('%s.prewarm-%d.log' % (Path(log_path).stem, k))
        t = prewarm_encoder(up, s, mode, run=run, timeout_s=timeout_s, log_file=log_file)
        t['encoder'], t['spare'] = encoder_name(s), spare
        tries.append(t)
        log_only('bridge path: encoder test %d %s in %d ms at %d fps, %d Mbps%s (%s, ffmpeg start %s of this process)%s'
                 % (k, 'passed' if t['ok'] else 'FAILED', t['ms'], s.fps, s.bitrate_mbps, spare, t['encoder'], t['spawn'],
                    '' if t['ok'] else ': %s' % ' | '.join(((t['problem'] or '').splitlines() or [''])[:1] + t['tail'])))
        if not t['ok'] and t['hint'] and not spare:
            # R4: a missing capture / encoder or a driver refusal: fps cannot change it
            queue = [x for x in queue if spare_words(x, own)]
        if not t['ok'] and spares is None and (k == 2 or not queue):     # F4: the own settings failed (twice)
            spares = prewarm_spares(up, opts, dll, ffmpeg, own, t['grab'] and not t['hint'], other_encoder)
            # a screen that cannot be grabbed: another grab first; fewer pictures cannot help there
            queue = ([x for x in spares if x.encoder == own.encoder] + queue
                     + [x for x in spares if x.encoder != own.encoder])
        if t['ok']:
            if spare:
                say(SPARE_CAPTURE_TEXT % s.capture if s.encoder == own.encoder else
                    SPARE_ENCODER_TEXT % (encoder_name(own), encoder_name(s)))
            elif s is not own:            # "could not run" only when both tries at its own settings failed, not slow
                text = PREWARM_SLOW_TEXT if any(x['timed_out'] for x in tries[:2]) else PREWARM_FALLBACK_TEXT
                say(text % (own.fps, own.bitrate_mbps, s.fps, s.bitrate_mbps))
            row = dict(result='ok' if s is own else 'fallback', ms=sum(x['ms'] for x in tries), fps=s.fps,
                       bitrate_mbps=s.bitrate_mbps, encoder=t['encoder'],
                       tries=[dict(fps=x['fps'], bitrate_mbps=x['bitrate_mbps'], ms=x['ms'], ok=x['ok'],
                                   spawn=x['spawn']) for x in tries])
            return s, row
    raise BridgeError(prewarm_failed_text(tries, log_file))


def keyframe_expr(fps):
    """NVENC IDRs: KEYFRAME_START_IDRS every fps/10 frames at the start, then one every KEYFRAME_SAFETY_S."""
    step = fps // 10
    return 'expr:lt(n,%d)*not(mod(n,%d))+not(mod(n,%d))' % (KEYFRAME_START_IDRS * step, step, KEYFRAME_SAFETY_S * fps)


def _option(cmd, name):
    try:
        return cmd[cmd.index(name) + 1]
    except (ValueError, IndexError):
        return None


def bridge_command(cmd, settings, mode='new'):
    """The one place that edits goggles-bridge's ffmpeg command (engine.encoder_command). Mode '160' returns it
    unchanged. Otherwise (a) ddagrab becomes the source of one -filter_complex graph with the same filters (the form
    of the Goggles 3 sender; offline 17 -> 2 lost video frames, perf stage-a B0 -> B2), and (b) with NVENC: -g = fps
    (a 1 s intra-refresh wave), keyframe_expr(fps), buffer at most BRIDGE_VBV_BITS[fps]. AMF keeps its periodic IDRs
    (no intra refresh there). On Windows goggles-bridge restarts the encoder at an oversize frame, so the frame after
    it is an IDR of the new encoder and the guard's resync bound is never waited for."""
    out = [str(c) for c in cmd]
    if mode == '160':
        return out
    for i in range(len(out) - 5):
        if (out[i:i + 3] == ['-f', 'lavfi', '-i'] and out[i + 3].startswith('ddagrab=') and out[i + 4] == '-vf'):
            out[i:i + 6] = ['-filter_complex', '%s,%s[v]' % (out[i + 3], out[i + 5]), '-map', '[v]']
            break
    if 'h264_nvenc' in out and '-force_key_frames' in out:
        fps = int(settings.fps)
        out[out.index('-g') + 1] = str(fps)
        out[out.index('-force_key_frames') + 1] = keyframe_expr(fps)
        bufsize = _option(out, '-bufsize')
        if fps in BRIDGE_VBV_BITS and bufsize and bufsize.isdigit():
            out[out.index('-bufsize') + 1] = str(min(int(bufsize), BRIDGE_VBV_BITS[fps]))
    return out


class F1Switch:
    """SHRAMKO_BRIDGE_F1 (default off until the owner's live session decides): candidates for the first session the
    goggles ignore after Virtual Flight opens (stage-a section 4). restart: the first session that itself streams for
    F1_RESTART_S ends once, at a write of that same session, and the engine opens a new one (the owner's Stop + Start,
    automated; only with reconnect). A session lost earlier takes its clock with it (review 28 R2). Test only, default
    off; it goes away if the owner's live A/B shows the encoder prewarm (stage C) is enough. Stage C removed 'settle'
    (a sleep after the goggles' answer: under the leading cause it could only make the miss worse)."""

    def __init__(self, modes, retry_error, log_only, *, reconnect=True, clock=time.monotonic):
        self.modes, self.retry_error, self.log_only = frozenset(modes), retry_error, log_only
        self.restart = 'restart' in self.modes and reconnect
        self.clock = clock
        self.first_stream = None          # clock time of the CURRENT session's first frame (review 28 R2)
        self.session = None               # the wrapped transport of the current session: the clock belongs to it
        self.restarted = False

    def on_event(self, row):
        event = row.get('event')
        if event == 'streaming' and self.first_stream is None:
            self.first_stream = self.clock()
        elif event == 'session_ended':
            self.first_stream = None      # a session lost before F1_RESTART_S takes its clock with it

    def restart_due(self, session=None):
        """True once: at a write of the session that itself streamed F1_RESTART_S (`session` = its wrapper)."""
        if not self.restart or self.restarted or self.first_stream is None:
            return False
        if session is not None and session is not self.session:
            return False
        if self.clock() - self.first_stream < F1_RESTART_S:
            return False
        self.restarted = True
        self.log_only('bridge path: %s=restart: ending the first session %.1f s after its first frame'
                      % (F1_ENV, F1_RESTART_S))
        return True

    def transport(self, inner):
        self.first_stream = None          # a new session: its clock starts at its own first frame, not before
        if not self.restart or self.restarted:
            return inner
        self.session = _RestartOnce(inner, self)
        return self.session


class _RestartOnce:
    """The engine's transport; the first write once F1Switch.restart_due() raises the engine's retried USB error
    before anything of it goes out (the engine ends the session, stops ffmpeg and opens a new one)."""

    def __init__(self, inner, f1):
        self.inner, self.f1 = inner, f1

    def write(self, data):
        if self.f1.restart_due(self):
            raise self.f1.retry_error(F1_RESTART_TEXT)
        return self.inner.write(data)

    def read(self, timeout_ms=100):
        return self.inner.read(timeout_ms)

    def close(self):
        return self.inner.close()

    def __enter__(self):
        enter = getattr(self.inner, '__enter__', None)
        if enter is not None:
            enter()
        return self

    def __exit__(self, *exc):
        exit_ = getattr(self.inner, '__exit__', None)
        return exit_(*exc) if exit_ is not None else self.inner.close()

    def __getattr__(self, name):
        return getattr(self.inner, name)


def check_settings(up, settings, mode='new'):
    """The encoder contract (hard safety rule 2) read from the command this path runs (bridge_command of
    goggles-bridge's own): NVENC or AMF, no B-frames, rate-control buffer at most MAX_VBV_BITS; outside mode '160'
    the NVENC keyframes of keyframe_expr. Returns the command."""
    if not settings.windows:
        raise BridgeError('this path streams with NVENC (NVIDIA) or AMF (AMD) through gfxcapture or ddagrab')
    raw = [str(c) for c in up.engine.encoder_command(settings)]
    cmd = bridge_command(raw, settings, mode)
    upstream_buf = _option(raw, '-bufsize')     # a changed goggles-bridge is refused even where the edit would fit
    if upstream_buf is None or not upstream_buf.isdigit() or int(upstream_buf) > MAX_VBV_BITS:
        raise BridgeError('goggles-bridge encoder settings refused: encoder buffer %s bits > %d'
                          % (upstream_buf, MAX_VBV_BITS))

    def option(name):
        try:
            return cmd[cmd.index(name) + 1]
        except (ValueError, IndexError):
            return None

    problems = []
    if not any(c in ('h264_nvenc', 'h264_amf') for c in cmd):
        problems.append('no NVENC or AMF encoder')
    if option('-bf') != '0':
        problems.append('B-frames not disabled')
    bufsize = option('-bufsize')
    if bufsize is None or not bufsize.isdigit() or int(bufsize) > MAX_VBV_BITS:
        problems.append('encoder buffer %s bits > %d' % (bufsize, MAX_VBV_BITS))
    if mode != '160' and 'h264_nvenc' in cmd and '-force_key_frames' in cmd:
        if option('-force_key_frames') != keyframe_expr(int(settings.fps)) or option('-g') != str(settings.fps):
            problems.append('keyframes not the 1.6.1 policy')
    if problems:
        raise BridgeError('goggles-bridge encoder settings refused: %s' % '; '.join(problems))
    return cmd


# ---------------------------------------------------------------------------------------------
# Which device, and is the PC ready for it (PnP data and files only: nothing is opened or sent)
# ---------------------------------------------------------------------------------------------

def control_node(dev):
    """The PnP node of the control interface MI_04 of one winpnp.dji_devices() entry, or None."""
    return next((n for n in dev.get('nodes') or [] if n.get('mi') == 4), None)


def driver_problem(dev, dll=None):
    """Why this PC cannot run the bridge path for `dev`, or None. Never changes a driver."""
    node = control_node(dev)
    service = (node or {}).get('service') or ''
    if node is None or service.lower() != DRIVER_SERVICE:
        return ('The goggles\' control interface (MI_04) is on driver "%s"; this path needs DJI driver 5.0.0.7 '
                '(%s).\n  Install DJI Assistant 2 (Consumer Drones Series) and plug the goggles in again:\n  %s\n'
                '  No driver was changed on this PC.' % (service or 'none', DRIVER_SERVICE, DJI_ASSISTANT))
    dll = Path(dll) if dll else Path(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'libusb0_device.dll')
    if not dll.is_file():
        return ('%s is missing; it comes with DJI Assistant 2 (Consumer Drones Series): %s' % (dll, DJI_ASSISTANT))
    return None


def selfcheck_lines(dev):
    """--selfcheck lines for one DJI device that would take this path. Reads PnP data and files only."""
    code, verdict = dev.get('code'), dev.get('verdict')
    if device_profiles.dispatch(code, verdict, experimental=True) != 'bridge':
        return []
    name = device_profiles.lookup(code).name if code else 'DJI Goggles 2 / Integra by USB layout (identity decides)'
    lines = ['INFO  Goggles 2 / Integra path (experimental, %s): %s' % (FLAG, name)]
    if _paths.frozen():                    # the launcher prints bundle_line() once for the bundled copy
        problem = driver_problem(dev)
        return lines + ['INFO  ' + problem.splitlines()[0] if problem
                        else 'PASS  DJI driver 5.0.0.7 on MI_04 and libusb0_device.dll present']
    commit = upstream_commit()
    lines.append('%s  goggles-bridge: %s' % (('PASS', 'at ' + (commit or 'unknown commit') + ' in ' + str(upstream_root()))
                                          if (upstream_root() / 'goggles_bridge' / 'engine.py').is_file()
                                          else ('INFO', 'not fetched - run ' + FETCH_HINT)))
    problem = driver_problem(dev)
    lines.append('INFO  ' + problem.splitlines()[0] if problem else 'PASS  DJI driver 5.0.0.7 on MI_04 and libusb0_device.dll present')
    return lines


def wait_for_device(winpnp, say, log_only, *, sleep=time.sleep, clock=time.monotonic):
    """The DJI device the launcher would use, from PnP data, waiting until one is there. Sends nothing."""
    since, hinted, last = clock(), False, 0.0
    while True:
        try:
            dev = winpnp.pick_device()
        except device_profiles.TwoGoggles as e:
            raise BridgeError('Two or more DJI Goggles 3 are connected: %s.\n  Run again with --goggles <name>'
                              % ', '.join(e.names)) from None
        if dev is not None:
            return dev
        waited = clock() - since
        if not hinted and waited >= HINT_AFTER_S:
            hinted, last = True, clock()
            say('Waiting for the goggles on USB. Switch them on and connect the USB data cable '
                '(a USB-A to USB-C cable if the PC does not see them).')
        elif hinted and clock() - last >= REMIND_EVERY_S:
            last = clock()
            say('Still waiting for the goggles on USB (%d s).' % waited)
        sleep(1.0)


# ---------------------------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------------------------

class Reporter:
    """Turns goggles-bridge events into window lines, the status line and the log; keeps the summary."""

    def __init__(self, say, log_only, status=None, remember_device=None, clock=time.monotonic):
        self.say, self.log_only, self.status = say, log_only, status or (lambda line: None)
        self.remember_device = remember_device or (lambda name: None)
        self.clock = clock
        self.summary = dict(model=None, identity=None, frames=0, bytes=0, largest_frame=0, oversize_frames=0,
                            guard_dropped=0, sessions=0, lost=0, capture_restarts=0, errors=[])
        self.waiting = None               # ('virtual_flight' | 'usb' | 'other', since)
        self.stats_seen = 0
        self.ready_said = False
        self.capture_restarting = False   # R2: the next 'streaming' follows a capture restart, not a lost picture
        self.spare_capture = False        # 1.6.7 F4: gfxcapture runs because ddagrab failed on this PC

    def __call__(self, row):
        """on_event of BridgeEngine: `row` is the logged dict (event + fields)."""
        event = row.get('event')
        handler = getattr(self, 'on_' + str(event), None)
        if handler is not None:
            handler(row)
        if event not in ('stats', 'control_send', 'control_receive'):
            self.log_only('[bridge] %s' % {k: v for k, v in row.items() if k != 'seconds'})

    def on_connected(self, row):
        self.summary['sessions'] += 1
        if self.waiting and self.waiting[0] in ('usb', 'other'):
            self.say(BACK_TEXT)
            self.waiting = None
        # a 'virtual_flight' wait stays: the engine reopens the link for every handshake retry and repeats
        # its waiting event only when the reason changes, so the reminders keep their clock here

    def on_waiting(self, row):
        message = str(row.get('message', ''))
        low = message.lower()
        if message.startswith(F1_RESTART_TEXT):
            self.waiting = ('f1', self.clock())   # a test switch, not a lost link: nothing counted
            self.say(F1_RESTART_TEXT + '.')
            return
        if 'waiting for powered goggles' in low or 'not attached' in low or 'no such device' in low:
            kind = 'usb'                  # upstream DeviceNotFoundError: the goggles are not on USB
        elif 'simulator' in low or 'virtual flight' in low:
            kind = 'virtual_flight'       # upstream SIMULATOR_SILENT: they answer, Virtual Flight is closed
        else:
            kind = 'other'                # the USB link failed (cable pulled during the picture)
        if self.waiting and self.waiting[0] == kind:
            return
        self.waiting = (kind, self.clock())
        if kind == 'virtual_flight':
            self.say(VIRTUAL_FLIGHT_HINT)
        elif kind == 'usb':
            self.summary['lost'] += 1
            self.say(LOST_TEXT if self.summary['sessions'] else
                     'Waiting for the goggles on USB (switched on, data cable, DJI Assistant 2 closed)...')
        else:
            self.summary['lost'] += 1 if self.summary['sessions'] else 0
            self.say('The USB link ended (%s). Waiting for the goggles...' % message)

    def remind(self):
        """Called about once a second from the run: a calm reminder while Virtual Flight stays closed."""
        if self.waiting and self.waiting[0] == 'virtual_flight' and self.clock() - self.waiting[1] >= REMIND_EVERY_S:
            self.waiting = ('virtual_flight', self.clock())
            self.say('Still waiting for More > DJI Virtual Flight on the goggles.')

    def on_ready(self, row):
        self.waiting = None
        self.summary['model'], self.summary['identity'] = row.get('model'), row.get('identity')
        self.say('%s answered (%s). Starting the picture...' % (row.get('model'), row.get('identity')))
        self.remember_device(row.get('model'))

    def on_streaming(self, row):
        if not self.ready_said:
            self.ready_said = True
            self.say('')
            self.say(READY_TEXT)
            self.say(READY_STOP)
            self.say('')
        elif self.capture_restarting:
            self.capture_restarting = False   # the picture never left the goggles: nothing to say
        else:
            self.say('The picture is back.')

    def on_capture_restart(self, row):
        """goggles-bridge restarted a capture that sent nothing for 5 s (gfxcapture on a still screen): said once."""
        self.summary['capture_restarts'] += 1
        self.capture_restarting = True
        if self.summary['capture_restarts'] == 1:
            # F4: never the advice to go back to the capture that has just failed
            self.say(STILL_SCREEN_TEXT.split('\n')[0] if self.spare_capture else STILL_SCREEN_TEXT)

    def on_stats(self, row):
        self.stats_seen += 1
        s = self.summary
        s['largest_frame'] = max(s['largest_frame'], int(row.get('frame_bytes_max', 0) or 0))
        s['oversize_frames'] = max(s['oversize_frames'], int(row.get('oversize_frames', 0) or 0))
        line = ('sent %.1f fps | largest frame %d KB | oversize %d | guard %d | usb send p95 %s ms'
                % (row.get('fps', 0), (row.get('frame_bytes_max', 0) or 0) // 1000, row.get('oversize_frames', 0),
                   s['guard_dropped'], row.get('send_ms_p95', 0)))
        self.status(line)
        if self.stats_seen % 6 == 1:
            self.log_only('[bridge] ' + line)

    def on_oversize_frame(self, row):
        self.say('A frame was larger than the goggles accept (%s bytes, limit %s): not sent, encoder restarted.'
                 % (row.get('bytes'), row.get('limit')))

    def on_frame_dropped(self, row):
        self.summary['guard_dropped'] = int(row.get('dropped', 0) or 0)
        self.say('A frame of %s bytes was over the %s-byte limit. It was not sent; sending goes on from the next '
                 'keyframe.' % (row.get('frame_bytes') or row.get('wire_bytes'), row.get('limit')))

    def on_frame_guard(self, row):
        self.summary['guard_dropped'] = int(row.get('dropped', 0) or 0)
        self.say('Stopped: a frame of %s bytes was over the %s-byte limit. It was not sent, and nothing more was '
                 'written to the goggles.' % (row.get('frame_bytes') or row.get('wire_bytes'), row.get('limit')))

    def on_session_ended(self, row):
        self.summary['frames'] += int(row.get('frames', 0) or 0)   # all sessions of the run, not the last one
        self.summary['bytes'] += int(row.get('bytes', 0) or 0)

    def on_error(self, row):
        self.summary['errors'].append(str(row.get('message')))


CAPTURE_ENDED = 'Capture ended. See '            # upstream engine: RuntimeError(f'Capture ended. See {encoder_path}')
# ffmpeg h264_nvenc could not open its session (NV_ENC_ERR_NO_ENCODE_DEVICE); seen live 03.12 with gfxcapture on a
# hybrid Intel + NVIDIA laptop, where ddagrab worked
NVENC_REFUSED = ('openencodesessionex failed', 'no encode device')
HYBRID_GPU_TEXT = ('The graphics card encoder did not accept the frames of this capture method (%s). This can '
                   'happen on laptops with two graphics cards.\n  Start the program again with --capture=ddagrab.')


NO_CAPTURE_TEXT = ('This FFmpeg has no %s capture. Start the program again with --capture=%s, or install a current '
                   'FFmpeg (winget install Gyan.FFmpeg).')
NO_ENCODER_TEXT = ('This FFmpeg has no %s encoder for this graphics card. Install a current FFmpeg (winget install '
                   'Gyan.FFmpeg), or start with --encoder=%s if the PC has that card.')


# 1.6.7 F2: the bundled FFmpeg's NVENC needs a newer NVIDIA driver than this PC has (autotune.nvenc_old_driver reads
# FFmpeg's own words). Said instead of goggles-bridge's "try FFmpeg 8.1": nobody can do that with a one-file program.
NVENC_OLD_DRIVER_TEXT = ('The NVIDIA driver on this PC is older than this program needs. Update the NVIDIA driver to %s or '
                         'newer (nvidia.com/drivers) and start again.\n  If your card (GTX 900 or 10 series) does not get '
                         'that driver, this version cannot encode on it for Goggles 2 / Integra; please tell us with '
                         '"Report a problem".')
UPSTREAM_OLD_DRIVER = 'Update your NVIDIA driver.'    # goggles-bridge check_encoder's line for the same failure


def nvenc_old_driver_text(log_text, problem=''):
    """NVENC_OLD_DRIVER_TEXT when the encoder log (or goggles-bridge's line) says the NVIDIA driver is too old, else ''."""
    try:
        import autotune                   # the sender's module, as gpu_probe above: only the wording depends on it
        needs = autotune.nvenc_old_driver(log_text)
        if needs is None and (problem or '').startswith(UPSTREAM_OLD_DRIVER):
            needs = autotune.NVENC_NEEDS_DRIVER
    except Exception:  # noqa: BLE001
        return ''
    return NVENC_OLD_DRIVER_TEXT % needs if needs else ''


def capture_ended_hint(message, capture, read_bytes=65536):
    """The extra window line for upstream's 'Capture ended. See <encoder log>', read from the start of that log:
    a missing capture filter (review r22 m: ddagrab is the default now, an old FFmpeg has none) or encoder gives
    NO_CAPTURE_TEXT / NO_ENCODER_TEXT; an NVENC session refusal with a capture other than ddagrab gives
    HYBRID_GPU_TEXT; '' otherwise (also when unreadable)."""
    if not message.startswith(CAPTURE_ENDED):
        return ''
    try:
        with open(message[len(CAPTURE_ENDED):].strip(), 'rb') as f:
            head = f.read(read_bytes).decode('utf-8', 'replace')
    except (OSError, ValueError):
        return ''
    return encoder_log_hint(head, capture)


def encoder_log_hint(log_text, capture):
    """capture_ended_hint's reading of an encoder log's text (the session's log, or the prewarm's stderr: review 28
    R4, the same failure gives the same action wherever it is found). '' when none applies."""
    head = (log_text or '').lower()
    if capture in CAPTURES and "no such filter: '%s'" % capture in head:
        return NO_CAPTURE_TEXT % (capture, 'gfxcapture' if capture == 'ddagrab' else 'ddagrab')
    for codec, name, other in (('h264_nvenc', 'NVIDIA NVENC', 'amf'), ('h264_amf', 'AMD AMF', 'nvenc')):
        if "unknown encoder '%s'" % codec in head:
            return NO_ENCODER_TEXT % (name, other)
    old_driver = nvenc_old_driver_text(log_text)
    if old_driver:
        return old_driver
    if capture == 'ddagrab':
        return ''
    return HYBRID_GPU_TEXT % capture if any(m in head for m in NVENC_REFUSED) else ''


# 1.6.3 F4 (report A-20261205-0014: Intel Arc B580 only; 1.6.0 picked ddagrab + nvenc and ended with "Capture ended",
# 0 pictures). This path encodes only with NVENC or AMF; ffmpeg loads them from these DLLs by name (upstream's
# default_windows_encoder looks for the same files, and picks nvenc when neither is there).
ENCODER_DLLS = {'nvenc': 'nvEncodeAPI64.dll', 'amf': 'amfrt64.dll'}
ENCODER_VENDORS = ('nvidia', 'amd')
NO_NVIDIA_AMD_TEXT = ('This PC has no NVIDIA or AMD video card that can encode (video cards found: %s): the Goggles 2 / '
                      'Integra path needs NVIDIA or AMD today; the Goggles 3 path also works with Intel.%s')


def encoder_dlls(system_root=None):
    """{'nvenc': bool, 'amf': bool}: is the encoder's DLL installed in System32."""
    sys32 = Path(system_root or os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
    return {enc: (sys32 / name).is_file() for enc, name in ENCODER_DLLS.items()}


def video_cards(analyze=None, names=None):
    """[(name, vendor)] of this PC's graphics adapters. DXGI first (gpu_probe: the render-only NVIDIA card of a laptop
    is listed too), without software adapters; else the display adapters' names with vendor 'unknown'; [] when
    neither answers."""
    try:
        if analyze is None:
            import gpu_probe
            analyze = gpu_probe.analyze
        cards = [(a.get('name') or '?', a.get('vendor') or 'unknown') for a in analyze().get('adapters') or []
                 if not a.get('software') and a.get('vendor_id', 1)]
        if cards:
            return list(dict.fromkeys(cards))
    except Exception:  # noqa: BLE001 - only the wording of a failure depends on it
        pass
    try:
        if names is None:
            import winpnp
            names = winpnp.display_adapters
        return list(dict.fromkeys((n, 'unknown') for n in names() if n))
    except Exception:  # noqa: BLE001
        return []


def no_nvidia_amd(cards, dlls, tried=False):
    """True when neither NVENC nor AMF can open on this PC: no NVIDIA or AMD card among `cards`, and either neither
    encoder DLL is installed (ffmpeg cannot load them), or (`tried`: an encode on this PC already failed) every card's
    vendor is known (a left-over NVIDIA driver after a card change keeps its DLL)."""
    if any(vendor in ENCODER_VENDORS for _, vendor in cards):
        return False
    if not any(dlls.values()):
        return True
    return tried and bool(cards) and all(vendor != 'unknown' for _, vendor in cards)


# 1.6.7 F4 (A-20261209-0018): an AMD card without its driver's encoder file. goggles-bridge picks NVENC when it finds
# neither file, so the error blamed an NVIDIA driver that PC never had.
AMD_DRIVER_TEXT = ('The AMD video card of this PC (%s) has no AMD driver with a video encoder installed. Install the current '
                   'AMD driver (AMD Software, amd.com/support) and start again.%s')


def card_problem(cards, dlls, tried=False, sent=False):
    """The text for a PC whose video cards cannot encode on this path (no NVIDIA or AMD card; an AMD card without
    its driver), None when they may."""
    if no_nvidia_amd(cards, dlls, tried=tried):
        return no_nvidia_amd_text(cards, sent=sent)
    amd = [name for name, vendor in cards if vendor == 'amd']
    if amd and not dlls.get('amf') and not any(v in ('nvidia', 'unknown') for _, v in cards) \
            and (tried or not dlls.get('nvenc')):
        return AMD_DRIVER_TEXT % (', '.join(amd), '' if sent else ' ' + ONLY_IDENTITY_SENT)
    return None


def no_nvidia_amd_text(cards, sent=False):
    return NO_NVIDIA_AMD_TEXT % (', '.join(name for name, _ in cards) or 'none',
                                 '' if sent else ' ' + ONLY_IDENTITY_SENT)


DJI_USB_ID = (0x2CA3, 0x0020)                     # the VID:PID upstream's backend enumerates
CONTROL_INTERFACE = (4, 0xFF, 0x43, 0x01)         # MI_04: number, class, subclass, protocol


def is_control_node(node):
    """True when one node of upstream's backend list is a 2ca3:0020 control interface MI_04 (ff/43/01).

    Reads the descriptors PyUSB already holds; no string descriptor, no transfer. A 2ca3:0020 node whose
    descriptors cannot be read counts as a control node (doubt refuses, D5)."""
    if (getattr(node, 'idVendor', None), getattr(node, 'idProduct', None)) != DJI_USB_ID:
        return False
    try:
        return any((i.bInterfaceNumber, i.bInterfaceClass, i.bInterfaceSubClass, i.bInterfaceProtocol)
                   == CONTROL_INTERFACE for cfg in node for i in cfg)
    except Exception:  # noqa: BLE001 - unreadable descriptor: counted
        return True


def device_selector(up):
    """select_control_device that refuses (DeviceRefused) when upstream's backend list holds more than one
    2ca3:0020 MI_04 node; with one, the list goes to upstream's own selector unchanged. Nothing is opened."""
    base = up.usb.select_control_device

    def select(devices):
        devices = list(devices)
        n = sum(1 for d in devices if is_control_node(d))
        if n > 1:
            raise DeviceRefused(two_devices_text('%d control interfaces of DJI devices on the DJI driver' % n))
        return base(devices)
    return select


def control_opener(up, write_size=16384):
    """dll -> upstream ControlUsb, refused when the backend shows more than one DJI control interface
    (nothing is written by opening); a busy claim of interface 4 raises BusyClaim (D17)."""
    def open_inner(dll):
        real = up.usb.select_control_device
        up.usb.select_control_device = device_selector(up)
        try:
            return up.usb.ControlUsb(dll, write_size=write_size)
        except Refused:
            raise
        except Exception as e:
            if is_busy_claim(e):
                raise BusyClaim(BUSY_TEXT) from e
            raise
        finally:
            up.usb.select_control_device = real
    return open_inner


def two_devices_text(what):
    return ('More than one DJI device is on USB (%s). Unplug the other DJI device (or switch it off) and run '
            'again.\n  Nothing was sent to them.' % what)


def check_one_device(pnp, bus_name, port):
    """The one-device rule (D5) from PnP data: `pnp()` lists the DJI devices (winpnp.dji_devices). None when
    exactly one is there and it is the launcher's pick (same bus name and port); False when none is there
    (gone, no attempt); DeviceRefused when there are more, or the one is another device. Sends nothing."""
    devices = list(pnp() or [])
    if not devices:
        return False
    if len(devices) > 1:
        raise DeviceRefused(two_devices_text(', '.join(str(d.get('bus_name') or d.get('instance_id') or '?')
                                                       for d in devices)))
    got = devices[0]

    def norm(text):
        return (text or '').strip().lower()
    if (norm(got.get('bus_name')), norm(got.get('port'))) != (norm(bus_name), norm(port)):
        raise DeviceRefused('Another DJI device is on USB now ("%s" at %s, not "%s" at %s). Run again with the '
                            'goggles only.\n  Nothing was sent to it.'
                            % (got.get('bus_name') or '', got.get('port') or '', bus_name or '', port or ''))
    return None


def transport_factory(up, bus_name, port, on_event, write_size=16384, *, pnp, open_inner=None,
                      clock=time.monotonic, goggles2_consent=False, on_frame=None):
    """BridgeEngine transport_factory: the chosen device only, behind GuardedTransport, after the identity probe.

    Every call first checks the one-device rule from PnP data (`pnp`, winpnp.dji_devices): more than one DJI
    device, or one that is not the launcher's pick (`bus_name`, `port`), raises DeviceRefused before anything
    is opened; none raises the upstream UsbTransportError (no attempt counted). Then it opens the device
    (`open_inner(dll)`, default control_opener: upstream ControlUsb, refused with more than one DJI control
    interface in the backend list), wraps it in a stage-1 GuardedTransport and probes the identity. Only an
    exact ZV900 / ZV901 reply opens stage 2 and returns the transport to the engine. A reply naming another
    model raises IdentityRefused at once; no valid reply raises the upstream UsbTransportError (the engine
    retries after its delay) until PROBE_ATTEMPTS failed probes, then IdentityRefused. The inner transport is
    closed on every failed probe. Failed probes are counted in this closure across reconnects and never
    reset; an open that fails before the write does not count; once refused, every later call raises the same
    Refused type without opening anything. Contract C1: a ZV900 (DJI Goggles 2) reply without `goggles2_consent`
    closes the link and raises ConsentRefused (GOGGLES2_CONSENT_TEXT; event 'refused' with code
    GOGGLES2_CONSENT_CODE); a ZV901 (Integra) never needs it.
    factory.state: failed (int), refused (message or None), refused_as (the Refused type), identity (the last
    accepted Identity)."""
    open_inner = open_inner or control_opener(up, write_size)
    retry = getattr(getattr(up, 'usb', None), 'UsbTransportError', BridgeError)
    state = dict(failed=0, refused=None, refused_as=IdentityRefused, identity=None)

    def refuse(message, kind=IdentityRefused):
        state['refused'], state['refused_as'] = message, kind
        raise kind(message)

    def factory(dll):
        if state['refused']:
            raise state['refused_as'](state['refused'])
        try:
            if check_one_device(pnp, bus_name, port) is False:
                raise retry('no DJI device on USB')       # gone: no attempt, the engine waits and retries
            inner = open_inner(dll)
        except Refused as e:              # DeviceRefused, BusyClaim: before any write, no attempt counted
            refuse(str(e), type(e))
        guarded = GuardedTransport(inner, on_event, on_frame=on_frame)
        try:
            found = probe_identity(guarded, PROBE_SEQ + state['failed'], clock=clock)
        except BaseException as e:
            guarded.close()
            if not isinstance(e, Exception):
                raise                     # Ctrl+C: closed, not counted
            state['failed'] += 1          # the write may have gone out: counted
            if state['failed'] >= PROBE_ATTEMPTS:
                refuse(no_reply_text(state['failed']))
            raise
        if found is not None and found.code == 'ZV900' and not goggles2_consent:
            guarded.close()
            (on_event or (lambda event, **fields: None))('refused', code=GOGGLES2_CONSENT_CODE, identity=found.text)
            refuse(GOGGLES2_CONSENT_TEXT, ConsentRefused)
        if found is not None and found.code in MODELS:
            state['identity'] = found
            guarded.open_stage2()
            return guarded
        guarded.close()
        if found is not None:             # F3: never a hand-over after this run already streamed to a Goggles 2 / Integra
            refuse(refused_text(found),
                   Goggles3Answered if is_goggles3(found) and state['identity'] is None else IdentityRefused)
        state['failed'] += 1
        if state['failed'] >= PROBE_ATTEMPTS:
            refuse(no_reply_text(state['failed']))
        raise retry('no valid identity reply within %.1f s (try %d of %d)'
                    % (PROBE_WINDOW_S, state['failed'], PROBE_ATTEMPTS))
    factory.state = state
    return factory


def run_probe(open_inner, dll, say, *, clock=time.monotonic):
    """--bridge-probe (D16): open, one identity request, print the reply and the verdict, close. Never builds the
    engine; nothing but the identity template is sent. Returns dict(identity, verdict)."""
    try:
        inner = open_inner(dll)
    except BridgeError:
        raise
    except Exception as e:            # t4-c r1 m1: an open error is raised before any write
        raise BridgeError('Identity probe: the goggles could not be opened (%s).\n  Nothing was sent.' % e) from None
    guarded = GuardedTransport(inner)
    try:
        found = probe_identity(guarded, PROBE_SEQ, clock=clock)
    except BridgeError:
        raise
    except Exception as e:
        raise BridgeError('Identity probe: sending the identity request or reading its reply failed (%s).\n  Only the identity request was sent.'
                          % e) from None
    finally:
        guarded.close()
    if found is None:
        verdict = 'no valid reply within %.1f s' % PROBE_WINDOW_S
    elif found.code in MODELS:
        verdict = '%s: this path would stream to it' % MODELS[found.code]
    elif is_goggles3(found):
        verdict = 'DJI Goggles 3: this path would hand it over to the Goggles 3 path'
    else:
        verdict = 'another model: this path would refuse it'
    say('Identity probe: reply %s' % ('"%s"' % found.text if found else 'none'))
    say('Identity probe: %s. Only the identity request was sent.' % verdict)
    return dict(identity=found.text if found else None, verdict=verdict)


CLOSE_EVENTS = {1: 'Ctrl+Break', 2: 'the window was closed', 5: 'Windows log-off', 6: 'Windows shutdown'}
CLOSE_WAIT_S = 3.0                                # Windows ends the process about 5 s after a close event
_KEEP = []                                        # installed ctypes callbacks stay referenced


def install_console_close(on_close, log_only=lambda text: None):
    """Windows: call on_close(event name) on window close, log-off, shutdown or Ctrl+Break (Ctrl+C is left to
    KeyboardInterrupt). Returns remove(). Elsewhere, or when it cannot be installed, a no-op remove."""
    if os.name != 'nt':
        return lambda: None
    try:
        import ctypes
        from ctypes import wintypes
        proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

        def handler(event):
            if event not in CLOSE_EVENTS:
                return False
            on_close(CLOSE_EVENTS[event])
            return True
        cb = proto(handler)
        if not ctypes.windll.kernel32.SetConsoleCtrlHandler(cb, True):
            return lambda: None
        _KEEP.append(cb)
    except Exception as e:  # noqa: BLE001
        log_only('bridge path: console close handler not installed (%s)' % e)
        return lambda: None

    def remove():
        try:
            ctypes.windll.kernel32.SetConsoleCtrlHandler(cb, False)
        finally:
            if cb in _KEEP:
                _KEEP.remove(cb)
    return remove


def run_bridge(dev, argv, say, log_only, *, status=None, ffmpeg=None, log_dir=None, pnp=None,
               remember_device=None, transport=None, process_factory=None, dll=None, up=None, console_close=None,
               goggles2_consent=None, prewarm_run=None, hardware_check=None, identity_first=None):
    """Stream to one PnP-chosen device on the bridge path until Ctrl+C, --bridge-seconds or a fatal error.

    `dev` is a winpnp.dji_devices() entry already dispatched to 'bridge'. With `transport` (dll -> a fake inner
    device link) and `process_factory` the run is simulated and the PC prerequisites are not checked; the fake
    link still goes through GuardedTransport and the identity probe. With PROBE_FLAG only the probe runs
    (run_probe) and the engine is never built. Returns the Reporter summary (the probe result with PROBE_FLAG).
    `pnp` lists the DJI devices from PnP data (default winpnp.dji_devices; simulated: `dev` alone); the
    one-device rule is checked with it before every open (D5).
    Raises BridgeError (the window text) when the run cannot start or had to stop; IdentityRefused when the
    device did not name itself as Goggles 2 / Integra; DeviceRefused when more than one DJI device is on USB or
    the one there is not `dev`; ConsentRefused for a Goggles 2 without `goggles2_consent` (default: the
    GOGGLES2_CONSENT_FLAG in argv). The test switches ENC_ENV / F1_ENV / PREWARM_ENV are read here; a wrong value
    stops the run before anything is opened.
    1.6.7 F3: ask_model_first() sends the one identity request before the video card is looked at and before the
    encoder test (`identity_first`: default on, off in a simulated run).
    Stage C: before the engine is built (so before anything but that request reaches the goggles) choose_settings() warms the encoder
    with the session's exact command and falls back to 60 fps, then 60 fps at 16 Mbps; none passing raises
    BridgeError. `prewarm_run` is its subprocess.run (default PrewarmProcs(), whose kill() the console close handler
    calls: the handler is installed before the first test, review 28 D1; a simulated run without it skips the
    prewarm). Rows for the live A/B go to the jsonl and the run log: session_in_process and prewarm after 'starting',
    encoder_spawn at every encoder start, first_frames per session."""
    opts = parse_options(argv)
    consent = GOGGLES2_CONSENT_FLAG in argv if goggles2_consent is None else bool(goggles2_consent)
    mode, f1_set, prewarm = enc_mode(), f1_modes(), prewarm_on()
    if mode == 'new60' and opts['fps'] is None:
        opts['fps'] = 60
    up = up or load_upstream()
    simulated = transport is not None
    if pnp is None:
        if simulated:
            pnp = lambda: [dev]  # noqa: E731 - the simulated device alone
        else:
            import winpnp
            pnp = winpnp.dji_devices
    if not simulated:
        problem = driver_problem(dev, dll)
        if problem:
            raise BridgeError(problem)
        dll = dll or up.usb.find_dll()
    bus_name, port = dev.get('bus_name') or '', dev.get('port') or ''
    open_inner = transport or control_opener(up)
    if opts['probe']:
        if check_one_device(pnp, bus_name, port) is False:
            raise BridgeError('No DJI device on USB any more. Nothing was sent.')
        return run_probe(open_inner, dll or 'simulated.dll', say)
    # F3: which goggles these are, before this PC's video card is judged
    if not simulated if identity_first is None else identity_first:
        ask_model_first(dev, pnp, open_inner, dll or 'simulated.dll', log_only)
    if not simulated:
        if _paths.frozen():                # the bundled ffmpeg.exe first (h264_nvenc + ddagrab), not the caller's
            ffmpeg = find_ffmpeg() or ffmpeg
        ffmpeg = ffmpeg or find_ffmpeg()
        if not ffmpeg:
            raise BridgeError('FFmpeg not found. Run "winget install Gyan.FFmpeg" (NVENC or AMF build), or set SHRAMKO_FFMPEG')
    hardware_check = not simulated if hardware_check is None else hardware_check   # F4: simulated runs skip it
    dlls = encoder_dlls() if hardware_check else {}
    if hardware_check and not any(dlls.values()):   # neither encoder can load: no ffmpeg run is needed
        cards = video_cards()
        problem = card_problem(cards, dlls)
        if problem:
            log_only('bridge path: no nvEncodeAPI64.dll or amfrt64.dll; video cards %s' % (cards,))
            raise BridgeError(problem)
    settings = make_settings(up, opts, dll or 'simulated.dll', ffmpeg or 'ffmpeg.exe')
    check_settings(up, settings, mode)
    reporter = Reporter(say, log_only, status, remember_device)
    f1 = F1Switch(f1_set, getattr(getattr(up, 'usb', None), 'UsbTransportError', BridgeError), log_only,
                  reconnect=not opts['once'])
    stop = threading.Event()
    log_dir = Path(log_dir or Path(os.environ.get('LOCALAPPDATA') or Path.home()) / 'ShramkoGogglesLink' / 'logs')
    log_path = log_dir / time.strftime('bridge-%Y%m%d-%H%M%S.jsonl')
    k = 0
    while log_path.exists():
        k += 1
        log_path = log_dir / (time.strftime('bridge-%Y%m%d-%H%M%S') + '-%d.jsonl' % k)
    log_only('bridge path: encoder command %s (%s), F1 switch %s (%s), encoder prewarm %s (%s), Goggles 2 consent %s'
             % (mode, ENC_ENV, ','.join(sorted(f1_set)) or 'off', F1_ENV, 'on' if prewarm else 'off', PREWARM_ENV,
                'given' if consent else 'not given'))
    _PROCESS['runs'] += 1
    run_n = _PROCESS['runs']
    holder, ab = {}, dict(ready=None, frames=None)

    def jlog(event, **fields):            # the A/B rows: the engine's jsonl (once it runs) and the run log
        try:
            log = getattr(holder.get('engine'), 'log', None)
            reporter(log(event, **fields) if callable(log) else dict(event=event, **fields))
        except Exception:  # noqa: BLE001 - a log row never stops the stream
            pass

    def since_ready_ms():
        return None if ab['ready'] is None else round((time.perf_counter() - ab['ready']) * 1000, 1)

    def first_frames_row(partial):
        if ab['frames'] is not None:
            frames, ab['frames'] = ab['frames'], None
            jlog('first_frames', n=len(frames), partial=partial, frames=frames)   # [bytes, key, sent, ms since ready]

    def on_frame(frame_bytes, key, sent):
        if ab['frames'] is not None:
            ab['frames'].append([frame_bytes, int(bool(key)), int(bool(sent)), since_ready_ms()])
            if len(ab['frames']) >= FIRST_FRAMES_N:
                first_frames_row(False)

    def on_engine_event(row):
        event = row.get('event')
        if event == 'ready':
            first_frames_row(True)
            ab['ready'], ab['frames'] = time.perf_counter(), []
        reporter(row)
        f1.on_event(row)
        if event == 'starting':
            jlog('session_in_process', n=run_n, process_s=round(time.monotonic() - _PROCESS['t0'], 1))
            jlog('prewarm', **prewarm_row)
        elif event in ('session_ended', 'error', 'stopped'):
            first_frames_row(True)
            ab['ready'] = None
    popen = process_factory or subprocess.Popen

    def start_encoder(cmd, *a, **kw):     # the engine starts every ffmpeg through this: the edited command runs
        cmd = bridge_command(cmd, settings, mode)
        spawn, t0 = next_spawn(), time.perf_counter()
        try:
            return popen(cmd, *a, **kw)
        finally:
            jlog('encoder_spawn', popen_ms=round((time.perf_counter() - t0) * 1000, 1), spawn_in_process=spawn,
                 ffmpeg=cmd[0], ffmpeg_age_s=file_age_s(cmd[0]), since_ready_ms=since_ready_ms())
    factory = transport_factory(up, bus_name, port, lambda event, **fields: reporter(dict(event=event, **fields)),
                                pnp=pnp, open_inner=open_inner, goggles2_consent=consent, on_frame=on_frame)

    def engine_factory(dll):
        try:
            return f1.transport(factory(dll))
        except Refused:
            stop.set()                    # also if the engine caught it: its loop ends, nothing more is opened
            raise
    kw = dict(on_event=on_engine_event, stop_event=stop, duration=opts['seconds'], reconnect=not opts['once'],
              transport_factory=engine_factory, process_factory=start_encoder)
    ended = threading.Event()
    closed = []
    runner = prewarm_run or PrewarmProcs()

    def on_close(event):                  # m4: the engine stops (and ends its ffmpeg) before Windows ends us
        log_only('bridge path: %s: stopping the engine' % event)
        closed.append(event)
        stop.set()
        getattr(runner, 'kill', lambda: None)()   # D1: an encoder test still running ends through its handle
        ended.wait(CLOSE_WAIT_S)
    if console_close is None:
        console_close = (lambda on_close: (lambda: None)) if simulated else install_console_close
    remove_close = console_close(on_close)   # review 28 D1: before the first ffmpeg of the run (the encoder test)
    try:
        if prewarm and (prewarm_run is not None or not simulated):   # before the engine, after the identity request
            try:
                settings, prewarm_row = choose_settings(up, opts, dll or 'simulated.dll', ffmpeg or 'ffmpeg.exe',
                                                        mode, say, log_only, log_path, runner, stopped=stop.is_set,
                                                        other_encoder=(lambda enc: second_encoder(enc, video_cards(),
                                                                                                  dlls))
                                                        if hardware_check else None)
                reporter.spare_capture = settings.capture == SPARE_CAPTURE and not opts.get('capture')
            except BridgeError as e:      # F4: the encoder test failed on a PC with no NVIDIA or AMD card
                cards = video_cards() if hardware_check and str(e) != PREWARM_STOPPED_TEXT else None
                problem = None if cards is None else card_problem(cards, dlls, tried=True)
                if problem:
                    log_only('bridge path: encoder test failed, video cards %s: %s' % (cards, e))
                    raise BridgeError(problem) from None
                raise
        else:
            prewarm_row = dict(result='off' if not prewarm else 'skipped (simulated run)')
            if not prewarm:
                log_only('bridge path: %s=off (test switch): no encoder test before the goggles' % PREWARM_ENV)
        say('%s: %s at %d fps, %d Mbps, %s + %s. %s'
            % (device_profiles.lookup(dev.get('code')).name if dev.get('code') else
               'Goggles 2 / Integra (by USB layout)', 'picture' if not opts['seconds'] else
               '%d s picture' % opts['seconds'], settings.fps, settings.bitrate_mbps, settings.capture,
               settings.encoder, 'Reads the identity first; only ZV900 / ZV901 get the picture.'))
        log_only('bridge path: device %s (%s) port %s; goggles-bridge %s at %s; settings %s; log %s'
                 % (dev.get('bus_name'), dev.get('instance_id'), dev.get('port'), upstream_commit(up.root), up.root,
                    settings, log_path))
        engine = holder['engine'] = up.engine.BridgeEngine(settings, log_path, **kw)
    except BaseException:                 # the encoder test failed or was stopped: the handler goes with the run
        stop.set()
        ended.set()
        remove_close()
        raise

    def reminders():
        while not stop.is_set():
            reporter.remind()
            stop.wait(1.0)
    threading.Thread(target=reminders, daemon=True).start()
    stopped = False                       # the person pressed Ctrl+C / Stop
    try:
        engine.run()
        if opts['seconds'] and not closed and not factory.state['refused']:
            say(SECONDS_STOP_TEXT % opts['seconds'])   # the run ended by --bridge-seconds: say so, as Ctrl+C does
    except KeyboardInterrupt:
        stop.set()
        stopped = True
        say(STOP_TEXT)
    except Goggles3Answered as e:
        if closed:                        # the window is being closed: refused, never the start of another path
            raise IdentityRefused(str(e)) from None
        raise
    except Refused:
        raise
    except FrameTooLarge as e:
        raise BridgeError(str(e)) from None
    except up.session.SessionError as e:
        raise BridgeError('%s\n  Nothing else was sent to them.' % e) from None
    except RuntimeError as e:
        if 'exceed the size limit' in str(e):
            raise BridgeError('%s (--bridge-bitrate-mbps=16).' % e) from None
        cards = video_cards() if hardware_check and str(e).startswith(CAPTURE_ENDED) else None
        problem = None if cards is None else card_problem(cards, dlls, tried=True, sent=True)
        if problem:                       # F4: no test encode ran (switch off)
            log_only('bridge path: %s; video cards %s' % (e, cards))
            raise BridgeError(problem) from None
        hint = capture_ended_hint(str(e), getattr(settings, 'capture', None))
        raise BridgeError('%s\n  %s' % (e, hint) if hint else str(e)) from None
    finally:
        stop.set()
        ended.set()
        remove_close()
    if factory.state['refused']:          # the engine swallowed the refusal: the run still ends with it
        kind = factory.state['refused_as']
        if kind is Goggles3Answered and (stopped or closed):   # F3: a stop is a stop, no hand-over after it
            kind = IdentityRefused
        raise kind(factory.state['refused'])
    return reporter.summary
