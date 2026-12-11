#!/usr/bin/env python3
"""Enable DJI goggles service-mode ADB with one DUML command.

Sends target 0x1b, cmd_set 0x07, cmd_id 0x64, payload 0x01.
That is the public service-mode command used by toolya and OpenDJI.
It does not scan other command IDs. Product 0x0020 is Goggles 3.
Product 0x001f is the V1 goggles.
"""
from __future__ import annotations

import sys
import time

VENDOR_ID = 0x2CA3
PRODUCT_ID = 0x0020
HOST = 0x2A
TARGET = 0x1B
CMD_SET = 0x07
ACK = 0x40

IFACE_CLASS, IFACE_SUBCLASS, IFACE_PROTOCOL = 0xFF, 0x43, 0x01
EP_OUT, EP_IN = 0x04, 0x85


# CRC tables are the DJI DUML ones, byte-identical to toolya's core/src/lib.rs
# (T8: init 0x77; T16: init 0x3692). Table-driven so the output is exact.
_T8 = bytes.fromhex(
    "005ebce2613fdd83c29c7e20a3fd1f419dc3217ffca2401e5f01e3bd3e6082dc237d9fc1421cfea0e1bf5d0380de3c62"
    "bee0025cdf81633d7c22c09e1d43a1ff4618faa427799bc584da3866e5bb5907db856739bae406581947a5fb7826c49a"
    "653bd987045ab8e6a7f91b45c6987a24f8a6441a99c7257b3a6486d85b05e7b98cd2306eedb3510f4e10f2ac2f7193cd"
    "114fadf3702ecc92d38d6f31b2ec0e50aff1134dce90722c6d33d18f0c52b0ee326c8ed0530defb1f0ae4c1291cf2d73"
    "ca947628abf517490856b4ea6937d58b5709ebb536688ad495cb2977f4aa4816e9b7550b88d6346a2b7597c94a14f6a8"
    "742ac896154ba9f7b6e80a54d7896b35"
)
_T16 = [
0x0000, 0x1189, 0x2312, 0x329b, 0x4624, 0x57ad, 0x6536, 0x74bf, 0x8c48, 0x9dc1, 0xaf5a, 0xbed3, 0xca6c, 0xdbe5, 0xe97e, 0xf8f7, 0x1081, 0x0108, 0x3393, 0x221a, 0x56a5, 0x472c, 0x75b7, 0x643e, 0x9cc9, 0x8d40, 0xbfdb, 0xae52, 0xdaed, 0xcb64, 0xf9ff, 0xe876, 0x2102, 0x308b, 0x0210, 0x1399, 0x6726, 0x76af, 0x4434, 0x55bd, 0xad4a, 0xbcc3, 0x8e58, 0x9fd1, 0xeb6e, 0xfae7, 0xc87c, 0xd9f5, 0x3183, 0x200a, 0x1291, 0x0318, 0x77a7, 0x662e, 0x54b5, 0x453c, 0xbdcb, 0xac42, 0x9ed9, 0x8f50, 0xfbef, 0xea66, 0xd8fd, 0xc974, 0x4204, 0x538d, 0x6116, 0x709f, 0x0420, 0x15a9, 0x2732, 0x36bb, 0xce4c, 0xdfc5, 0xed5e, 0xfcd7, 0x8868, 0x99e1, 0xab7a, 0xbaf3, 0x5285, 0x430c, 0x7197, 0x601e, 0x14a1, 0x0528, 0x37b3, 0x263a, 0xdecd, 0xcf44, 0xfddf, 0xec56, 0x98e9, 0x8960, 0xbbfb, 0xaa72, 0x6306, 0x728f, 0x4014, 0x519d, 0x2522, 0x34ab, 0x0630, 0x17b9, 0xef4e, 0xfec7, 0xcc5c, 0xddd5, 0xa96a, 0xb8e3, 0x8a78, 0x9bf1, 0x7387, 0x620e, 0x5095, 0x411c, 0x35a3, 0x242a, 0x16b1, 0x0738, 0xffcf, 0xee46, 0xdcdd, 0xcd54, 0xb9eb, 0xa862, 0x9af9, 0x8b70, 0x8408, 0x9581, 0xa71a, 0xb693, 0xc22c, 0xd3a5, 0xe13e, 0xf0b7, 0x0840, 0x19c9, 0x2b52, 0x3adb, 0x4e64, 0x5fed, 0x6d76, 0x7cff, 0x9489, 0x8500, 0xb79b, 0xa612, 0xd2ad, 0xc324, 0xf1bf, 0xe036, 0x18c1, 0x0948, 0x3bd3, 0x2a5a, 0x5ee5, 0x4f6c, 0x7df7, 0x6c7e, 0xa50a, 0xb483, 0x8618, 0x9791, 0xe32e, 0xf2a7, 0xc03c, 0xd1b5, 0x2942, 0x38cb, 0x0a50, 0x1bd9, 0x6f66, 0x7eef, 0x4c74, 0x5dfd, 0xb58b, 0xa402, 0x9699, 0x8710, 0xf3af, 0xe226, 0xd0bd, 0xc134, 0x39c3, 0x284a, 0x1ad1, 0x0b58, 0x7fe7, 0x6e6e, 0x5cf5, 0x4d7c, 0xc60c, 0xd785, 0xe51e, 0xf497, 0x8028, 0x91a1, 0xa33a, 0xb2b3, 0x4a44, 0x5bcd, 0x6956, 0x78df, 0x0c60, 0x1de9, 0x2f72, 0x3efb, 0xd68d, 0xc704, 0xf59f, 0xe416, 0x90a9, 0x8120, 0xb3bb, 0xa232, 0x5ac5, 0x4b4c, 0x79d7, 0x685e, 0x1ce1, 0x0d68, 0x3ff3, 0x2e7a, 0xe70e, 0xf687, 0xc41c, 0xd595, 0xa12a, 0xb0a3, 0x8238, 0x93b1, 0x6b46, 0x7acf, 0x4854, 0x59dd, 0x2d62, 0x3ceb, 0x0e70, 0x1ff9, 0xf78f, 0xe606, 0xd49d, 0xc514, 0xb1ab, 0xa022, 0x92b9, 0x8330, 0x7bc7, 0x6a4e, 0x58d5, 0x495c, 0x3de3, 0x2c6a, 0x1ef1, 0x0f78
]


def crc8(data: bytes) -> int:
    c = 0x77
    for b in data:
        c = _T8[(c ^ b) & 0xFF]
    return c


def crc16(data: bytes) -> int:
    c = 0x3692
    for b in data:
        c = _T16[(c ^ b) & 0xFF] ^ (c >> 8)
    return c & 0xFFFF


def frame(body: bytes) -> bytes:
    n = len(body) + 6
    hdr = bytes([0x55, n & 0xFF, ((n >> 8) & 0x03) | 0x04])
    hdr += bytes([crc8(hdr)])
    f = hdr + body
    c = crc16(f)
    return f + bytes([c & 0xFF, (c >> 8) & 0xFF])


def make_pkt(dst: int, cmd_set: int, cmd_id: int, payload: bytes, ack: int, seq: int) -> bytes:
    body = bytes([HOST, dst, seq & 0xFF, (seq >> 8) & 0xFF, ack, cmd_set, cmd_id]) + payload
    return frame(body)



def _endpoints(dev):
    cfg = None
    try:
        cfg = dev.get_active_configuration()
    except Exception:
        cfg = next(iter(dev), None)
    if cfg is None:
        return None
    fallback = None
    for itf in cfg:
        if (itf.bInterfaceClass, itf.bInterfaceSubClass, itf.bInterfaceProtocol) != (0xFF, 0x43, 0x01):
            continue
        outs = [ep.bEndpointAddress for ep in itf if not (ep.bEndpointAddress & 0x80)]
        ins = [ep.bEndpointAddress for ep in itf if ep.bEndpointAddress & 0x80]
        if not outs or not ins:
            continue
        pair = (itf, outs[0], ins[0])
        if 0x04 in outs and 0x85 in ins:
            return itf, 0x04, 0x85
        if fallback is None:
            fallback = pair
    return fallback


def _node_labels(dev) -> list[str]:
    """USB string descriptors only. Used to avoid sending service mode to Goggles 2."""
    from goggles2 import _usb_labels
    try:
        return _usb_labels(dev)
    except Exception:
        return []


def enable(product_id: int) -> None:
    import usb.core
    import usb.util
    from goggles2 import GOGGLES2, INTEGRA, kind_of

    devs = list(usb.core.find(find_all=True, idVendor=VENDOR_ID, idProduct=product_id) or [])
    if not devs:
        raise SystemExit(f"no DJI device {VENDOR_ID:04x}:{product_id:04x} on USB")
    chosen = None
    skipped = []
    for dev in devs:
        labels = _node_labels(dev)
        kinds = {kind_of(label) for label in labels}
        if GOGGLES2 in kinds or INTEGRA in kinds:
            skipped.append(labels[0] if labels else f"pid {product_id:#06x}")
            continue
        found = _endpoints(dev)
        if found:
            chosen = (dev, found)
            break
    if skipped and chosen is None:
        shown = ", ".join(skipped)
        raise SystemExit(
            f"Refusing service mode on {shown}. "
            "Goggles 2 and Integra are not sent the adb command."
        )
    if chosen is None:
        raise SystemExit(f"{VENDOR_ID:04x}:{product_id:04x} has no DUML bulk interface")
    dev, (itf, ep_out, ep_in) = chosen
    try:
        if dev.is_kernel_driver_active(itf.bInterfaceNumber):
            dev.detach_kernel_driver(itf.bInterfaceNumber)
    except Exception:
        pass
    usb.util.claim_interface(dev, itf.bInterfaceNumber)
    pkt = make_pkt(TARGET, CMD_SET, 0x64, b"\x01", ACK, 0x2711)
    if pkt.hex() != "550e04662a1b112740076401349d":
        raise SystemExit("DUML self-test failed")
    try:
        dev.write(ep_out, pkt, timeout=1000)
    except Exception as exc:
        print(f"DUML write ended: {type(exc).__name__}: {exc}", flush=True)
        return
    time.sleep(0.3)
    try:
        dev.read(ep_in, 512, timeout=300)
    except Exception:
        pass
    print(f"sent adb-enable to {dev.idVendor:04x}:{dev.idProduct:04x} ep {ep_out:#04x}", flush=True)


if __name__ == "__main__":
    pkt = make_pkt(TARGET, CMD_SET, 0x64, b"\x01", ACK, 0x2711)
    assert pkt.hex() == "550e04662a1b112740076401349d", pkt.hex()
    print("selftest ok")
