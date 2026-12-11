#!/usr/bin/env python3
"""Tell DJI Goggles 2 and Integra apart from the devices this relay uses.

Goggles 2 (ZV900) and Goggles Integra (ZV901) share USB product id 0x0020 with
Goggles 3. Rooting them does not make them a V1 video source and does not make
them a Goggles 3 display. This module only classifies names. It never sends a
DUML packet and never copies a file.
"""
from __future__ import annotations

import re

GOGGLES2 = "goggles2"
INTEGRA = "integra"
GOGGLES3 = "goggles3"
V1 = "v1"
OTHER = "other"

_G3 = re.compile(r"zv902|goggles\s*3(?!\d)")
_INTEGRA = re.compile(r"zv901|integra")
_G2 = re.compile(r"zv900|goggles\s*2(?!\d)")
_V1 = re.compile(r"wm150|full_pigeon_wm150")


def kind_of(text: str | None) -> str:
    """Classify one USB or adb product string. Goggles 3 is checked before Goggles 2."""
    raw = (text or "").lower()
    if _G3.search(raw):
        return GOGGLES3
    if _INTEGRA.search(raw):
        return INTEGRA
    if _G2.search(raw):
        return GOGGLES2
    if _V1.search(raw):
        return V1
    return OTHER


def adb_block(products: list[str | None]) -> str | None:
    """Goggles 2 or Integra in adb, unless a Goggles 3 is also in adb."""
    kinds = {kind_of(product) for product in products}
    if GOGGLES3 in kinds:
        return None
    if GOGGLES2 in kinds:
        return GOGGLES2
    if INTEGRA in kinds:
        return INTEGRA
    return None


def should_skip_service_mode(labels: list[str]) -> bool:
    """True when any name on this USB node is Goggles 2 or Integra.

    Service mode (DUML 0x64) is the Goggles 3 / V1 adb command. It is not sent
    to a node that names itself as one of these.
    """
    return any(kind_of(label) in (GOGGLES2, INTEGRA) for label in labels)


def refusal(kind: str) -> str:
    name = "DJI Goggles Integra (ZV901)" if kind == INTEGRA else "DJI Goggles 2 (ZV900)"
    return (
        f"{name} is connected. This program does not send video to it and does not "
        "install anything on it.\n"
        "Rooting it and plugging it in does not change that. The working picture path "
        "is the V1 goggles (full_pigeon_wm150_gls) into Goggles 3 (e3t_zv902). "
        "The V1 tap reads /dev/dmi_media_video on those V1 goggles. Goggles 2 do not "
        "pair with a Vista, and the Goggles 3 receiver is not installed on any other model.\n"
        "Stock Goggles 2 can show a PC picture only from More > DJI Virtual Flight, "
        "through a different program (goggles-bridge, not included here). That path "
        "is Windows-only in the vendored code, it has not been run on a Goggles 2 here, "
        "and a frame over 56 KB can leave the screen black until the goggles are "
        "power-cycled. Vista frames from the V1 are often larger than that, so they "
        "are not forwarded.\n"
        "Unplug Goggles 2 or Integra before starting. They use the same USB id as "
        "Goggles 3, and this program will not guess which one may receive service mode."
    )


def _usb_labels(dev) -> list[str]:
    """Product strings from a DJI node. String descriptors only; no interface claim."""
    import usb.util

    indexes: list[int] = []
    if getattr(dev, "iProduct", 0):
        indexes.append(int(dev.iProduct))
    if 2 not in indexes:
        indexes.append(2)
    old = getattr(dev, "default_timeout", None)
    labels: list[str] = []
    try:
        if old is not None:
            dev.default_timeout = 300
        for index in indexes:
            try:
                text = usb.util.get_string(dev, index)
            except Exception:
                continue
            if text:
                labels.append(str(text))
    finally:
        if old is not None:
            dev.default_timeout = old
    return labels


def describe_usb() -> list[dict]:
    """DJI USB nodes whose names we could read. Empty when pyusb or a device is missing."""
    try:
        import usb.core
    except ImportError:
        return []
    try:
        found = usb.core.find(find_all=True, idVendor=0x2CA3) or []
        devs = list(found)
    except Exception:
        return []
    rows = []
    for dev in devs:
        try:
            labels = _usb_labels(dev)
        except Exception:
            continue
        kind = OTHER
        for label in labels:
            got = kind_of(label)
            if got != OTHER:
                kind = got
                break
        rows.append({
            "product_id": int(dev.idProduct),
            "kind": kind,
            "labels": labels,
        })
    return rows


def _self_test() -> None:
    cases = {
        "e3t_zv902": GOGGLES3,
        "Goggles3-987654321ABCDEF": GOGGLES3,
        "E3T ZV902": GOGGLES3,
        "Goggles2-987654321ABCDEF": GOGGLES2,
        "E3T ZV900": GOGGLES2,
        "e3t_zv900": GOGGLES2,
        "DJI Goggles 2": GOGGLES2,
        "ZV901": INTEGRA,
        "DJI Goggles Integra": INTEGRA,
        "full_pigeon_wm150_gls": V1,
        "BULK Interface": OTHER,
        "": OTHER,
    }
    for text, want in cases.items():
        got = kind_of(text)
        if got != want:
            raise SystemExit(f"kind_of({text!r}) = {got}, want {want}")
    if not should_skip_service_mode(["BULK Interface", "Goggles2-ABC"]):
        raise SystemExit("Goggles 2 node was not skipped")
    if should_skip_service_mode(["BULK Interface", "Goggles3-ABC"]):
        raise SystemExit("Goggles 3 node was skipped")
    if adb_block(["e3t_zv900"]) != GOGGLES2:
        raise SystemExit("adb Goggles 2 was not blocked")
    if adb_block(["e3t_zv900", "e3t_zv902"]) is not None:
        raise SystemExit("Goggles 3 in adb should keep the normal path")
    text = refusal(GOGGLES2)
    if "does not install" not in text or "56 KB" not in text or "Rooting" not in text:
        raise SystemExit("refusal text lost the constraint")
    print("goggles2 self-test ok")


if __name__ == "__main__":
    _self_test()
