# Vista on Goggles 3

Show the picture from a Caddx Vista or DJI Air Unit V1 on DJI Goggles 3.

The Vista stays paired to the V1 goggles over its own radio. Both goggles plug into a Mac with their own USB cables. The Mac takes the H.264 the V1 has already decoded and sends it to a receiver on the Goggles 3. The two goggles are not plugged into each other, and the Goggles 3 is not receiving the Vista radio.

This is the path that was run live: 1280×720 H.264, about 60 frames per second, displayed on the Goggles 3 panels.

## Next: direct USB-C between the goggles

A later version is meant to drop the Mac from the picture path: one USB-C cable from the V1 goggles into the Goggles 3, with the Vista still paired to the V1 over radio. That is not implemented here, and it is not working yet.

The current receiver listens only on localhost inside the Goggles 3, which the Mac reaches with an adb forward. A cable from the V1 cannot use that forward. The V1 USB port also stayed in device role in the captured boot log, so it has not been shown to power or enumerate the Goggles 3. The next test is to arm the Goggles 3 receiver on its RNDIS address, switch the V1 port to host, and only then move the cable. Until that test passes, keep using the two-cable Mac setup below.

## What you need

- A Mac
- DJI FPV Goggles V1, paired to the Vista, with the Vista powered and linked
- DJI Goggles 3 on firmware 01.00.1600
- Two USB cables, both into the Mac
- [adb](https://developer.android.com/tools/adb): `brew install android-platform-tools`
- Python 3 and pyusb: `python3 -m pip install pyusb`

## Run

```sh
python3 relay_engine.py status
python3 relay_engine.py start
python3 relay_engine.py stop
```

`start` installs the Goggles 3 receiver if it is not already listening, copies the tap to the V1, and streams. The V1's own screen goes blank while the tap is held. `stop` starts that screen again and asks the Goggles 3 receiver to exit.

Press Stop, or Ctrl+C, before unplugging. Unplugging is safe either way: the Goggles 3 watchdog puts its own screen back within about a minute.

## What it will not do

- It will not make the Goggles 3 demodulate the Vista radio.
- It does not yet work with one USB-C cable from the V1 into the Goggles 3. That is the direct-link work described above. Use two cables into the Mac for now.
- It does not show the picture on DJI Goggles 2 or Goggles Integra, rooted or not. See below.
- If the Goggles 3 was left in Tinkerglass USB mode, power it off and on before starting. This program will say so instead of fighting that mode.

## Goggles 2

DJI Goggles 2 (ZV900) is a different goggle from the V1 and from Goggles 3. Plugging it in, including when it is rooted and shows up in adb, does not make this relay send or receive video on it.

`start` will not copy the V1 tap to it, will not install the Goggles 3 receiver on it, and will not send it the service-mode command that turns on adb. Goggles Integra (ZV901) is treated the same way. The two models share USB id `2ca3:0020` with Goggles 3, so unplug them before starting the Goggles 3 path. `status` names them and does nothing else to them.

Root is not the missing piece. The tap reads `/dev/dmi_media_video` on the V1 goggles, which is where a paired Vista is decoded. Goggles 2 do not pair with a Vista. The receiver installed here checks `ro.product.device` and accepts only `e3t_zv902`.

Stock Goggles 2 can show a computer picture only while More > DJI Virtual Flight is on the screen, using Shramko's separate Goggles 2 path and [goggles-bridge](https://github.com/fpv-wtf/goggles-bridge) (not included in this repo). That path is Windows-only in the vendored code, it has not been run against a Goggles 2 here, and a frame over 56 KB can leave the Goggles 2 screen black until a power cycle. Vista frames from the V1 are often larger than that, so this program does not forward them.

## What gets installed on the goggles

On the Goggles 3, the first start runs the Shramko Goggles Link receiver installer from `third_party/shramko`. That puts the Eyepiece bridge and its loader under `/vendor/natartos`, turns SELinux permissive for the session, and listens on `127.0.0.1:42420`. The Mac forwards that port. Root ADB stays on until the Goggles 3 is powered off.

On the V1, it copies `payload/v1_tap` to `/data/local/tmp` and stops `dji_glasses` only while streaming. The tap reads the goggles' own clear H.264 re-encode. It does not transmit.

## Licenses

The relay program and `src/v1_tap.c` are AGPL-3.0-or-later. See `LICENSE`.

`third_party/shramko` is Shramko Goggles Link by Andrii Shramko and contributors, also AGPL-3.0-or-later. Upstream: https://github.com/AndriiShramko/shramko-goggles-link. The files here are the Mac installer and the Goggles 3 receiver it installs. Do not strip that copyright. The corresponding source for the receiver binaries is that upstream repository.
