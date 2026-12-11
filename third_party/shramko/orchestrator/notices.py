"""User-facing notices of Shramko Goggles Link (contract 1 of train 1).

Texts by lane t1-c, rewritten by lane t1-f in the calm voice of the tone brief (R40): plain ASCII,
one short notice on view, everything else on the details page. Lane t1-a only imports and prints
them. Importing this module must print nothing and have no side effects. Not legal advice.
{version} is filled by the caller; START also has {url} (the details page).
"""

# Printed on every start, before any packet or write to the goggles. Asks nothing (no typed
# answer, no pause): using the program means accepting the terms in line 3. At most 6 lines
# (lines 5-6: the daily update check, contract 6),
# each fits a 120-column Windows console. The launcher logs its SHA-256 with the version.
START = """\
Shramko Goggles Link {version}. Works with DJI Goggles 3.
It uses the goggles' service mode until power-off; close the program and they return to the DJI screen by themselves.
Free and open source (AGPL-3.0), not affiliated with DJI, provided as is; you use it at your own risk.
How it works and what to know: {url}
Once a day this program asks GitHub whether a newer version exists. Nothing about you or your goggles is sent.
To switch this off, start it with --no-update-check."""

# AGPL section 5(d) notice and source link.
ABOUT = """\
Shramko Goggles Link {version}
Copyright (c) 2026 Andrii Shramko and contributors.

Includes goggles-bridge (Ammaar-Alam, GPL-3.0), toolya and natartos
(grom-labs, AGPL-3.0) and Eyepiece (zuim, AGPL-3.0). The installer bundles
FFmpeg and adb from Android SDK Platform-Tools (Google); see THIRD_PARTY.md
and the licenses folder.

This program comes with ABSOLUTELY NO WARRANTY. It is free software: you can
redistribute it and/or modify it under the terms of the GNU Affero General
Public License as published by the Free Software Foundation, either version 3
of the License, or (at your option) any later version.

Source code of this exact version:
https://github.com/AndriiShramko/shramko-goggles-link/tree/v{version}

Unofficial. Not affiliated with or endorsed by DJI. DJI and DJI Goggles are
trademarks of their owner.
"""

# Printed after --uninstall finished.
UNINSTALL_DONE = """\
Uninstall finished: the receiver files were removed from the goggles.
SELinux was set back to enforcing if this program found it permissive;
if that could not be done safely, the recovery steps were printed above.
Debugging and root last until the goggles are powered off: switch them
off and on now to end that session. A WinUSB driver set up on your PC stays
until --restore-usb.
If anything still looks wrong, the recovery steps are on the details page:
https://drony-bydgoszcz.flyreelstudio.eu/en/dji-goggles/safety/
"""

# Recovery order: power-cycle, --uninstall, DJI Assistant 2 reflash, DJI support.
RECOVERY = """\
To bring the goggles back, in this order:
  1. Power-cycle the goggles (hold the power button, switch off, switch on).
  2. Run the program with --uninstall to remove our files from the goggles.
  3. Reflash the goggles firmware with DJI Assistant 2.
  4. Contact DJI support.
"""

# Train 1.3.1, contract 4: one running copy per PC. A second copy prints one of these and exits
# with rc 3; it never touches USB, adb or the goggles.
ALREADY_RUNNING = """\
Shramko Goggles Link is already running in another window. This window does
nothing and closes by itself. To stop the picture, close the other window.
"""

UNINSTALL_WAITS = """\
Shramko Goggles Link is still running in another window. Close that window;
the removal starts here by itself as soon as it is closed.
"""

# The --uninstall wait ended (10 minutes or Ctrl+C) while the other copy still runs: nothing was removed.
UNINSTALL_NOT_DONE = """\
Nothing was removed, because the other window is still open. Close that
window, then start the removal again.
"""

# Contract 2 + 4: the bridge ended by Back on the goggles; the launcher stops cleanly with rc 0.
BACK_STOPPED = """You pressed Back on the goggles: the picture has stopped and the goggles go back
to their own menu; their own screen comes back in about 15 seconds. To show
the screen again, start Shramko Goggles Link again.
"""

# Printed once at a stream start with --goggles-buttons (experimental in 1.3.1); {issues} is the
# launcher's ISSUES address.
BUTTONS_EXPERIMENTAL = """\
--goggles-buttons is experimental: pressing the goggles buttons by finger and
the power button during the picture have not been tried on real goggles yet.
If the goggles do not react to their buttons, close this program on the PC:
that frees them at once. An unplugged USB cable frees them in about a minute,
and while this program stays open it takes them again when the cable is back.
Please tell us how it worked: {issues}
"""

# {mode} is filled by the caller: --selfcheck, --restore-usb or --scan-report.
BUSY_OTHER_MODE = """\
Shramko Goggles Link is running in another window, so {mode} was not
started. Close that window first.
"""

__all__ = ['ABOUT', 'ALREADY_RUNNING', 'BACK_STOPPED', 'BUSY_OTHER_MODE', 'BUTTONS_EXPERIMENTAL', 'RECOVERY', 'START', 'UNINSTALL_DONE',
           'UNINSTALL_NOT_DONE', 'UNINSTALL_WAITS']
