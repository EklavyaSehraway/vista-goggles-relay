#!/bin/bash
cd "$(dirname "$0")"
if ! python3 -c "import usb" 2>/dev/null; then
  python3 -m pip install --user pyusb || exit 1
fi
exec python3 relay_engine.py start
