#!/bin/sh
# NETSCOPE launcher. The window always runs as a normal program (normal Python, normal user).
# Packet capture runs in a small helper (/usr/lib/netscope/capture_helper.py) that main.py starts itself
# with the capture-enabled interpreter when this user is in group "netscope".
mkdir -p "$HOME/.netscope"
export PYTHONDONTWRITEBYTECODE=1
exec /usr/bin/python3 /usr/lib/netscope/main.py "$@" 2>>"$HOME/.netscope/stderr.log"
