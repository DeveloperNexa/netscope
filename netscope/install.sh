#!/usr/bin/env bash
# Builds and installs the NETSCOPE package on Arch Linux / Arch-based systems.
set -euo pipefail
cd "$(dirname "$0")"
command -v pacman >/dev/null 2>&1 || { echo 'This installer targets Arch Linux (pacman).' >&2; exit 1; }
[[ $EUID -ne 0 ]] || { echo 'Run as your normal user (not root); sudo is requested when needed.' >&2; exit 1; }
sudo pacman -S --needed --noconfirm base-devel
makepkg -si --noconfirm
echo
echo "Done. Open NETSCOPE from the application menu. If you were just added to group 'netscope', log out and in once."
