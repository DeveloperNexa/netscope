# NETSCOPE 3.1 — Network Penetration Testing Edition

NETSCOPE is a self-contained desktop network assessment and packet-analysis workbench for Arch Linux and Arch-based distributions. Every feature is built in (Python, Qt and scapy): no other program has to be installed or started from a terminal. Use it only on systems and networks you own or have explicit authorization to test.

## Features

- **Dashboard:** live packet capture, traffic and protocol charts, and a **Network Hosts** panel. *Start Capture* also runs a built-in ARP sweep of the selected interface's local network (private /24 only, authorization asked once per network). *Scan common ports* checks about 100 common TCP ports on the selected (or all discovered) hosts with a built-in connect checker.
- **Packet Lens:** packet table, filtering, and endpoint/protocol/DNS/port summaries.
- **Capture Lab:** *Open Capture* (PCAP/PCAPNG import), *Live Decode* (real-time decoding of the running capture; display filters such as `dns`, `tcp and port == 443`, `ip.addr == 10.0.0.5`), and *Images* (images recognized in visible payloads).
- **ARP Shield:** defensive alert when an observed ARP reply changes an IP-to-MAC mapping (heuristic, not proof of an attack).
- **Record Session:** writes the traffic to a PCAPNG file in `~/.netscope/captures`.

## Important distinction: sniffing, active testing, and MITM

Live capture is passive. The ARP sweep and port check are active probes and ask for confirmation. NETSCOPE does **not** perform ARP spoofing, MITM interception, credential collection, authentication bypass, packet injection, or TLS/HTTPS decryption. HTTPS content stays encrypted.

## Install (Arch Linux)

```bash
chmod +x install.sh
./install.sh
```

This builds the `netscope` package with `makepkg` and installs it with pacman. It adds a menu entry with icon (just click it, no terminal needed) and a `netscope` command. Dependencies are plain Arch packages: `python`, `pyside6`, `python-scapy`, `libcap`, `xcb-util-cursor`.

## Capture permission

The window always runs as a normal program, with no special privileges. Only packet capture, recording and the ARP sweep run in a small helper (`capture_helper.py`) started with a private copy of the Python interpreter (`/usr/lib/netscope/python-cap`) that holds `cap_net_raw,cap_net_admin` and is executable only by the group `netscope`. The installer adds the user who ran `sudo` to that group and NETSCOPE uses it immediately (no log-out). If capture permission is still missing, the app shows a **Grant access** button: it asks for your password once and adds you to the group. Manual alternative: `sudo gpasswd -a USERNAME netscope`. A pacman hook refreshes the copy whenever `python` is upgraded; the system Python is never modified.

Without membership of the group the app still starts, but capture, recording and host discovery show a clear permission message.

## Run

Open **NETSCOPE** from the application menu, or run `netscope`. Crash details are written to `~/.netscope/crash.log`.
For development, `./run.sh` starts it from this folder (needs capture permission, e.g. `sudo -E ./run.sh` on a test machine).

## Usage

1. Select the interface in the top bar.
2. Press **Start Capture**. Confirm the authorization prompt to let host discovery run; hosts appear in *Network Hosts*.
3. Select hosts and press **Scan common ports** (asks for confirmation).
4. Use **Packet Lens**, **Capture Lab** (Live Decode) and **ARP Shield** to analyze.
5. Press **Stop**: capture, Live Decode, discovery and the graphs stop together.

## Limitations

- Visibility depends on interface, permissions, network topology, switching, Wi-Fi mode, and encryption.
- HTTPS/TLS payloads are not decrypted; images are recognized only when a complete signature is inside one observed payload (no TCP reassembly).
- The ARP sweep finds hosts on the local Ethernet/Wi-Fi segment only. The port check is a plain TCP connect check (no service version detection).
- Active probes may trigger network alerts; coordinate with the network owner.

## Project identity

**NETSCOPE** — Network Penetration Testing & Defensive Analysis
**Developer:** Nexa Developer
