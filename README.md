**NETSCOPE** is a desktop-based network penetration testing and defensive analysis tool designed for Arch Linux and Arch-based distributions.

Built with Python, PySide6, and Scapy, NETSCOPE provides a graphical interface for network monitoring, packet analysis, host discovery, port scanning, and ARP activity detection.

## Features

- **Network Dashboard** – Monitor network traffic, protocols, and discovered hosts.
- **Packet Lens** – Analyze captured network packets.
- **Capture Lab** – Capture and inspect network traffic.
- **Host Discovery** – Discover devices connected to your local network.
- **Port Scanner** – Scan commonly used TCP ports.
- **ARP Shield** – Detect suspicious ARP activities.
- **Session Recording** – Save captured traffic for later analysis.
- **Modern GUI** – User-friendly interface powered by PySide6.

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/DeveloperNexa/netscope.git
```

### 2. Open the Project Directory

```bash
cd netscope
```

### 3. Run the Installer

```bash
chmod +x install.sh
sudo ./install.sh
```

### 4. Launch NETSCOPE

```bash
netscope
```

You can also launch NETSCOPE from your desktop application menu if a menu entry is provided by the installer.

## Development Mode

To run NETSCOPE directly from the source directory:

```bash
chmod +x run.sh
./run.sh
```

## Updating NETSCOPE

To update your existing installation:

```bash
cd netscope
git pull
chmod +x install.sh
sudo ./install.sh
```

## Requirements

- Arch Linux or Arch-based distributions.
- Python 3.
- PySide6.
- Scapy.
- Required system dependencies.

## Disclaimer

NETSCOPE is intended for educational purposes, network troubleshooting, authorized penetration testing, and defensive security analysis.

Only use NETSCOPE on networks and systems that you own or have explicit permission to test.

**Developed by Nexa Developer**

GitHub: https://github.com/DeveloperNexa/netscope
