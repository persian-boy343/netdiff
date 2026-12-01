# NetDiff 🌐

`netdiff` is a professional, lightweight Python utility designed to scan your local area network (LAN), discover active IP addresses, MAC addresses, and open ports, and compare results against previous scans. It highlights changes—such as newly connected devices, offline devices, or newly opened ports—using color-coded terminal output.

---

## Features

- **Local Subnet Detection**: Automatically detects your active local subnet.
- **Port & Device Discovery**: Scans common ports using `nmap` with fallback support.
- **State Comparison**: Compares current network state with the saved JSON baseline (`last_scan.json`).
- **Color-Coded Output**: Instantly spots new devices (Green), offline devices (Red), and port status changes.
- **JSON Persistence**: Automatically updates and stores scan history locally.

---

## Installation

1. Clone or download the repository:
   ```bash
   git clone https://github.com/YOUR_USERNAME/netdiff.git
   cd netdiff
   ```

2. Ensure prerequisites are installed (`nmap` and Python 3):
   ```bash
   sudo apt update && sudo apt install -y nmap python3
   ```

---

## Usage

Run the script using Python 3:
```bash
python3 netdiff.py
```

### Example Output

```text
[*] Scanning network 192.168.1.0/24...

==================================================
 Network Diff Report: 2026-12-01 12:00:00
==================================================

[+] New Devices Added:
    IP: 192.168.1.50 | MAC: AA:BB:CC:DD:EE:FF | Ports: [22, 80]

[-] Devices Offline / Removed:
    IP: 192.168.1.15 | MAC: 11:22:33:44:55:66

[*] Existing Devices Changes:
    IP: 192.168.1.10 (MAC: 00:11:22:33:44:55)
       New Open Ports: [443]
==================================================
```

---

## License

This project is licensed under the MIT License.
