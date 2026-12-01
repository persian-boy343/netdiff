import json, os, re, socket, subprocess, sys
from datetime import datetime, timezone

BASE = os.path.dirname(os.path.abspath(__file__))
BASELINE_FILE = os.path.join(BASE, "last_scan.json")
PORTS = [22, 80, 443, 445, 3389, 8080]

def get_local_subnet():
    try:
        out = subprocess.check_output(["ip", "-o", "-4", "addr", "show", "scope", "global"], text=True, timeout=5)
        for line in out.strip().splitlines():
            parts = line.split()
            if "inet" in parts:
                cidr = parts[parts.index("inet") + 1]
                ip_str, prefix = cidr.split("/")
                octets = [int(x) for x in ip_str.split(".")]
                if prefix == "24":
                    return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
                return cidr
    except Exception:
        pass
    return "172.18.0.0/24"

def get_neighbors():
    hosts = {}
    try:
        out = subprocess.check_output(["ip", "neigh", "show"], text=True, timeout=5)
        for line in out.splitlines():
            m_ip = re.search(r"^(\d+\.\d+\.\d+\.\d+)", line.strip())
            if not m_ip:
                continue
            ip = m_ip.group(1)
            m_mac = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", line)
            mac = m_mac.group(1).lower() if m_mac else "unknown"
            hosts[ip] = {"ip": ip, "mac": mac, "open_ports": []}
    except Exception:
        pass
    return hosts

def ping_sweep_24(subnet):
    m = re.match(r"^(\d+\.\d+\.\d+)\.0/24$", subnet)
    if not m:
        return []
    prefix = m.group(1)
    alive = []
    for i in range(1, 255):
        target = f"{prefix}.{i}"
        try:
            res = subprocess.run(["ping", "-c", "1", "-W", "1", target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
            if res.returncode == 0:
                alive.append(target)
        except Exception:
            pass
    return alive

def scan_ports_socket(ip, ports=PORTS, timeout=0.4):
    open_ports = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                open_ports.append(port)
    return open_ports

def scan_network():
    subnet = get_local_subnet()
    print(f"[*] Detecting active hosts on {subnet}...")
    hosts = get_neighbors()
    if not hosts:
        for ip in ping_sweep_24(subnet):
            hosts[ip] = {"ip": ip, "mac": "unknown", "open_ports": []}
    after = get_neighbors()
    for ip, info in after.items():
        if ip in hosts and hosts[ip]["mac"] == "unknown" and info["mac"] != "unknown":
            hosts[ip]["mac"] = info["mac"]
    for ip in list(hosts.keys()):
        hosts[ip]["open_ports"] = scan_ports_socket(ip)
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "subnet": subnet,
        "hosts": dict(sorted(hosts.items(), key=lambda x: [int(p) for p in x[0].split(".")])),
    }

def load_baseline():
    if not os.path.exists(BASELINE_FILE):
        return None
    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None

def save_baseline(data):
    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def print_diff(old_data, new_data):
    old_h = old_data.get("hosts", {})
    new_h = new_data.get("hosts", {})
    added = [ip for ip in new_h if ip not in old_h]
    removed = [ip for ip in old_h if ip not in new_h]
    changes = []
    for ip in sorted(set(old_h) & set(new_h), key=lambda x: [int(p) for p in x.split(".")]):
        op = set(old_h[ip].get("open_ports", []))
        np = set(new_h[ip].get("open_ports", []))
        if op != np:
            changes.append((ip, sorted(np - op), sorted(op - np)))
    if not added and not removed and not changes:
        print("[*] No network changes detected since last scan.")
        return
    for ip in added:
        print(f"\033[92m[+] NEW HOST: {ip} (MAC: {new_h[ip][\"mac\"]}) Ports: {new_h[ip][\"open_ports\"]}\033[0m")
    for ip in removed:
        print(f"\033[91m[-] OFFLINE HOST: {ip} (MAC: {old_h[ip][\"mac\"]})\033[0m")
    for ip, opened, closed in changes:
        if opened:
            print(f"\033[93m[+] NEW OPEN PORTS on {ip}: {opened}\033[0m")
        if closed:
            print(f"\033[93m[-] CLOSED PORTS on {ip}: {closed}\033[0m")

def main():
    new_data = scan_network()
    old_data = load_baseline()
    print(f"[+] Found {len(new_data[\"hosts\"])} host(s) on {new_data[\"subnet\"]}:")
    for ip, info in new_data["hosts"].items():
        print(f"    IP: {ip} | MAC: {info[\"mac\"]} | Ports: {info[\"open_ports\"]}")
    if old_data is None:
        print("[+] First scan completed. Baseline saved.")
    else:
        print_diff(old_data, new_data)
    save_baseline(new_data)
    print(f"[*] Scan results saved to {BASELINE_FILE}.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted.")
        sys.exit(1)
