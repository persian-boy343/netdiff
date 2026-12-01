import os
import json
import socket
import subprocess
from datetime import datetime

SCAN_FILE = os.path.expanduser("~/netdiff/last_scan.json")

def get_local_subnet():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        parts = local_ip.split('.')
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        return "192.168.1.0/24"

def scan_network():
    subnet = get_local_subnet()
    print(f"[*] Scanning network {subnet}...")
    devices = {}
    nmap_cmd = f"nmap -p 22,80,443,445,3389,8080 --open -T4 {subnet}"
    
    try:
        result = subprocess.run(nmap_cmd, shell=True, capture_output=True, text=True, timeout=60)
        output = result.stdout
        current_ip = None
        current_mac = "Unknown"
        open_ports = []
        
        for line in output.splitlines():
            if "Nmap scan report for" in line:
                if current_ip:
                    devices[current_ip] = {"mac": current_mac, "ports": open_ports}
                parts = line.split()
                current_ip = parts[-1].strip("()")
                current_mac = "Unknown"
                open_ports = []
            elif "MAC Address:" in line:
                parts = line.split()
                if len(parts) >= 3:
                    current_mac = parts[2]
            elif "/tcp" in line and "open" in line:
                port = line.split('/')[0]
                open_ports.append(int(port))
                
        if current_ip:
            devices[current_ip] = {"mac": current_mac, "ports": open_ports}
    except Exception as e:
        print(f"[!] Nmap error: {e}. Using ARP table...")
        arp_out = subprocess.run("arp -a", shell=True, capture_output=True, text=True).stdout
        for line in arp_out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                ip = parts[0].strip("()")
                mac = parts[1] if ":" in parts[1] or "-" in parts[1] else "Unknown"
                if ip and ip != "127.0.0.1":
                    devices[ip] = {"mac": mac, "ports": []}
                    
    return devices

def compare_and_print(old_data, new_data):
    print("\n" + "="*50)
    print(f" Network Diff Report: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*50)
    
    old_ips = set(old_data.keys())
    new_ips = set(new_data.keys())
    
    added_ips = new_ips - old_ips
    removed_ips = old_ips - new_ips
    common_ips = old_ips & new_ips
    
    if added_ips:
        print("\n\033[92m[+] New Devices Added:\033[0m")
        for ip in added_ips:
            print(f"    IP: {ip} | MAC: {new_data[ip]['mac']} | Ports: {new_data[ip]['ports']}")
            
    if removed_ips:
        print("\n\033[91m[-] Devices Offline / Removed:\033[0m")
        for ip in removed_ips:
            print(f"    IP: {ip} | MAC: {old_data[ip]['mac']}")
            
    print("\n\033[94m[*] Existing Devices Changes:\033[0m")
    changes_found = False
    for ip in common_ips:
        old_ports = set(old_data[ip].get('ports', []))
        new_ports = set(new_data[ip].get('ports', []))
        
        new_ports_added = new_ports - old_ports
        ports_closed = old_ports - new_ports
        
        if new_ports_added or ports_closed:
            changes_found = True
            print(f"    IP: {ip} (MAC: {new_data[ip]['mac']})")
            if new_ports_added:
                print(f"      \033[92m New Open Ports: {list(new_ports_added)}\033[0m")
            if ports_closed:
                print(f"      \033[91m Closed Ports: {list(ports_closed)}\033[0m")
                
    if not changes_found and not added_ips and not removed_ips:
        print("    No changes detected in the network.")
    print("="*50 + "\n")

def main():
    if not os.path.exists(os.path.dirname(SCAN_FILE)):
        os.makedirs(os.path.dirname(SCAN_FILE), exist_ok=True)
        
    old_data = {}
    if os.path.exists(SCAN_FILE):
        try:
            with open(SCAN_FILE, 'r') as f:
                old_data = json.load(f)
        except Exception:
            old_data = {}
            
    new_data = scan_network()
    
    if old_data:
        compare_and_print(old_data, new_data)
    else:
        print("\n[+] First scan completed. Baseline saved.")
        for ip, info in new_data.items():
            print(f"    IP: {ip} | MAC: {info['mac']} | Ports: {info['ports']}")
            
    with open(SCAN_FILE, 'w') as f:
        json.dump(new_data, f, indent=4)
    print(f"[*] Scan results saved to {SCAN_FILE}.")

if __name__ == "__main__":
    main()
