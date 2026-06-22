import socket
import ipaddress
import argparse
import requests
from concurrent.futures import ThreadPoolExecutor
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

def get_args():
    parser = argparse.ArgumentParser(description="Network Scanner")
    parser.add_argument("--target", help="Target subnet e.g. 192.168.1.0/24")
    parser.add_argument("--ports", help="Ports to scan e.g. 22,80,443", default="22,80,443")
    return parser.parse_args()

def is_local(subnet):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))
    local_ip = s.getsockname()[0]
    s.close()
    local_network = ipaddress.ip_network(local_ip + "/24", strict=False)
    target_network = ipaddress.ip_network(subnet, strict=False)
    return local_network.overlaps(target_network)

def arp_sweep(subnet):
    arp = ARP(pdst=subnet)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp
    result = srp(packet, timeout=2, verbose=False)[0]

    hosts = []
    for sent, received in result:
        hosts.append({"ip": received.psrc, "mac": received.hwsrc})
    return hosts

def icmp_sweep(subnet):
    from scapy.layers.inet import IP, ICMP
    from scapy.sendrecv import sr1

    hosts = []
    for ip in ipaddress.ip_network(subnet, strict=False).hosts():
        ip = str(ip)
        packet = IP(dst=ip) / ICMP()
        reply = sr1(packet, timeout=1, verbose=False)
        if reply:
            hosts.append({"ip": ip, "mac": "N/A"})
    return hosts

def get_local_subnet():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))
    local_ip = s.getsockname()[0]
    s.close()
    subnet = ipaddress.ip_network(local_ip + "/24", strict=False)
    return str(subnet)

def get_hostname(ip):
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except socket.herror:
        return "Unknown"

def get_vendor(mac):
    try:
        url = f"https://api.macvendors.com/{mac}"
        response = requests.get(url, timeout=2)
        if response.status_code == 200:
            return response.text
        return "Unknown"
    except requests.exceptions.RequestException:
        return "Unknown"

def scan_ports(ip, ports):
    open_ports = []
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((ip, port))
        if result == 0:
            open_ports.append(port)
        sock.close()
    return open_ports

def scan_host(host,ports):
    ip = host["ip"]
    mac = host["mac"]
    hostname = get_hostname(ip)
    vendor = get_vendor(mac)
    open_ports = scan_ports(ip,ports)
    return {
         "ip": ip,
        "mac": mac,
        "hostname": hostname,
        "vendor": vendor,
        "ports": open_ports
    }
def print_results(results):
    print("\n" + "="*60)
    for host in results:
        print(f"IP      : {host['ip']}")
        print(f"MAC     : {host['mac']}")
        print(f"Hostname: {host['hostname']}")
        print(f"Vendor  : {host['vendor']}")
        print(f"Ports   : {host['ports']}")
        print("-"*60)

def main():
    args = get_args()
    ports = [int(p) for p in args.ports.split(",")]
    target = args.target if args.target else get_local_subnet()

    print(f"\n[*] Scanning {target}...")

    if is_local(target):
        print("[*] Target is local, using ARP sweep...")
        hosts = arp_sweep(target)
    else:
        print("[*] Target is remote, using ICMP sweep...")
        hosts = icmp_sweep(target)

    print(f"[*] Found {len(hosts)} hosts, scanning...")

    with ThreadPoolExecutor(max_workers=10) as executor:
        results = list(executor.map(lambda h: scan_host(h, ports), hosts))

    print_results(results)

if __name__ == "__main__":
    main()
