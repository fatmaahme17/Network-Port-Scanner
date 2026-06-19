
from scapy.all import ARP, Ether, srp

def scan_network(ip_range):
    print("\n[+] Scanning Network...\n")

    # ARP Request
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=2, verbose=False)[0]

    devices = []

    for sent, received in result:
        devices.append({
            "ip": received.psrc,
            "mac": received.hwsrc
        })

    print("Active Devices Found:\n")
    print("IP Address\t\tMAC Address")
    print("-----------------------------------------")

    for device in devices:
        print(device["ip"], "\t\t", device["mac"])

    if len(devices) == 0:
        print("No devices found.")


# تشغيل السكريبت
target = input("Enter IP range (example 192.168.1.0/24): ")
scan_network(target)