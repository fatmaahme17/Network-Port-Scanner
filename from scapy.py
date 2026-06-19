import tkinter as tk
from tkinter import messagebox, scrolledtext
from scapy.all import ARP, Ether, srp
import socket

# ---------------- NETWORK SCAN ----------------
def scan_network():
    target = entry_range.get()
    output_box.delete(1.0, tk.END)

    if not target:
        messagebox.showerror("Error", "Enter IP range")
        return

    output_box.insert(tk.END, "[+] Scanning Network...\n\n")

    arp = ARP(pdst=target)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=2, verbose=False)[0]

    devices.clear()

    for sent, received in result:
        devices.append(received.psrc)
        output_box.insert(tk.END, f"{received.psrc}  |  {received.hwsrc}\n")

    if not devices:
        output_box.insert(tk.END, "No devices found.\n")


# ---------------- PORT SCAN ----------------
def port_scan():
    ip = entry_ip.get()

    if not ip:
        messagebox.showerror("Error", "Enter target IP")
        return

    output_box.insert(tk.END, f"\n[+] Scanning Ports on {ip}\n\n")

    ports = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445]

    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.3)

        result = sock.connect_ex((ip, port))

        if result == 0:
            output_box.insert(tk.END, f"[OPEN] Port {port}\n")

        sock.close()


# ---------------- UI ----------------
root = tk.Tk()
root.title("Network & Port Scanner")
root.geometry("700x500")
root.config(bg="black")

devices = []

# IP Range
tk.Label(root, text="IP Range:", fg="white", bg="black").pack()
entry_range = tk.Entry(root, width=40)
entry_range.pack()

tk.Button(root, text="Scan Network", command=scan_network, bg="green", fg="white").pack(pady=5)

# Target IP
tk.Label(root, text="Target IP:", fg="white", bg="black").pack()
entry_ip = tk.Entry(root, width=40)
entry_ip.pack()

tk.Button(root, text="Scan Ports", command=port_scan, bg="blue", fg="white").pack(pady=5)

# Output box
output_box = scrolledtext.ScrolledText(root, width=80, height=20, bg="black", fg="lime")
output_box.pack(pady=10)

root.mainloop()