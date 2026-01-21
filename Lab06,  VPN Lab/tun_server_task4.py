#!/usr/bin/env python3
import os
import fcntl
import struct
import socket
from scapy.all import IP

# Constants for TUN interface
TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

# Create the TUN interface
tun = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack('16sH', b'servtun%d', IFF_TUN | IFF_NO_PI)  # Name interface as 'servtun0'
ifname_bytes = fcntl.ioctl(tun, TUNSETIFF, ifr)
ifname = ifname_bytes.decode('UTF-8')[:16].strip("\x00")
print(f"Interface Name: {ifname}")

# Configure the TUN interface (assign IP and bring it up)
os.system(f"ip addr add 192.168.60.1/24 dev {ifname}")
os.system(f"ip link set dev {ifname} up")

# Enable socket to receive UDP packets
IP_A = "0.0.0.0"  # Listen on all interfaces
PORT = 9090
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((IP_A, PORT))

print(f"Server listening on {IP_A}:{PORT}")

while True:
    # Receive data from UDP socket
    data, (ip, port) = sock.recvfrom(2048)
    print(f"{ip}:{port} --> {IP_A}:{PORT}")

    # Treat data as an IP packet
    pkt = IP(data)
    print(f"Received packet: {pkt.src} --> {pkt.dst}")

    # Write the packet to the TUN interface
    os.write(tun, data)
    print(f"Packet written to TUN interface: {ifname}")
