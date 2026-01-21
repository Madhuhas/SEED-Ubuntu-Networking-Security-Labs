#!/usr/bin/env python3
import fcntl
import struct
import os
import socket

from scapy.all import IP

# TUN Configuration
TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

# Server Configuration
SERVER_IP = "192.168.60.5"  # Replace with the server's IP address
SERVER_PORT = 9090

# Create the TUN interface
tun = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack('16sH', b'tun%d', IFF_TUN | IFF_NO_PI)
ifname_bytes = fcntl.ioctl(tun, TUNSETIFF, ifr)
ifname = ifname_bytes.decode('UTF-8')[:16].strip("\x00")
print(f"Interface Name: {ifname}")

# Configure the TUN interface
os.system(f"ip addr add 192.168.53.99/24 dev {ifname}")
os.system(f"ip link set dev {ifname} up")

# Create UDP socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

print("Client is running. Waiting for packets...")
while True:
    # Read a packet from the TUN interface
    packet = os.read(tun, 2048)
    if packet:
        print("Sending packet through the tunnel...")
        # Encapsulate and send the packet via UDP
        sock.sendto(packet, (SERVER_IP, SERVER_PORT))
