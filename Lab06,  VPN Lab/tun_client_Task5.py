#!/usr/bin/env python3
import os
import fcntl
import struct
import socket
import select
from scapy.all import IP

# Constants for TUN interface
TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

# Create the TUN interface
tun = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack('16sH', b'clienttun%d', IFF_TUN | IFF_NO_PI)  # Name the interface 'clienttun0'
ifname_bytes = fcntl.ioctl(tun, TUNSETIFF, ifr)
ifname = ifname_bytes.decode('UTF-8')[:16].strip("\x00")
print(f"Interface Name: {ifname}")

# Configure the TUN interface
os.system(f"ip addr add 192.168.53.99/24 dev {ifname}")
os.system(f"ip link set dev {ifname} up")

# Create UDP socket for communication with server
SERVER_IP = "192.168.60.5"  # Replace with your server's IP address
SERVER_PORT = 9090
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

print(f"Client is set up to send packets to {SERVER_IP}:{SERVER_PORT}")

# Monitor both TUN interface and UDP socket
while True:
    ready, _, _ = select.select([tun, sock], [], [])
    for fd in ready:
        # Data from UDP socket (Server --> Client)
        if fd is sock:
            data, (ip, port) = sock.recvfrom(2048)
            pkt = IP(data)
            print(f"From socket <==: {pkt.src} --> {pkt.dst}")

            # Write packet to TUN interface
            os.write(tun, data)
            print("Packet written to TUN interface.")

        # Data from TUN interface (Client --> Server)
        elif fd is tun:
            packet = os.read(tun, 2048)
            pkt = IP(packet)
            print(f"From TUN ==> {pkt.src} --> {pkt.dst}")

            # Send packet to server via UDP
            sock.sendto(packet, (SERVER_IP, SERVER_PORT))
            print("Packet sent to server.")
