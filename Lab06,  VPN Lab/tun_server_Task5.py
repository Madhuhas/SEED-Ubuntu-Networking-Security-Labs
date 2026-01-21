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
ifr = struct.pack('16sH', b'servtun%d', IFF_TUN | IFF_NO_PI)  # Name the interface 'servtun0'
ifname_bytes = fcntl.ioctl(tun, TUNSETIFF, ifr)
ifname = ifname_bytes.decode('UTF-8')[:16].strip("\x00")
print(f"Interface Name: {ifname}")

# Configure the TUN interface
os.system(f"ip addr add 192.168.60.1/24 dev {ifname}")
os.system(f"ip link set dev {ifname} up")

# Create UDP socket for communication with client
IP_A = "0.0.0.0"
PORT = 9090
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((IP_A, PORT))

print(f"Server listening on {IP_A}:{PORT}")

# Monitor both TUN interface and UDP socket
while True:
    ready, _, _ = select.select([tun, sock], [], [])
    for fd in ready:
        # Data from UDP socket (Client --> Server)
        if fd is sock:
            data, (ip, port) = sock.recvfrom(2048)
            pkt = IP(data)
            print(f"From socket <==: {pkt.src} --> {pkt.dst}")

            # Write packet to TUN interface
            os.write(tun, data)
            print("Packet written to TUN interface.")

        # Data from TUN interface (Server --> Client)
        elif fd is tun:
            packet = os.read(tun, 2048)
            pkt = IP(packet)
            print(f"From TUN ==> {pkt.src} --> {pkt.dst}")

            # Send packet back to client via UDP
            sock.sendto(packet, (ip, port))
            print("Packet sent to client.")
