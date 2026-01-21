#!/usr/bin/env python3
import socket
from scapy.all import IP

# Set up the server's IP and port
IP_A = "0.0.0.0"  # Bind to all interfaces
PORT = 9090
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((IP_A, PORT))

print(f"Server listening on {IP_A}:{PORT}")

while True:
    # Receive data from the UDP socket
    data, (ip, port) = sock.recvfrom(2048)
    print(f"{ip}:{port} --> {IP_A}:{PORT}")
    
    # Cast the received data into an IP packet
    pkt = IP(data)
    print(f"Inside: {pkt.src} --> {pkt.dst}")
