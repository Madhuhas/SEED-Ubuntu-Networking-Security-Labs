#!/usr/bin/env python3
from scapy.all import *

def print_pkt(pkt):
    print("Packet captured:")
    pkt.show()

print("Sniffing on interface: br-909e74932977")
pkt = sniff(iface='br-909e74932977', filter='net 128.230.0.0/16', prn=print_pkt, store=0, count=10)
print("Sniffing completed.")
