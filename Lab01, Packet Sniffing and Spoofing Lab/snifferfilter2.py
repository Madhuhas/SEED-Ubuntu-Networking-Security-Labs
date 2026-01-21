#!/usr/bin/env python3
from scapy.all import *

print("Starting packet sniffing...")

def print_pkt(pkt):
    print("Packet captured:")
    pkt.show()

pkt = sniff(iface='br-909e74932977', filter='tcp and src host 1.2.3.4 and dst port 23', prn=print_pkt)
