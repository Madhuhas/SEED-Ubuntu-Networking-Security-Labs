#!/usr/bin/env python3
from scapy.all import *

def print_pkt(pkt):
    print("Packet captured:")
    pkt.show()

pkt = sniff(iface='br-909e74932977', filter='icmp', prn=print_pkt, count=10)
