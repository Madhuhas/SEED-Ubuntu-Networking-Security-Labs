from scapy.all import *

# Create an IP object and set the source and destination IP addresses
a = IP(src='192.168.1.100', dst='10.0.2.3')

# Create an ICMP object
b = ICMP()

# Combine the IP and ICMP objects to form a packet
p = a/b

# Send the packet
send(p)
print("Sent 1 packet.")
