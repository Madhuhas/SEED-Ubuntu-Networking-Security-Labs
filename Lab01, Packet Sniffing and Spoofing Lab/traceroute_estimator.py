from scapy.all import *

def estimate_distance(destination_ip):
    max_ttl = 30  # maximum number of hops
    for ttl in range(1, max_ttl + 1):
        packet = IP(dst=destination_ip, ttl=ttl) / ICMP()
        reply = sr1(packet, verbose=0, timeout=1)
        if reply is None:
            print(f"{ttl}: No reply")
        elif reply.type == 11:  # Time-to-live exceeded
            print(f"{ttl}: {reply.src}")
        elif reply.type == 0:  # Echo reply (ping reply)
            print(f"Destination {destination_ip} reached in {ttl} hops.")
            return
    print("Maximum TTL reached without receiving destination IP.")

destination_ip = "10.0.2.3" 
estimate_distance(destination_ip)
