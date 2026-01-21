from scapy.all import *

# Function to send spoofed ICMP echo reply
def send_echo_reply(pkt):
    if pkt[ICMP].type == 8:  # Check if the packet is an ICMP echo request
        ip_layer = pkt[IP]
        icmp_layer = pkt[ICMP]
        
        # Create new IP and ICMP echo reply
        spoofed_reply = IP(src=ip_layer.dst, dst=ip_layer.src) / \
                        ICMP(type=0, id=icmp_layer.id, seq=icmp_layer.seq) / \
                        b'Echo Reply'
        
        send(spoofed_reply)
        print(f"Sent fake reply to: {ip_layer.src}")

# Sniff ICMP packets and call the send_echo_reply function
sniff(filter="icmp", prn=send_echo_reply)
