#include <pcap.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

/* This function will be invoked by pcap for each captured packet.
   We can process each packet inside the function. */
void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    struct ip *ip_header;
    struct tcphdr *tcp_header;
    const u_char *data;
    int ip_header_length;
    int tcp_header_length;
    int data_length;

    // Define the Ethernet header length
    int ethernet_header_length = 14;

    // Ensure packet is large enough to contain an IP packet
    if (header->caplen >= (ethernet_header_length + sizeof(struct ip))) {
        ip_header = (struct ip *)(packet + ethernet_header_length);
        ip_header_length = ip_header->ip_hl * 4;

        // Ensure packet is large enough to contain a TCP packet
        if (header->caplen >= (ethernet_header_length + ip_header_length + sizeof(struct tcphdr))) {
            tcp_header = (struct tcphdr *)(packet + ethernet_header_length + ip_header_length);
            tcp_header_length = tcp_header->th_off * 4;

            // Calculate data length and pointer to data section
            data_length = header->caplen -
                          (ethernet_header_length + ip_header_length + tcp_header_length);
            data = packet + ethernet_header_length + ip_header_length + tcp_header_length;

            // Print IP and TCP header information
            printf("Source IP: %s\n", inet_ntoa(ip_header->ip_src));
            printf("Destination IP: %s\n", inet_ntoa(ip_header->ip_dst));
            printf("Source Port: %d\n", ntohs(tcp_header->source));
            printf("Destination Port: %d\n", ntohs(tcp_header->dest));

            // Print the data part of the packet
            printf("Data:\n");
            for (int i = 0; i < data_length; i++) {
                printf("%c", data[i]);
            }
            printf("\n");
        } else {
            printf("Packet is too short to contain a TCP header.\n");
        }
    } else {
        printf("Packet is too short to contain an IP header.\n");
    }
}

int main() {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp port 23";  // Filter for TCP packets on port 23 (telnet)
    bpf_u_int32 net;

    // Step 1: Open live pcap session on NIC with the correct name
    handle = pcap_open_live("enp0s3", BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device: %s\n", errbuf);
        return 2;
    }

    // Step 2: Compile filter_exp into BPF pseudo-code
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 2;
    }

    // Apply the compiled filter
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 2;
    }

    // Step 3: Capture packets
    pcap_loop(handle, -1, got_packet, NULL);

    // Close the handle
    pcap_close(handle);
    return 0;
}
