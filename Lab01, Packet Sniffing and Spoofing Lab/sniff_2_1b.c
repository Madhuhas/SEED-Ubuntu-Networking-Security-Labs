#include <pcap.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/ip.h>

/* This function will be invoked by pcap for each captured packet. 
   We can process each packet inside the function. */
void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    printf("Packet captured!\n");

    struct ip *ip_header;
    int ethernet_header_length = 14;

    if (header->caplen >= (ethernet_header_length + sizeof(struct ip))) {
        ip_header = (struct ip *)(packet + ethernet_header_length);
        printf("Source IP: %s\n", inet_ntoa(ip_header->ip_src));
        printf("Destination IP: %s\n", inet_ntoa(ip_header->ip_dst));
    } else {
        printf("Packet is too short to contain an IP header.\n");
    }
}

int main() {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "icmp"; // More generic filter for testing
    bpf_u_int32 net;

    // Step 1: Open live pcap session on NIC with correct name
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
