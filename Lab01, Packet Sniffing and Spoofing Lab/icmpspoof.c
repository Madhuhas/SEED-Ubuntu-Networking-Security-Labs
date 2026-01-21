#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>  // Include this
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>

// Checksum function
unsigned short checksum(void *b, int len) {
    unsigned short *buf = b;
    unsigned int sum = 0;
    unsigned short result;

    for (sum = 0; len > 1; len -= 2)
        sum += *buf++;
    if (len == 1)
        sum += *(unsigned char*)buf;
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    result = ~sum;
    return result;
}

int main() {
    int sd;
    char buffer[4096];
    struct iphdr *iph = (struct iphdr *) buffer;
    struct icmphdr *icmph = (struct icmphdr *) (buffer + sizeof(struct iphdr));
    struct sockaddr_in sin;
    int one = 1;
    const int *val = &one;

    memset(buffer, 0, 4096);

    // Create raw socket
    sd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sd < 0) {
        perror("Socket error");
        exit(1);
    }

    // Destination IP address
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = inet_addr("8.8.8.8"); 

    // IP header
    iph->ihl = 5;
    iph->version = 4;
    iph->tos = 0;
    iph->tot_len = sizeof(struct iphdr) + sizeof(struct icmphdr);
    iph->id = htonl(54321);
    iph->frag_off = 0;
    iph->ttl = 255;
    iph->protocol = IPPROTO_ICMP;
    iph->check = 0;
    iph->saddr = inet_addr("10.0.0.1");
    iph->daddr = sin.sin_addr.s_addr;
    iph->check = checksum((unsigned short *) buffer, iph->tot_len);

    // ICMP header
    icmph->type = ICMP_ECHO;
    icmph->code = 0;
    icmph->un.echo.id = 0;
    icmph->un.echo.sequence = 0;
    icmph->checksum = 0;
    icmph->checksum = checksum((unsigned short *) icmph, sizeof(struct icmphdr));

    // Send the packet
    if (sendto(sd, buffer, iph->tot_len, 0, (struct sockaddr *) &sin, sizeof(sin)) < 0) {
        perror("Sendto error");
        exit(1);
    }

    printf("ICMP Packet Sent\n");
    close(sd);
    return 0;
}
