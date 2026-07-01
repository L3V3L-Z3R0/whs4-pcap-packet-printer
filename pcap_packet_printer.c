#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <pcap.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "myheader.h"

#define ETHER_TYPE_IPV4 0x0800
#define DEFAULT_INTERFACE "enp0s3"
#define DEFAULT_FILTER "tcp"
#define MAX_PAYLOAD_PRINT 1024

static unsigned long packet_count = 0;

static uint32_t min_u32(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static void print_usage(const char *program) {
    fprintf(stderr, "Usage: sudo %s [interface] [pcap-filter]\n", program);
    fprintf(stderr, "Example: sudo %s enp0s3 \"tcp port 80\"\n", program);
}

static void print_mac(const char *label, const uint8_t mac[6]) {
    printf("  %-9s %02x:%02x:%02x:%02x:%02x:%02x\n",
           label,
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static bool starts_with(const uint8_t *data, uint32_t len, const char *prefix) {
    size_t prefix_len = strlen(prefix);
    return len >= prefix_len && memcmp(data, prefix, prefix_len) == 0;
}

static bool looks_like_http(const uint8_t *data, uint32_t len) {
    return starts_with(data, len, "GET ") ||
           starts_with(data, len, "POST ") ||
           starts_with(data, len, "HEAD ") ||
           starts_with(data, len, "PUT ") ||
           starts_with(data, len, "DELETE ") ||
           starts_with(data, len, "OPTIONS ") ||
           starts_with(data, len, "PATCH ") ||
           starts_with(data, len, "TRACE ") ||
           starts_with(data, len, "CONNECT ") ||
           starts_with(data, len, "HTTP/");
}

static void print_payload(const uint8_t *payload, uint32_t payload_len) {
    if (payload_len == 0) {
        printf("  No application data in this TCP packet.\n");
        return;
    }

    // 출력이 너무 길어지지 않도록 payload는 앞부분만 보여준다.
    uint32_t print_len = min_u32(payload_len, MAX_PAYLOAD_PRINT);

    printf("  ");
    for (uint32_t i = 0; i < print_len; i++) {
        uint8_t ch = payload[i];

        if (ch == '\r') {
            printf("\\r");
        } else if (ch == '\n') {
            printf("\\n\n  ");
        } else if (ch == '\t') {
            printf("\\t");
        } else if (isprint(ch)) {
            putchar(ch);
        } else {
            putchar('.');
        }
    }

    if (print_len < payload_len) {
        printf("\n  ... truncated: printed %u of %u bytes",
               print_len, payload_len);
    }
    putchar('\n');
}

static void got_packet(uint8_t *args,
                       const struct pcap_pkthdr *header,
                       const uint8_t *packet) {
    (void)args;

    uint32_t caplen = header->caplen;
    uint32_t offset = 0;

    // packet 포인터는 Ethernet 프레임의 시작 주소를 가리킨다.
    if (caplen < sizeof(struct ethheader)) {
        return;
    }

    const struct ethheader *eth = (const struct ethheader *)packet;
    offset += sizeof(struct ethheader);

    // 과제 범위는 IPv4 기반 TCP 패킷이므로 IPv4가 아니면 무시한다.
    if (ntohs(eth->ether_type) != ETHER_TYPE_IPV4) {
        return;
    }

    if (caplen < offset + sizeof(struct ipheader)) {
        return;
    }

    const struct ipheader *ip = (const struct ipheader *)(packet + offset);
    uint32_t ip_header_len = ip->iph_ihl * 4;

    // IP 헤더 길이는 옵션 때문에 고정값으로 가정하면 안 된다.
    if (ip->iph_ver != 4 || ip_header_len < 20) {
        return;
    }

    if (caplen < offset + ip_header_len) {
        return;
    }

    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    uint16_t ip_total_len = ntohs(ip->iph_len);
    if (ip_total_len < ip_header_len) {
        return;
    }

    offset += ip_header_len;
    if (caplen < offset + sizeof(struct tcpheader)) {
        return;
    }

    const struct tcpheader *tcp = (const struct tcpheader *)(packet + offset);
    uint32_t tcp_header_len = TH_OFF(tcp) * 4;

    // TCP 헤더도 옵션이 있으면 20바이트보다 길어질 수 있다.
    if (tcp_header_len < 20) {
        return;
    }

    if (caplen < offset + tcp_header_len) {
        return;
    }

    offset += tcp_header_len;

    uint32_t captured_ip_len = caplen - sizeof(struct ethheader);
    uint32_t usable_ip_len = min_u32(ip_total_len, captured_ip_len);
    if (usable_ip_len < ip_header_len + tcp_header_len) {
        return;
    }

    // TCP 헤더 뒤에 남은 부분이 Application 계층 데이터다.
    uint32_t payload_len = usable_ip_len - ip_header_len - tcp_header_len;
    const uint8_t *payload = packet + offset;

    struct in_addr src_addr = ip->iph_sourceip;
    struct in_addr dst_addr = ip->iph_destip;
    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    if (inet_ntop(AF_INET, &src_addr, src_ip, sizeof(src_ip)) == NULL) {
        strncpy(src_ip, "(invalid)", sizeof(src_ip));
        src_ip[sizeof(src_ip) - 1] = '\0';
    }
    if (inet_ntop(AF_INET, &dst_addr, dst_ip, sizeof(dst_ip)) == NULL) {
        strncpy(dst_ip, "(invalid)", sizeof(dst_ip));
        dst_ip[sizeof(dst_ip) - 1] = '\0';
    }

    printf("\n================ TCP Packet #%lu ================\n",
           ++packet_count);
    printf("Captured length: %u bytes, IP total length: %u bytes\n",
           caplen, ip_total_len);

    printf("\n[Ethernet Header]\n");
    print_mac("Src MAC:", eth->ether_shost);
    print_mac("Dst MAC:", eth->ether_dhost);

    printf("\n[IP Header]\n");
    printf("  Src IP:    %s\n", src_ip);
    printf("  Dst IP:    %s\n", dst_ip);
    printf("  IHL:       %u bytes\n", ip_header_len);

    printf("\n[TCP Header]\n");
    printf("  Src Port:  %u\n", ntohs(tcp->tcp_sport));
    printf("  Dst Port:  %u\n", ntohs(tcp->tcp_dport));
    printf("  Offset:    %u bytes\n", tcp_header_len);

    if (looks_like_http(payload, payload_len)) {
        printf("\n[HTTP Message] %u bytes\n", payload_len);
    } else {
        printf("\n[Application Data] %u bytes", payload_len);
        if (payload_len > 0) {
            printf(" (not recognized as plaintext HTTP)");
        }
        putchar('\n');
    }
    print_payload(payload, payload_len);
}

int main(int argc, char *argv[]) {
    if (argc > 3) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    const char *device = argc >= 2 ? argv[1] : DEFAULT_INTERFACE;
    const char *filter_exp = argc >= 3 ? argv[2] : DEFAULT_FILTER;

    char errbuf[PCAP_ERRBUF_SIZE];
    bpf_u_int32 net = 0;
    bpf_u_int32 mask = 0;
    struct bpf_program fp;

    if (pcap_lookupnet(device, &net, &mask, errbuf) == PCAP_ERROR) {
        fprintf(stderr, "Warning: cannot get netmask for %s: %s\n",
                device, errbuf);
        net = 0;
        mask = 0;
    }

    // 네트워크 인터페이스를 열고 promiscuous mode로 캡처를 시작한다.
    pcap_t *handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "pcap_open_live failed on %s: %s\n", device, errbuf);
        return EXIT_FAILURE;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "This program expects Ethernet packets.\n");
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    // BPF 필터를 적용해 TCP 패킷만 콜백으로 전달받는다.
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == PCAP_ERROR) {
        fprintf(stderr, "pcap_compile failed: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    if (pcap_setfilter(handle, &fp) == PCAP_ERROR) {
        fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    printf("Listening on %s with filter: %s\n", device, filter_exp);
    printf("Press Ctrl+C to stop.\n");

    int loop_result = pcap_loop(handle, -1, got_packet, NULL);
    if (loop_result == PCAP_ERROR) {
        fprintf(stderr, "pcap_loop failed: %s\n", pcap_geterr(handle));
    }

    pcap_freecode(&fp);
    pcap_close(handle);
    return loop_result == PCAP_ERROR ? EXIT_FAILURE : EXIT_SUCCESS;
}
