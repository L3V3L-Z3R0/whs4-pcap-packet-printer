#ifndef MYHEADER_H
#define MYHEADER_H

#include <netinet/in.h>
#include <stdint.h>

/* Ethernet 헤더: 같은 네트워크 구간의 MAC 주소를 담는다. */
struct ethheader {
    uint8_t ether_dhost[6];
    uint8_t ether_shost[6];
    uint16_t ether_type;
} __attribute__((packed));

/* IPv4 헤더: 출발지/목적지 IP와 다음 프로토콜 정보를 담는다. */
struct ipheader {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    uint8_t iph_ver:4;
    uint8_t iph_ihl:4;
#else
    uint8_t iph_ihl:4;
    uint8_t iph_ver:4;
#endif
    uint8_t iph_tos;
    uint16_t iph_len;
    uint16_t iph_ident;
    uint16_t iph_flag_offset;
    uint8_t iph_ttl;
    uint8_t iph_protocol;
    uint16_t iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
} __attribute__((packed));

/* TCP 헤더: 포트 번호와 TCP 헤더 길이 정보를 담는다. */
struct tcpheader {
    uint16_t tcp_sport;
    uint16_t tcp_dport;
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t tcp_offx2;
#define TH_OFF(th) (((th)->tcp_offx2 & 0xf0) >> 4)
    uint8_t tcp_flags;
#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PUSH 0x08
#define TH_ACK 0x10
#define TH_URG 0x20
#define TH_ECE 0x40
#define TH_CWR 0x80
    uint16_t tcp_win;
    uint16_t tcp_sum;
    uint16_t tcp_urp;
} __attribute__((packed));

#endif
