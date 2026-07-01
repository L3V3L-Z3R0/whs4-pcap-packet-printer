# PCAP Packet Printer

C 기반 PCAP API를 사용하여 TCP 패킷의 Ethernet/IP/TCP 헤더와 Application 데이터를 출력하는 프로그램입니다.

## Files

- `pcap_packet_printer.c`: PCAP 캡처 및 패킷 파싱 코드
- `myheader.h`: Ethernet, IPv4, TCP 헤더 구조체 정의
- `Makefile`: 빌드 스크립트
- `보고서.md`: 과제 보고서

## Requirements

Ubuntu/Debian 기준:

```bash
sudo apt update
sudo apt install -y gcc make libpcap-dev
```

## Build

```bash
make
```

## Run

```bash
sudo ./pcap_packet_printer enp0s3
sudo ./pcap_packet_printer enp0s3 "tcp port 80"
```

인터페이스 이름은 환경마다 다를 수 있습니다. `ip link`로 확인한 뒤 `enp0s3` 대신 실제 인터페이스 이름을 넣어 실행하면 됩니다.

인자를 생략하면 기본값으로 `enp0s3`, `tcp` 필터를 사용합니다.

## Clean

```bash
make clean
```
