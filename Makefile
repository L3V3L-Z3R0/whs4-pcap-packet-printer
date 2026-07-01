CC ?= gcc
CFLAGS ?= -D_DEFAULT_SOURCE -Wall -Wextra -Wpedantic -std=gnu11 -O2
LDLIBS ?= -lpcap

TARGET := pcap_packet_printer
SRC := pcap_packet_printer.c
HDR := myheader.h

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDLIBS)

clean:
	rm -f $(TARGET)
