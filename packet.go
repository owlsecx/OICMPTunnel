package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// --- Ethernet / IP / TCP / UDP / ICMP header parsers ------------------------

type EthHeader struct {
	Dst       net.HardwareAddr
	Src       net.HardwareAddr
	EtherType uint16
	Payload   []byte
}

func parseEthernet(b []byte) (*EthHeader, error) {
	if len(b) < 14 {
		return nil, errors.New("short ethernet frame")
	}
	h := &EthHeader{
		Dst:       net.HardwareAddr(append([]byte(nil), b[0:6]...)),
		Src:       net.HardwareAddr(append([]byte(nil), b[6:12]...)),
		EtherType: binary.BigEndian.Uint16(b[12:14]),
	}
	off := 14
	// VLAN 802.1Q
	if h.EtherType == 0x8100 && len(b) >= 18 {
		h.EtherType = binary.BigEndian.Uint16(b[16:18])
		off = 18
	}
	h.Payload = b[off:]
	return h, nil
}

type IPv4Header struct {
	Version  int
	IHL      int
	TOS      int
	Length   int
	ID       int
	Flags    int
	FragOff  int
	TTL      int
	Protocol int
	Checksum int
	Src      net.IP
	Dst      net.IP
	Payload  []byte
}

func parseIPv4(b []byte) (*IPv4Header, error) {
	if len(b) < 20 {
		return nil, errors.New("short IPv4 header")
	}
	ver := int(b[0] >> 4)
	if ver != 4 {
		return nil, fmt.Errorf("not IPv4 (version=%d)", ver)
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return nil, errors.New("bad IHL")
	}
	h := &IPv4Header{
		Version:  ver,
		IHL:      ihl,
		TOS:      int(b[1]),
		Length:   int(binary.BigEndian.Uint16(b[2:4])),
		ID:       int(binary.BigEndian.Uint16(b[4:6])),
		Flags:    int(b[6] >> 5),
		FragOff:  int(binary.BigEndian.Uint16(b[6:8]) & 0x1fff),
		TTL:      int(b[8]),
		Protocol: int(b[9]),
		Checksum: int(binary.BigEndian.Uint16(b[10:12])),
		Src:      net.IP(append([]byte(nil), b[12:16]...)),
		Dst:      net.IP(append([]byte(nil), b[16:20]...)),
	}
	if len(b) > ihl {
		h.Payload = b[ihl:]
	}
	return h, nil
}

type TCPHeader struct {
	SrcPort int
	DstPort int
	Seq     uint32
	Ack     uint32
	Offset  int
	Flags   int
	Window  int
	Payload []byte
}

func parseTCP(b []byte) (*TCPHeader, error) {
	if len(b) < 20 {
		return nil, errors.New("short TCP header")
	}
	off := int(b[12]>>4) * 4
	if off < 20 {
		off = 20
	}
	h := &TCPHeader{
		SrcPort: int(binary.BigEndian.Uint16(b[0:2])),
		DstPort: int(binary.BigEndian.Uint16(b[2:4])),
		Seq:     binary.BigEndian.Uint32(b[4:8]),
		Ack:     binary.BigEndian.Uint32(b[8:12]),
		Offset:  off,
		Flags:   int(b[13]),
		Window:  int(binary.BigEndian.Uint16(b[14:16])),
	}
	if len(b) > off {
		h.Payload = b[off:]
	}
	return h, nil
}

type UDPHeader struct {
	SrcPort  int
	DstPort  int
	Length   int
	Checksum int
	Payload  []byte
}

func parseUDP(b []byte) (*UDPHeader, error) {
	if len(b) < 8 {
		return nil, errors.New("short UDP header")
	}
	h := &UDPHeader{
		SrcPort:  int(binary.BigEndian.Uint16(b[0:2])),
		DstPort:  int(binary.BigEndian.Uint16(b[2:4])),
		Length:   int(binary.BigEndian.Uint16(b[4:6])),
		Checksum: int(binary.BigEndian.Uint16(b[6:8])),
	}
	if len(b) > 8 {
		h.Payload = b[8:]
	}
	return h, nil
}

type ICMPHeader struct {
	Type     int
	Code     int
	Checksum int
	ID       int
	Seq      int
	Payload  []byte
}

func parseICMP(b []byte) (*ICMPHeader, error) {
	if len(b) < 8 {
		return nil, errors.New("short ICMP header")
	}
	h := &ICMPHeader{
		Type:     int(b[0]),
		Code:     int(b[1]),
		Checksum: int(binary.BigEndian.Uint16(b[2:4])),
		ID:       int(binary.BigEndian.Uint16(b[4:6])),
		Seq:      int(binary.BigEndian.Uint16(b[6:8])),
	}
	if len(b) > 8 {
		h.Payload = b[8:]
	}
	return h, nil
}

// --- Minimal PCAP reader (classic libpcap format) ---------------------------

type PcapPacket struct {
	TsSec  uint32
	TsUsec uint32
	Data   []byte
}

type PcapFile struct {
	LinkType uint32
	Swapped  bool
	Packets  []PcapPacket
}

func parsePcap(data []byte) (*PcapFile, error) {
	if len(data) < 24 {
		return nil, errors.New("file too small for pcap header")
	}
	magic := binary.LittleEndian.Uint32(data[0:4])
	var bo binary.ByteOrder
	swapped := false
	switch magic {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.BigEndian
		swapped = true
	default:
		return nil, fmt.Errorf("not a pcap file (magic=%08x)", magic)
	}
	pf := &PcapFile{LinkType: bo.Uint32(data[20:24]), Swapped: swapped}
	off := 24
	for off+16 <= len(data) {
		tsSec := bo.Uint32(data[off : off+4])
		tsUsec := bo.Uint32(data[off+4 : off+8])
		inclLen := bo.Uint32(data[off+8 : off+12])
		off += 16
		if off+int(inclLen) > len(data) {
			break
		}
		pkt := PcapPacket{TsSec: tsSec, TsUsec: tsUsec, Data: data[off : off+int(inclLen)]}
		pf.Packets = append(pf.Packets, pkt)
		off += int(inclLen)
	}
	return pf, nil
}

func linkTypeName(lt uint32) string {
	switch lt {
	case 0:
		return "NULL"
	case 1:
		return "ETHERNET"
	case 101:
		return "RAW"
	case 113:
		return "LINUX_SLL"
	case 127:
		return "IEEE802_11_RADIOTAP"
	case 228:
		return "IPV4"
	case 229:
		return "IPV6"
	}
	return fmt.Sprintf("LINKTYPE_%d", lt)
}
