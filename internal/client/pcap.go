package client

import (
	"encoding/binary"
	"os"
	"sync"
	"time"
)

// PcapWriter writes packets to a pcap file in the standard pcap format.
// It uses a manual binary writer — no external library needed.
type PcapWriter struct {
	f  *os.File
	mu sync.Mutex
}

// pcap global header constants
const (
	pcapMagic        = 0xa1b2c3d4
	pcapVersionMajor = 2
	pcapVersionMinor = 4
	pcapSnapLen      = 65535
	pcapLinkTypeRaw  = 101 // LINKTYPE_RAW (IP packets)
	pcapLinkTypeNull = 0   // LINKTYPE_NULL (BSD loopback, 4-byte header)
	pcapLinkTypeUDP  = 228 // LINKTYPE_IPV4 we'll use RAW with fake IP/UDP headers
)

// NewPcapWriter creates a new pcap file and writes the global header.
func NewPcapWriter(path string) (*PcapWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}

	w := &PcapWriter{f: f}

	// Write global header (24 bytes)
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagic)         // magic
	binary.LittleEndian.PutUint16(hdr[4:6], pcapVersionMajor)  // version major
	binary.LittleEndian.PutUint16(hdr[6:8], pcapVersionMinor)  // version minor
	binary.LittleEndian.PutUint32(hdr[8:12], 0)                // thiszone
	binary.LittleEndian.PutUint32(hdr[12:16], 0)               // sigfigs
	binary.LittleEndian.PutUint32(hdr[16:20], pcapSnapLen)     // snaplen
	binary.LittleEndian.PutUint32(hdr[20:24], pcapLinkTypeRaw) // link type

	if _, err := f.Write(hdr); err != nil {
		f.Close()
		return nil, err
	}

	return w, nil
}

// WritePacket writes a single packet record to the pcap file.
// The data should be the raw UDP payload. We wrap it in a minimal
// IPv4+UDP header so Wireshark can display it properly.
func (w *PcapWriter) WritePacket(data []byte, ts time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()

	// Build a fake IPv4 + UDP packet for the pcap
	// IPv4 header: 20 bytes, UDP header: 8 bytes
	totalLen := 20 + 8 + len(data)
	pkt := make([]byte, totalLen)

	// IPv4 header
	pkt[0] = 0x45                                          // version=4, IHL=5
	pkt[1] = 0                                             // DSCP/ECN
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen)) // total length
	binary.BigEndian.PutUint16(pkt[4:6], 0)                // identification
	binary.BigEndian.PutUint16(pkt[6:8], 0)                // flags+fragment offset
	pkt[8] = 64                                            // TTL
	pkt[9] = 17                                            // protocol = UDP
	binary.BigEndian.PutUint16(pkt[10:12], 0)              // header checksum (0 = skip)
	// src IP: 127.0.0.1
	pkt[12], pkt[13], pkt[14], pkt[15] = 127, 0, 0, 1
	// dst IP: 127.0.0.2
	pkt[16], pkt[17], pkt[18], pkt[19] = 127, 0, 0, 2

	// UDP header
	binary.BigEndian.PutUint16(pkt[20:22], 0)                   // src port (unknown)
	binary.BigEndian.PutUint16(pkt[22:24], 0)                   // dst port (unknown)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(data))) // UDP length
	binary.BigEndian.PutUint16(pkt[26:28], 0)                   // UDP checksum (0 = skip)

	// Copy payload
	copy(pkt[28:], data)

	// Write pcap packet header (16 bytes)
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[0:4], uint32(ts.Unix()))            // ts_sec
	binary.LittleEndian.PutUint32(rec[4:8], uint32(ts.Nanosecond()/1000)) // ts_usec
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(pkt)))            // incl_len
	binary.LittleEndian.PutUint32(rec[12:16], uint32(len(pkt)))           // orig_len

	w.f.Write(rec)
	w.f.Write(pkt)
}

// WritePacketWithPorts writes a packet with specified source/destination info.
func (w *PcapWriter) WritePacketWithPorts(data []byte, ts time.Time, srcPort, dstPort uint16, srcIP, dstIP [4]byte) {
	w.mu.Lock()
	defer w.mu.Unlock()

	totalLen := 20 + 8 + len(data)
	pkt := make([]byte, totalLen)

	// IPv4 header
	pkt[0] = 0x45
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0)
	binary.BigEndian.PutUint16(pkt[6:8], 0)
	pkt[8] = 64
	pkt[9] = 17
	binary.BigEndian.PutUint16(pkt[10:12], 0)
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])

	// UDP header
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(data)))
	binary.BigEndian.PutUint16(pkt[26:28], 0)

	copy(pkt[28:], data)

	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(rec[4:8], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(pkt)))
	binary.LittleEndian.PutUint32(rec[12:16], uint32(len(pkt)))

	w.f.Write(rec)
	w.f.Write(pkt)
}

// Close closes the underlying pcap file.
func (w *PcapWriter) Close() error {
	return w.f.Close()
}
