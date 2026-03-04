package client

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"syscall"
	"time"

	"udpx/internal/config"
)

// IPTricks provides low-level IP manipulation using raw sockets.
// All functions in this file require CAP_NET_RAW or root.
type IPTricks struct {
	rawFd   int
	verbose bool
}

// NewIPTricks creates a raw socket for IP-level manipulation.
func NewIPTricks(verbose bool) (*IPTricks, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw socket (need root/CAP_NET_RAW): %w", err)
	}

	// IP_HDRINCL: we provide the full IP header
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("IP_HDRINCL: %w", err)
	}

	return &IPTricks{rawFd: fd, verbose: verbose}, nil
}

// Close closes the raw socket.
func (t *IPTricks) Close() {
	if t.rawFd > 0 {
		syscall.Close(t.rawFd)
		t.rawFd = 0
	}
}

// SetTTL sets the TTL on a standard UDP connection.
func SetTTL(conn *net.UDPConn, ttl int) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	})
	if err != nil {
		return err
	}
	return setErr
}

// SetDSCP sets the DSCP field (TOS byte) on a standard UDP connection.
func SetDSCP(conn *net.UDPConn, dscp int) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	tos := dscp << 2 // DSCP occupies the top 6 bits of the TOS byte
	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, tos)
	})
	if err != nil {
		return err
	}
	return setErr
}

// SetDontFragment sets or clears the DF bit on a standard UDP connection.
func SetDontFragment(conn *net.UDPConn, mode string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var val int
	switch mode {
	case "set":
		val = 2 // IP_PMTUDISC_DO
	case "clear":
		val = 0 // IP_PMTUDISC_DONT
	default:
		return nil // "default" — don't change
	}
	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, val)
	})
	if err != nil {
		return err
	}
	return setErr
}

// SendRawUDP sends a UDP packet to the specified destination using the raw socket.
// This allows full control over IP header fields (TTL, DSCP, DF, etc.).
func (t *IPTricks) SendRawUDP(payload []byte, srcIP net.IP, dstIP net.IP, srcPort, dstPort uint16, ttl int, dscp int, dontFragment bool) error {
	src4 := srcIP.To4()
	dst4 := dstIP.To4()
	if src4 == nil || dst4 == nil {
		return fmt.Errorf("only IPv4 supported for raw sockets")
	}

	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen

	pkt := make([]byte, totalLen)

	// IPv4 header (20 bytes)
	pkt[0] = 0x45 // version 4, IHL 5
	pkt[1] = byte(dscp << 2)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0) // identification
	if dontFragment {
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF flag
	} else {
		binary.BigEndian.PutUint16(pkt[6:8], 0)
	}
	pkt[8] = byte(ttl)
	pkt[9] = 17 // UDP protocol
	// header checksum at [10:12] — set to 0; kernel computes it with IP_HDRINCL
	copy(pkt[12:16], src4)
	copy(pkt[16:20], dst4)

	// UDP header (8 bytes)
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	// UDP checksum at [26:28] — 0 means none (valid for UDP)
	binary.BigEndian.PutUint16(pkt[26:28], 0)

	// Payload
	copy(pkt[28:], payload)

	// Destination sockaddr
	sa := &syscall.SockaddrInet4{Port: int(dstPort)}
	copy(sa.Addr[:], dst4)

	if t.verbose {
		log.Printf("[iptricks] sending raw UDP: %s:%d → %s:%d, TTL=%d, DSCP=%d, DF=%v, %d bytes",
			srcIP, srcPort, dstIP, dstPort, ttl, dscp, dontFragment, len(payload))
	}

	return syscall.Sendto(t.rawFd, pkt, 0, sa)
}

// SendTTLDecoy sends a decoy packet with a low TTL that expires before reaching
// the server, potentially confusing stateful DPI.
func (t *IPTricks) SendTTLDecoy(srcIP, dstIP net.IP, srcPort, dstPort uint16, decoyTTL int, decoyPayload []byte) error {
	if t.verbose {
		log.Printf("[iptricks] sending TTL decoy: TTL=%d, %d bytes", decoyTTL, len(decoyPayload))
	}
	return t.SendRawUDP(decoyPayload, srcIP, dstIP, srcPort, dstPort, decoyTTL, 0, false)
}

// ForceIPFrag sends a UDP packet fragmented at the IP layer.
// The payload is split into fragments of fragSize bytes (IPv4 fragmentation).
func (t *IPTricks) ForceIPFrag(payload []byte, srcIP, dstIP net.IP, srcPort, dstPort uint16, ttl int, fragSize int) error {
	src4 := srcIP.To4()
	dst4 := dstIP.To4()
	if src4 == nil || dst4 == nil {
		return fmt.Errorf("only IPv4 supported for raw sockets")
	}

	// Build full UDP datagram first
	udpLen := 8 + len(payload)
	udpData := make([]byte, udpLen)
	binary.BigEndian.PutUint16(udpData[0:2], srcPort)
	binary.BigEndian.PutUint16(udpData[2:4], dstPort)
	binary.BigEndian.PutUint16(udpData[4:6], uint16(udpLen))
	binary.BigEndian.PutUint16(udpData[6:8], 0)
	copy(udpData[8:], payload)

	// Fragment the UDP datagram at IP level
	identification := uint16(time.Now().UnixNano() & 0xFFFF)

	// Fragment size must be a multiple of 8
	if fragSize%8 != 0 {
		fragSize = (fragSize / 8) * 8
	}
	if fragSize < 8 {
		fragSize = 8
	}

	offset := 0
	for offset < len(udpData) {
		end := offset + fragSize
		moreFragments := true
		if end >= len(udpData) {
			end = len(udpData)
			moreFragments = false
		}

		fragPayload := udpData[offset:end]
		totalLen := 20 + len(fragPayload)

		pkt := make([]byte, totalLen)
		pkt[0] = 0x45
		pkt[1] = 0
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
		binary.BigEndian.PutUint16(pkt[4:6], identification)

		// Fragment offset is in units of 8 bytes
		fragOff := uint16(offset / 8)
		if moreFragments {
			fragOff |= 0x2000 // MF flag
		}
		binary.BigEndian.PutUint16(pkt[6:8], fragOff)

		pkt[8] = byte(ttl)
		pkt[9] = 17 // UDP
		copy(pkt[12:16], src4)
		copy(pkt[16:20], dst4)
		copy(pkt[20:], fragPayload)

		sa := &syscall.SockaddrInet4{Port: int(dstPort)}
		copy(sa.Addr[:], dst4)

		if t.verbose {
			log.Printf("[iptricks] IP fragment: offset=%d, len=%d, MF=%v",
				offset, len(fragPayload), moreFragments)
		}

		if err := syscall.Sendto(t.rawFd, pkt, 0, sa); err != nil {
			return fmt.Errorf("send fragment at offset %d: %w", offset, err)
		}

		offset = end
	}

	return nil
}

// BuildDecoyPayload creates a decoy payload for TTL decoy packets.
func BuildDecoyPayload(mode string) []byte {
	switch mode {
	case "dns":
		// A minimal valid DNS query for google.com
		pkt := make([]byte, 33)
		binary.BigEndian.PutUint16(pkt[0:2], 0x1234) // Transaction ID
		binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // Standard query
		binary.BigEndian.PutUint16(pkt[4:6], 1)      // Questions: 1
		// QNAME: \x06google\x03com\x00
		copy(pkt[12:], []byte{6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0})
		binary.BigEndian.PutUint16(pkt[24:26], 1) // QTYPE: A
		binary.BigEndian.PutUint16(pkt[26:28], 1) // QCLASS: IN
		return pkt[:28]
	case "ntp":
		// A minimal valid NTP request
		pkt := make([]byte, 48)
		pkt[0] = 0x23 // LI=0, VN=4, Mode=3
		return pkt
	default: // "zeros"
		return make([]byte, 64)
	}
}

// SendICMPPing sends an ICMP echo request to test basic IP connectivity.
// Requires a raw socket with IPPROTO_ICMP.
func SendICMPPing(dstIP net.IP, timeoutMS int, verbose bool) (rtt time.Duration, err error) {
	dst4 := dstIP.To4()
	if dst4 == nil {
		return 0, fmt.Errorf("only IPv4 supported for ICMP ping")
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		return 0, fmt.Errorf("ICMP socket (need root/CAP_NET_RAW): %w", err)
	}
	defer syscall.Close(fd)

	// Set receive timeout
	tv := syscall.Timeval{
		Sec:  int64(timeoutMS / 1000),
		Usec: int64((timeoutMS % 1000) * 1000),
	}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return 0, fmt.Errorf("set timeout: %w", err)
	}

	// Build ICMP echo request
	id := uint16(time.Now().UnixNano() & 0xFFFF)
	seq := uint16(1)
	icmpData := []byte("udpx-ping-test")
	pkt := buildICMPEchoRequest(id, seq, icmpData)

	sa := &syscall.SockaddrInet4{}
	copy(sa.Addr[:], dst4)

	start := time.Now()

	if err := syscall.Sendto(fd, pkt, 0, sa); err != nil {
		return 0, fmt.Errorf("send ICMP: %w", err)
	}

	if verbose {
		log.Printf("[icmp] sent echo request to %s (id=%d)", dstIP, id)
	}

	// Wait for echo reply
	buf := make([]byte, 1500)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return 0, fmt.Errorf("recv ICMP: %w (timeout?)", err)
		}

		elapsed := time.Since(start)

		// Parse: IP header (20 bytes min) + ICMP
		if n < 28 {
			continue
		}
		ipHdrLen := int(buf[0]&0x0F) * 4
		if n < ipHdrLen+8 {
			continue
		}

		icmpType := buf[ipHdrLen]
		icmpCode := buf[ipHdrLen+1]

		if icmpType == 0 && icmpCode == 0 { // Echo Reply
			replyID := binary.BigEndian.Uint16(buf[ipHdrLen+4 : ipHdrLen+6])
			if replyID == id {
				if verbose {
					log.Printf("[icmp] echo reply from %s: rtt=%v", dstIP, elapsed)
				}
				return elapsed, nil
			}
		}

		// Check if we've exceeded timeout
		if time.Since(start) > time.Duration(timeoutMS)*time.Millisecond {
			return 0, fmt.Errorf("timeout waiting for ICMP reply")
		}
	}
}

func buildICMPEchoRequest(id, seq uint16, data []byte) []byte {
	pkt := make([]byte, 8+len(data))
	pkt[0] = 8 // Type: Echo Request
	pkt[1] = 0 // Code: 0
	// Checksum at [2:4], computed last
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], data)

	// Compute ICMP checksum
	cs := icmpChecksum(pkt)
	binary.BigEndian.PutUint16(pkt[2:4], cs)

	return pkt
}

func icmpChecksum(data []byte) uint16 {
	var sum uint32
	length := len(data)
	for i := 0; i < length-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if length%2 == 1 {
		sum += uint32(data[length-1]) << 8
	}
	sum = (sum >> 16) + (sum & 0xFFFF)
	sum += sum >> 16
	return ^uint16(sum)
}

// ApplyIPTricks applies configured IP-level tricks to a connection.
func ApplyIPTricks(conn *net.UDPConn, cfg config.IPTricksConfig) {
	if cfg.TTL > 0 {
		if err := SetTTL(conn, cfg.TTL); err != nil {
			log.Printf("[iptricks] warning: set TTL=%d: %v", cfg.TTL, err)
		}
	}
	if cfg.DSCP > 0 {
		if err := SetDSCP(conn, cfg.DSCP); err != nil {
			log.Printf("[iptricks] warning: set DSCP=%d: %v", cfg.DSCP, err)
		}
	}
	if cfg.DontFragment != "default" {
		if err := SetDontFragment(conn, cfg.DontFragment); err != nil {
			log.Printf("[iptricks] warning: set DF=%s: %v", cfg.DontFragment, err)
		}
	}
}
