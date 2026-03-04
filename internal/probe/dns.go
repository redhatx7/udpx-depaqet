package probe

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"time"
)

// DNSResponder handles DNS probe packets by either forwarding to upstream
// or responding with NXDOMAIN.
type DNSResponder struct {
	Upstream string // e.g., "8.8.8.8:53" — if empty, respond with NXDOMAIN
}

// Handle processes a DNS probe and sends a response.
func (r *DNSResponder) Handle(data []byte, srcAddr *net.UDPAddr, conn *net.UDPConn) {
	if len(data) < 12 {
		return
	}

	if r.Upstream != "" {
		// Forward to upstream DNS resolver
		resp, err := r.forwardQuery(data)
		if err != nil {
			log.Printf("[probe/dns] upstream forward failed: %v, sending NXDOMAIN", err)
			r.sendNXDomain(data, srcAddr, conn)
			return
		}
		conn.WriteToUDP(resp, srcAddr)
		return
	}

	r.sendNXDomain(data, srcAddr, conn)
}

func (r *DNSResponder) forwardQuery(query []byte) ([]byte, error) {
	upstream, err := net.ResolveUDPAddr("udp", r.Upstream)
	if err != nil {
		return nil, fmt.Errorf("resolve upstream: %w", err)
	}

	conn, err := net.DialUDP("udp", nil, upstream)
	if err != nil {
		return nil, fmt.Errorf("dial upstream: %w", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("write to upstream: %w", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read from upstream: %w", err)
	}

	return buf[:n], nil
}

func (r *DNSResponder) sendNXDomain(query []byte, srcAddr *net.UDPAddr, conn *net.UDPConn) {
	if len(query) < 12 {
		return
	}

	// Build NXDOMAIN response
	resp := make([]byte, len(query))
	copy(resp, query)

	// Keep Transaction ID (bytes 0-1)
	// Set flags: QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=3 (NXDOMAIN)
	binary.BigEndian.PutUint16(resp[2:4], 0x8183)
	// Keep question count, zero out answer/authority/additional
	binary.BigEndian.PutUint16(resp[6:8], 0)   // answers
	binary.BigEndian.PutUint16(resp[8:10], 0)  // authority
	binary.BigEndian.PutUint16(resp[10:12], 0) // additional

	conn.WriteToUDP(resp, srcAddr)
}
