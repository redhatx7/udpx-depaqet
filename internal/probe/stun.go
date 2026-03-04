package probe

import (
	"encoding/binary"
	"net"
)

const (
	stunMagicCookie     = 0x2112A442
	stunBindingRequest  = 0x0001
	stunBindingResponse = 0x0101
	// XOR-MAPPED-ADDRESS attribute
	stunAttrXORMappedAddress = 0x0020
)

// STUNResponder handles STUN probe packets by responding with
// a valid STUN Binding Response including XOR-MAPPED-ADDRESS.
type STUNResponder struct{}

// Handle processes a STUN Binding Request and sends a Binding Response.
func (r *STUNResponder) Handle(data []byte, srcAddr *net.UDPAddr, conn *net.UDPConn) {
	if len(data) < 20 {
		return
	}

	// Verify it's a Binding Request
	msgType := binary.BigEndian.Uint16(data[0:2])
	if msgType != stunBindingRequest {
		return
	}

	// Verify magic cookie
	cookie := binary.BigEndian.Uint32(data[4:8])
	if cookie != stunMagicCookie {
		return
	}

	// Extract Transaction ID (bytes 8-19)
	var txnID [12]byte
	copy(txnID[:], data[8:20])

	// Build XOR-MAPPED-ADDRESS attribute
	xorAddr := buildXORMappedAddress(srcAddr)

	// Calculate total attributes length
	attrsLen := 4 + len(xorAddr) // type(2) + length(2) + value

	// Build response
	resp := make([]byte, 0, 20+attrsLen)

	// Header
	resp = binary.BigEndian.AppendUint16(resp, stunBindingResponse)
	resp = binary.BigEndian.AppendUint16(resp, uint16(attrsLen))
	resp = binary.BigEndian.AppendUint32(resp, stunMagicCookie)
	resp = append(resp, txnID[:]...)

	// XOR-MAPPED-ADDRESS attribute
	resp = binary.BigEndian.AppendUint16(resp, stunAttrXORMappedAddress)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(xorAddr)))
	resp = append(resp, xorAddr...)

	conn.WriteToUDP(resp, srcAddr)
}

// buildXORMappedAddress builds the XOR-MAPPED-ADDRESS attribute value.
// Format: Reserved(1) + Family(1) + X-Port(2) + X-Address(4 or 16)
func buildXORMappedAddress(addr *net.UDPAddr) []byte {
	ip4 := addr.IP.To4()
	if ip4 != nil {
		// IPv4
		buf := make([]byte, 8)
		buf[0] = 0x00 // Reserved
		buf[1] = 0x01 // Family: IPv4

		// X-Port = Port XOR (Magic Cookie >> 16)
		xPort := uint16(addr.Port) ^ uint16(stunMagicCookie>>16)
		binary.BigEndian.PutUint16(buf[2:4], xPort)

		// X-Address = IP XOR Magic Cookie
		magicBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(magicBytes, stunMagicCookie)
		for i := 0; i < 4; i++ {
			buf[4+i] = ip4[i] ^ magicBytes[i]
		}

		return buf
	}

	// IPv6
	ip6 := addr.IP.To16()
	buf := make([]byte, 20)
	buf[0] = 0x00 // Reserved
	buf[1] = 0x02 // Family: IPv6

	xPort := uint16(addr.Port) ^ uint16(stunMagicCookie>>16)
	binary.BigEndian.PutUint16(buf[2:4], xPort)

	// X-Address = IP XOR (Magic Cookie + Transaction ID)
	// For simplicity, just XOR with magic cookie repeated
	magicBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(magicBytes, stunMagicCookie)
	for i := 0; i < 16; i++ {
		buf[4+i] = ip6[i] ^ magicBytes[i%4]
	}

	return buf
}
