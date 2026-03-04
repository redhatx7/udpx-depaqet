package probe

import (
	"encoding/binary"
	"net"
)

// QUICResponder handles QUIC probe packets by responding with
// Version Negotiation packets.
type QUICResponder struct{}

// Handle processes a QUIC probe and sends a Version Negotiation response.
// This mimics standard QUIC server behavior for unknown connections.
func (r *QUICResponder) Handle(data []byte, srcAddr *net.UDPAddr, conn *net.UDPConn) {
	if len(data) < 7 {
		return
	}

	// Must be a long header packet (bit 7 = 1)
	if data[0]&0x80 == 0 {
		return
	}

	// Parse DCID from the incoming packet
	offset := 5 // skip header byte(1) + version(4)
	if offset >= len(data) {
		return
	}
	dcidLen := int(data[offset])
	offset++
	if offset+dcidLen > len(data) {
		return
	}
	dcid := data[offset : offset+dcidLen]
	offset += dcidLen

	// Parse SCID
	if offset >= len(data) {
		return
	}
	scidLen := int(data[offset])
	offset++
	if offset+scidLen > len(data) {
		scidLen = len(data) - offset
	}
	scid := data[offset : offset+scidLen]

	// Build Version Negotiation packet
	// Format: [0x00 (first byte, not a valid version)] [DCID from our perspective = client's SCID]
	// [SCID from our perspective = client's DCID] [Supported Versions...]
	//
	// Per RFC 9000: In Version Negotiation, the server swaps DCID/SCID
	// The DCID in the response = client's SCID
	// The SCID in the response = client's DCID

	var resp []byte

	// First byte: set the high bit (to look like a long header), rest is random/zero
	resp = append(resp, 0x80) // Form bit = 1 (long header style)

	// Version = 0x00000000 (this marks it as Version Negotiation)
	resp = binary.BigEndian.AppendUint32(resp, 0x00000000)

	// DCID Length + DCID (we send back the client's SCID as our DCID)
	resp = append(resp, byte(len(scid)))
	resp = append(resp, scid...)

	// SCID Length + SCID (we send back the client's DCID as our SCID)
	resp = append(resp, byte(len(dcid)))
	resp = append(resp, dcid...)

	// Supported versions
	resp = binary.BigEndian.AppendUint32(resp, 0x00000001) // QUIC v1
	resp = binary.BigEndian.AppendUint32(resp, 0x6B3343CF) // QUIC v2

	conn.WriteToUDP(resp, srcAddr)
}
