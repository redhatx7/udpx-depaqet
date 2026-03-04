package protocol

import "encoding/binary"

// PacketType identifies the category of an incoming packet.
type PacketType int

const (
	PacketOurs    PacketType = iota // Authenticated client packet
	PacketProbe                     // Protocol probe (DPI active probing)
	PacketUnknown                   // Random noise — drop
)

// PacketClass holds the classification result for an incoming packet.
type PacketClass struct {
	Type     PacketType
	Inner    *InnerPayload
	Mimicry  string // "none", "quic-short", "quic-initial", "dns", "ntp", "stun", "dtls"
	Protocol string // for probes: "dns", "ntp", "quic", "stun"

	// Format-specific metadata (used for response mirroring)
	CIDLen            int
	DNSTransactionID  uint16
	STUNTransactionID [STUNTxnIDSize]byte
	DTLSEpoch         uint16
	DNSBaseDomain     string
	DNSQueryType      uint16
}

// ClassifyPacket determines what kind of packet this is.
// It tries all mimicry unwrap formats to find an authenticated client packet.
// If no HMAC matches, it checks for protocol probes.
// Otherwise, it's unknown noise.
func ClassifyPacket(data []byte, hmacKey []byte, dstPort uint16) PacketClass {
	if len(data) == 0 {
		return PacketClass{Type: PacketUnknown}
	}

	// ── Step 1: Try to find and verify our auth HMAC ──

	// Try raw (no wrapper): inner payload is the entire data
	if inner, valid := VerifyAndExtractInner(data, hmacKey); valid {
		return PacketClass{
			Type:    PacketOurs,
			Inner:   inner,
			Mimicry: "none",
		}
	}

	// Try QUIC short header: skip 1 + CIDLen + 2 bytes, then find inner
	// First bit must be 0 for short header
	if data[0]&0x80 == 0 {
		for _, cidLen := range []int{8, 12, 16, 20} {
			offset := 1 + cidLen + 2 // header + CID + 2-byte pkt num
			if offset < len(data) {
				payload := data[offset:]
				if inner, valid := VerifyAndExtractInner(payload, hmacKey); valid {
					return PacketClass{
						Type:    PacketOurs,
						Inner:   inner,
						Mimicry: "quic-short",
						CIDLen:  cidLen,
					}
				}
			}
		}
	}

	// Try QUIC Initial (long header): parse variable-length fields
	if data[0]&0xF0 == 0xC0 {
		if innerData, ok := UnwrapQUICInitial(data, hmacKey); ok {
			if inner, valid := VerifyAndExtractInner(innerData, hmacKey); valid {
				return PacketClass{
					Type:    PacketOurs,
					Inner:   inner,
					Mimicry: "quic-initial",
				}
			}
		}
	}

	// Try DNS: decode query name, base32-decode labels, find inner
	if innerData, txnID, ok := UnwrapDNS(data, hmacKey); ok {
		if inner, valid := VerifyAndExtractInner(innerData, hmacKey); valid {
			return PacketClass{
				Type:             PacketOurs,
				Inner:            inner,
				Mimicry:          "dns",
				DNSTransactionID: txnID,
			}
		}
	}

	// Try NTP: check header, extract from extension or timestamps
	if innerData, ok := UnwrapNTP(data, hmacKey); ok {
		if inner, valid := VerifyAndExtractInner(innerData, hmacKey); valid {
			return PacketClass{
				Type:    PacketOurs,
				Inner:   inner,
				Mimicry: "ntp",
			}
		}
	}

	// Try STUN: check magic cookie, extract attribute
	if innerData, txnID, ok := UnwrapSTUN(data, hmacKey); ok {
		if inner, valid := VerifyAndExtractInner(innerData, hmacKey); valid {
			return PacketClass{
				Type:              PacketOurs,
				Inner:             inner,
				Mimicry:           "stun",
				STUNTransactionID: txnID,
			}
		}
	}

	// Try DTLS: check version, extract payload
	if innerData, epoch, ok := UnwrapDTLS(data, hmacKey); ok {
		if inner, valid := VerifyAndExtractInner(innerData, hmacKey); valid {
			return PacketClass{
				Type:      PacketOurs,
				Inner:     inner,
				Mimicry:   "dtls",
				DTLSEpoch: epoch,
			}
		}
	}

	// ── Step 2: Not our packet. Is it a protocol probe? ──
	if IsValidDNSQuery(data) && dstPort == 53 {
		return PacketClass{Type: PacketProbe, Protocol: "dns"}
	}
	if IsValidNTPRequest(data) && dstPort == 123 && !hasNTPCustomExtension(data) {
		return PacketClass{Type: PacketProbe, Protocol: "ntp"}
	}
	if isValidQUICInitialProbe(data) && dstPort == 443 {
		return PacketClass{Type: PacketProbe, Protocol: "quic"}
	}
	if IsValidSTUNRequest(data) && (dstPort == 3478 || dstPort == 443) {
		return PacketClass{Type: PacketProbe, Protocol: "stun"}
	}

	// ── Step 3: Unknown packet ──
	return PacketClass{Type: PacketUnknown}
}

// hasNTPCustomExtension checks whether an NTP packet contains our custom
// extension field type (0xF323). This prevents probe detection from
// intercepting authenticated NTP-mimicry packets whose HMAC verification
// may have failed (e.g. key mismatch, corruption).
func hasNTPCustomExtension(data []byte) bool {
	if len(data) <= NTPHeaderSize {
		return false
	}
	offset := NTPHeaderSize
	for offset+4 <= len(data) {
		extType := binary.BigEndian.Uint16(data[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		if extLen < 4 || offset+extLen > len(data) {
			break
		}
		if extType == NTPExtTypeCustom {
			return true
		}
		offset += extLen
	}
	return false
}

// isValidQUICInitialProbe checks if data looks like a QUIC Initial packet
// from a real client (not our tool — our tool would have been caught above).
func isValidQUICInitialProbe(data []byte) bool {
	if len(data) < 7 {
		return false
	}
	// Long header: bit 7 = 1, bit 6 = 1 (fixed), bits 4-5 = 00 (Initial)
	if data[0]&0xF0 != 0xC0 {
		return false
	}
	// Version should be a known QUIC version
	version := binary.BigEndian.Uint32(data[1:5])
	return version == 0x00000001 || version == 0x6B3343CF || version == 0xFF000000
}
