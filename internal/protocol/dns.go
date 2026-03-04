package protocol

import (
	"encoding/base32"
	"encoding/binary"
	"math/rand/v2"
	"strings"
)

// DNS constants
const (
	DNSHeaderSize    = 12
	DNSMaxLabelLen   = 63
	DNSMaxNameLen    = 253
	DNSFlagsQuery    = 0x0100 // Standard query, recursion desired
	DNSFlagsNXDomain = 0x8183 // Response, NXDOMAIN
	DNSFlagsResponse = 0x8180 // Response, no error
	DNSClassIN       = 0x0001
)

// dnsBase32 is a custom base32 encoding without padding for DNS labels.
var dnsBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// WrapDNS wraps inner payload data as a DNS query.
// The inner data is base32-encoded into subdomain labels under baseDomain.
func WrapDNS(innerData []byte, baseDomain string, queryType uint16) ([]byte, uint16) {
	// Base32-encode the inner payload
	encoded := dnsBase32.EncodeToString(innerData)

	// Split encoded string into labels of max 63 chars
	var labels []string
	for len(encoded) > 0 {
		end := DNSMaxLabelLen
		if end > len(encoded) {
			end = len(encoded)
		}
		labels = append(labels, encoded[:end])
		encoded = encoded[end:]
	}

	// Append base domain labels
	baseParts := strings.Split(baseDomain, ".")
	labels = append(labels, baseParts...)

	// Build DNS query name in wire format
	var name []byte
	for _, label := range labels {
		name = append(name, byte(len(label)))
		name = append(name, []byte(label)...)
	}
	name = append(name, 0x00) // root label

	// Transaction ID
	txnID := uint16(rand.IntN(65536))

	// Build DNS packet
	buf := make([]byte, 0, DNSHeaderSize+len(name)+4)

	// Header
	buf = binary.BigEndian.AppendUint16(buf, txnID)         // Transaction ID
	buf = binary.BigEndian.AppendUint16(buf, DNSFlagsQuery) // Flags
	buf = binary.BigEndian.AppendUint16(buf, 1)             // Questions
	buf = binary.BigEndian.AppendUint16(buf, 0)             // Answers
	buf = binary.BigEndian.AppendUint16(buf, 0)             // Authority
	buf = binary.BigEndian.AppendUint16(buf, 0)             // Additional

	// Question section
	buf = append(buf, name...)
	buf = binary.BigEndian.AppendUint16(buf, queryType)  // Type
	buf = binary.BigEndian.AppendUint16(buf, DNSClassIN) // Class

	return buf, txnID
}

// UnwrapDNS tries to extract inner payload from a DNS query packet.
// It strips the base domain suffix from the query name, concatenates
// the remaining labels, and base32-decodes them.
func UnwrapDNS(data []byte, hmacKey []byte) (inner []byte, txnID uint16, ok bool) {
	if len(data) < DNSHeaderSize+5 {
		return nil, 0, false
	}

	txnID = binary.BigEndian.Uint16(data[0:2])

	// Parse query name starting at offset 12
	labels, _, parseOK := parseDNSLabels(data, DNSHeaderSize)
	if !parseOK || len(labels) < 2 {
		return nil, 0, false
	}

	// The last N labels are the base domain — we don't know how many,
	// but base domains typically have 2-3 parts.
	// Strategy: try removing last 1, 2, 3, 4 labels and decode the rest.
	for stripCount := 1; stripCount <= 4 && stripCount < len(labels); stripCount++ {
		dataLabels := labels[:len(labels)-stripCount]
		encoded := strings.Join(dataLabels, "")

		decoded, err := dnsBase32.DecodeString(encoded)
		if err != nil {
			continue
		}

		if _, valid := VerifyAndExtractInner(decoded, hmacKey); valid {
			return decoded, txnID, true
		}
	}

	return nil, 0, false
}

// WrapDNSResponse wraps inner payload data as a DNS response matching a query's transaction ID.
func WrapDNSResponse(innerData []byte, baseDomain string, queryType uint16, txnID uint16) []byte {
	encoded := dnsBase32.EncodeToString(innerData)

	var labels []string
	for len(encoded) > 0 {
		end := DNSMaxLabelLen
		if end > len(encoded) {
			end = len(encoded)
		}
		labels = append(labels, encoded[:end])
		encoded = encoded[end:]
	}

	baseParts := strings.Split(baseDomain, ".")
	labels = append(labels, baseParts...)

	var name []byte
	for _, label := range labels {
		name = append(name, byte(len(label)))
		name = append(name, []byte(label)...)
	}
	name = append(name, 0x00)

	buf := make([]byte, 0, DNSHeaderSize+len(name)+4)

	// Header — response
	buf = binary.BigEndian.AppendUint16(buf, txnID)
	buf = binary.BigEndian.AppendUint16(buf, DNSFlagsResponse) // Response, no error
	buf = binary.BigEndian.AppendUint16(buf, 1)                // Questions
	buf = binary.BigEndian.AppendUint16(buf, 1)                // Answers = 1
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, 0)

	// Question section (echoed)
	buf = append(buf, name...)
	buf = binary.BigEndian.AppendUint16(buf, queryType)
	buf = binary.BigEndian.AppendUint16(buf, DNSClassIN)

	// Answer section — pointer to name + TXT record with dummy data
	buf = append(buf, 0xC0, 0x0C)                        // Name pointer to offset 12
	buf = binary.BigEndian.AppendUint16(buf, 16)         // Type TXT
	buf = binary.BigEndian.AppendUint16(buf, DNSClassIN) // Class IN
	buf = binary.BigEndian.AppendUint32(buf, 300)        // TTL 5 minutes
	txtData := []byte{byte(len(innerData))}
	txtData = append(txtData, innerData...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(txtData)))
	buf = append(buf, txtData...)

	return buf
}

// parseDNSLabels parses DNS wire-format labels starting at offset.
// Returns the labels and the offset after the name.
func parseDNSLabels(data []byte, offset int) ([]string, int, bool) {
	var labels []string
	seen := make(map[int]bool)
	origOffset := offset

	for offset < len(data) {
		if seen[offset] {
			return nil, 0, false // loop protection
		}
		seen[offset] = true

		labelLen := int(data[offset])
		if labelLen == 0 {
			if offset == origOffset {
				return nil, 0, false // empty name
			}
			return labels, offset + 1, true
		}

		// Check for DNS name compression (pointer)
		if labelLen&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				return nil, 0, false
			}
			// Follow pointer — but we don't need to for our purposes
			// Just stop here; the data labels before the pointer are what we need
			return labels, offset + 2, true
		}

		offset++
		if offset+labelLen > len(data) {
			return nil, 0, false
		}
		labels = append(labels, string(data[offset:offset+labelLen]))
		offset += labelLen
	}

	return nil, 0, false
}

// IsValidDNSQuery checks if data looks like a valid DNS query.
func IsValidDNSQuery(data []byte) bool {
	if len(data) < DNSHeaderSize+5 {
		return false
	}
	flags := binary.BigEndian.Uint16(data[2:4])
	// QR bit should be 0 (query), Opcode should be 0 (standard query)
	if flags&0x8000 != 0 { // QR bit set = response, not query
		return false
	}
	qdCount := binary.BigEndian.Uint16(data[4:6])
	if qdCount == 0 || qdCount > 10 {
		return false
	}
	// Check that question section starts with a valid label
	if data[DNSHeaderSize] == 0 || data[DNSHeaderSize] > 63 {
		return false
	}
	return true
}
