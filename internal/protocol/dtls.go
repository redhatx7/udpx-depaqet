package protocol

import (
	"encoding/binary"
)

// DTLS constants
const (
	DTLSRecordHeaderSize = 13
	DTLSContentAppData   = 23
	DTLSVersion12        = 0xFEFD
	DTLSVersion13        = 0xFEFC
)

// WrapDTLS wraps inner payload data in a DTLS Application Data record.
func WrapDTLS(innerData []byte, version uint16, contentType uint8, epoch uint16, seqNum uint64) []byte {
	buf := make([]byte, 0, DTLSRecordHeaderSize+len(innerData))

	// Content Type
	buf = append(buf, contentType)
	// Version
	buf = binary.BigEndian.AppendUint16(buf, version)
	// Epoch (2 bytes)
	buf = binary.BigEndian.AppendUint16(buf, epoch)
	// Sequence Number (6 bytes) — lower 6 bytes of seqNum
	seqBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(seqBytes, seqNum)
	buf = append(buf, seqBytes[2:8]...) // 6 bytes
	// Length
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(innerData)))
	// Payload
	buf = append(buf, innerData...)

	return buf
}

// UnwrapDTLS tries to extract inner payload from a DTLS record.
func UnwrapDTLS(data []byte, hmacKey []byte) (inner []byte, epoch uint16, ok bool) {
	if len(data) < DTLSRecordHeaderSize {
		return nil, 0, false
	}

	contentType := data[0]
	version := binary.BigEndian.Uint16(data[1:3])

	// Validate: content type should be 23 (application data) or 22 (handshake) or 20 (change cipher spec)
	if contentType != 23 && contentType != 22 && contentType != 20 {
		return nil, 0, false
	}

	// Validate DTLS version
	if version != DTLSVersion12 && version != DTLSVersion13 {
		return nil, 0, false
	}

	epoch = binary.BigEndian.Uint16(data[3:5])
	recordLen := int(binary.BigEndian.Uint16(data[11:13]))

	payload := data[DTLSRecordHeaderSize:]
	if recordLen < len(payload) {
		payload = payload[:recordLen]
	}

	if _, valid := VerifyAndExtractInner(payload, hmacKey); valid {
		result := make([]byte, len(payload))
		copy(result, payload)
		return result, epoch, true
	}

	return nil, 0, false
}

// WrapDTLSResponse wraps inner payload data in a DTLS record for response.
func WrapDTLSResponse(innerData []byte, version uint16, epoch uint16, seqNum uint64) []byte {
	return WrapDTLS(innerData, version, DTLSContentAppData, epoch, seqNum)
}

// IsValidDTLSRecord checks if data looks like a valid DTLS record.
func IsValidDTLSRecord(data []byte) bool {
	if len(data) < DTLSRecordHeaderSize {
		return false
	}
	contentType := data[0]
	version := binary.BigEndian.Uint16(data[1:3])
	if contentType < 20 || contentType > 25 {
		return false
	}
	return version == DTLSVersion12 || version == DTLSVersion13
}
