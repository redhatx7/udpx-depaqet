package protocol

import (
	"encoding/binary"
	"time"
)

// NTP constants
const (
	NTPHeaderSize    = 48
	NTPEpochOffset   = 2208988800 // seconds between 1900 (NTP epoch) and 1970 (Unix epoch)
	NTPExtTypeCustom = 0xF323     // Experimental extension field type
)

// WrapNTP wraps inner payload data in an NTP client request.
// Two modes:
//   - Tiny mode: if innerData <= 24 bytes, embed in timestamp fields (exactly 48 bytes)
//   - Extension mode: use NTP extension field (48 + extension bytes)
func WrapNTP(innerData []byte) []byte {
	now := time.Now()
	ntpSec := uint32(now.Unix() + NTPEpochOffset)
	ntpFrac := uint32(now.Nanosecond()) * 4 // rough approximation

	if len(innerData) <= 24 {
		return wrapNTPTiny(innerData, ntpSec, ntpFrac)
	}
	return wrapNTPExtension(innerData, ntpSec, ntpFrac)
}

// wrapNTPTiny embeds inner data in timestamp fields (Reference, Origin, Receive).
// Exactly 48 bytes output — perfect NTP mimicry.
func wrapNTPTiny(innerData []byte, ntpSec, ntpFrac uint32) []byte {
	buf := make([]byte, NTPHeaderSize)

	// Byte 0: LI=0, Version=4, Mode=3 (client) → 0x23
	buf[0] = 0x23
	// Byte 1: Stratum = 0
	buf[1] = 0
	// Byte 2: Poll = 6
	buf[2] = 6
	// Byte 3: Precision = -20 (0xEC)
	buf[3] = 0xEC

	// Bytes 4-7: Root Delay = 0
	// Bytes 8-11: Root Dispersion = 0
	// Bytes 12-15: Reference ID = 0

	// Embed inner data in timestamps:
	// Reference Timestamp: bytes 16-23 (8 bytes)
	// Origin Timestamp: bytes 24-31 (8 bytes)
	// Receive Timestamp: bytes 32-39 (8 bytes)
	// Total: 24 bytes available
	padded := make([]byte, 24)
	copy(padded, innerData)

	copy(buf[16:24], padded[0:8])   // Reference Timestamp
	copy(buf[24:32], padded[8:16])  // Origin Timestamp
	copy(buf[32:40], padded[16:24]) // Receive Timestamp

	// Transmit Timestamp: bytes 40-47 — actual time for NTP validity
	binary.BigEndian.PutUint32(buf[40:44], ntpSec)
	binary.BigEndian.PutUint32(buf[44:48], ntpFrac)

	return buf
}

// wrapNTPExtension uses NTP extension fields for larger payloads.
func wrapNTPExtension(innerData []byte, ntpSec, ntpFrac uint32) []byte {
	// Extension field must be padded to multiple of 4
	extDataLen := len(innerData)
	paddedLen := (extDataLen + 3) &^ 3 // round up to 4-byte boundary
	extFieldLen := 4 + paddedLen       // type(2) + length(2) + data

	buf := make([]byte, NTPHeaderSize+extFieldLen)

	// NTP header
	buf[0] = 0x23 // LI=0, Version=4, Mode=3 (client)
	buf[1] = 0    // Stratum
	buf[2] = 6    // Poll
	buf[3] = 0xEC // Precision

	// Reference Timestamp: current time
	binary.BigEndian.PutUint32(buf[16:20], ntpSec)
	binary.BigEndian.PutUint32(buf[20:24], ntpFrac)

	// Transmit Timestamp: current time
	binary.BigEndian.PutUint32(buf[40:44], ntpSec)
	binary.BigEndian.PutUint32(buf[44:48], ntpFrac)

	// Extension field
	offset := NTPHeaderSize
	binary.BigEndian.PutUint16(buf[offset:offset+2], NTPExtTypeCustom)      // Type
	binary.BigEndian.PutUint16(buf[offset+2:offset+4], uint16(extFieldLen)) // Length
	copy(buf[offset+4:], innerData)

	return buf
}

// UnwrapNTP tries to extract inner payload from an NTP packet.
// Tries extension field first, then tiny (timestamp) mode.
func UnwrapNTP(data []byte, hmacKey []byte) (inner []byte, ok bool) {
	if len(data) < NTPHeaderSize {
		return nil, false
	}

	// Check it looks like NTP: version 3 or 4, mode 3 (client) or 4 (server)
	version := (data[0] >> 3) & 0x07
	mode := data[0] & 0x07
	if version < 3 || version > 4 {
		return nil, false
	}
	if mode != 3 && mode != 4 {
		return nil, false
	}

	// Try extension field mode first (data > 48 bytes)
	if len(data) > NTPHeaderSize {
		offset := NTPHeaderSize
		for offset+4 <= len(data) {
			extType := binary.BigEndian.Uint16(data[offset : offset+2])
			extLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
			if extLen < 4 || offset+extLen > len(data) {
				break
			}
			if extType == NTPExtTypeCustom {
				extData := data[offset+4 : offset+extLen]
				// Extension field data is padded to 4-byte boundary.
				// Try trimming 0-3 trailing pad bytes to find the real inner payload.
				for trim := 0; trim < 4 && trim < len(extData); trim++ {
					candidate := extData[:len(extData)-trim]
					if len(candidate) < MinInnerSize {
						break
					}
					if _, valid := VerifyAndExtractInner(candidate, hmacKey); valid {
						result := make([]byte, len(candidate))
						copy(result, candidate)
						return result, true
					}
				}
			}
			offset += extLen
		}
	}

	// Try tiny mode: extract from timestamp fields (bytes 16-39)
	if len(data) >= NTPHeaderSize {
		timestampData := data[16:40] // 24 bytes across 3 timestamp fields
		if _, valid := VerifyAndExtractInner(timestampData, hmacKey); valid {
			result := make([]byte, 24)
			copy(result, timestampData)
			return result, true
		}
	}

	return nil, false
}

// WrapNTPResponse wraps inner payload as an NTP server response.
func WrapNTPResponse(innerData []byte) []byte {
	now := time.Now()
	ntpSec := uint32(now.Unix() + NTPEpochOffset)
	ntpFrac := uint32(now.Nanosecond()) * 4

	if len(innerData) <= 24 {
		buf := make([]byte, NTPHeaderSize)
		// NTP server response header
		buf[0] = 0x24 // LI=0, Version=4, Mode=4 (server)
		buf[1] = 2    // Stratum = 2
		buf[2] = 6    // Poll
		buf[3] = 0xEC // Precision

		// Embed data in timestamps
		padded := make([]byte, 24)
		copy(padded, innerData)
		copy(buf[16:24], padded[0:8])
		copy(buf[24:32], padded[8:16])
		copy(buf[32:40], padded[16:24])

		binary.BigEndian.PutUint32(buf[40:44], ntpSec)
		binary.BigEndian.PutUint32(buf[44:48], ntpFrac)
		return buf
	}

	// Extension mode
	extDataLen := len(innerData)
	paddedLen := (extDataLen + 3) &^ 3
	extFieldLen := 4 + paddedLen

	buf := make([]byte, NTPHeaderSize+extFieldLen)
	buf[0] = 0x24 // Mode=4 (server)
	buf[1] = 2    // Stratum
	buf[2] = 6
	buf[3] = 0xEC

	binary.BigEndian.PutUint32(buf[16:20], ntpSec)
	binary.BigEndian.PutUint32(buf[20:24], ntpFrac)
	binary.BigEndian.PutUint32(buf[40:44], ntpSec)
	binary.BigEndian.PutUint32(buf[44:48], ntpFrac)

	offset := NTPHeaderSize
	binary.BigEndian.PutUint16(buf[offset:offset+2], NTPExtTypeCustom)
	binary.BigEndian.PutUint16(buf[offset+2:offset+4], uint16(extFieldLen))
	copy(buf[offset+4:], innerData)

	return buf
}

// IsValidNTPRequest checks if data looks like a valid NTP client request.
func IsValidNTPRequest(data []byte) bool {
	if len(data) < NTPHeaderSize {
		return false
	}
	// Must be exactly 48 bytes for a basic NTP packet
	// (extensions allowed, but basic NTP is 48)
	mode := data[0] & 0x07
	version := (data[0] >> 3) & 0x07
	return mode == 3 && (version == 3 || version == 4)
}
