package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	Magic           uint16 = 0xDABE
	ProtocolVersion byte   = 0x01
	HMACSize               = 32
	MagicSize              = 2
	VersionSize            = 1
	FlagsSize              = 1
	SeqNumSize             = 4
	TimestampSize          = 8
	FragHeaderSize         = 4
	PadLenSize             = 1

	// Minimum inner payload: magic(2) + version(1) + flags(1) + seq(4) + ts(8) + padlen(1) + hmac(32) = 49
	MinInnerSize = MagicSize + VersionSize + FlagsSize + SeqNumSize + TimestampSize + PadLenSize + HMACSize

	// Flag bits
	FlagFragment        byte = 0x01 // bit 0
	FlagCoalesced       byte = 0x02 // bit 1
	FlagExpectsResponse byte = 0x04 // bit 2
)

// InnerPayload is the authenticated inner payload that all packets carry.
type InnerPayload struct {
	Flags     byte
	SeqNum    uint32
	Timestamp int64 // unix nanoseconds

	// Fragment header (present only if FlagFragment is set)
	FragID    uint16
	FragIndex uint8
	FragTotal uint8

	Payload []byte
	Padding []byte
}

// Serialize builds the wire-format inner payload and appends HMAC.
//
// Wire format:
//
//	Magic(2) | Version(1) | Flags(1) | SeqNum(4) | Timestamp(8)
//	[FragID(2) | FragIndex(1) | FragTotal(1)]  — only if FlagFragment set
//	Payload(variable) | Padding(variable) | PaddingLength(1)
//	HMAC-SHA256(32)
func (p *InnerPayload) Serialize(hmacKey []byte) []byte {
	hasFragHeader := p.Flags&FlagFragment != 0
	padLen := len(p.Padding)
	if padLen > 255 {
		padLen = 255
	}

	size := MagicSize + VersionSize + FlagsSize + SeqNumSize + TimestampSize
	if hasFragHeader {
		size += FragHeaderSize
	}
	size += len(p.Payload) + padLen + PadLenSize + HMACSize

	buf := make([]byte, 0, size)

	// Magic
	buf = binary.BigEndian.AppendUint16(buf, Magic)
	// Version
	buf = append(buf, ProtocolVersion)
	// Flags
	buf = append(buf, p.Flags)
	// Sequence number
	buf = binary.BigEndian.AppendUint32(buf, p.SeqNum)
	// Timestamp
	b8 := make([]byte, 8)
	binary.BigEndian.PutUint64(b8, uint64(p.Timestamp))
	buf = append(buf, b8...)

	// Fragment header
	if hasFragHeader {
		buf = binary.BigEndian.AppendUint16(buf, p.FragID)
		buf = append(buf, p.FragIndex, p.FragTotal)
	}

	// Payload
	buf = append(buf, p.Payload...)
	// Padding
	buf = append(buf, p.Padding[:padLen]...)
	// Padding length
	buf = append(buf, byte(padLen))

	// HMAC-SHA256 over everything above
	mac := computeHMAC(hmacKey, buf)
	buf = append(buf, mac...)

	return buf
}

// ParseInner parses and authenticates an inner payload from raw bytes.
func ParseInner(data []byte, hmacKey []byte) (*InnerPayload, error) {
	if len(data) < MinInnerSize {
		return nil, fmt.Errorf("inner payload too short: %d < %d", len(data), MinInnerSize)
	}

	magic := binary.BigEndian.Uint16(data[0:2])
	if magic != Magic {
		return nil, errors.New("invalid magic")
	}

	if data[2] != ProtocolVersion {
		return nil, fmt.Errorf("unsupported version: %d", data[2])
	}

	msgLen := len(data) - HMACSize
	if msgLen < 0 {
		return nil, errors.New("data too short for HMAC")
	}
	expectedMAC := data[msgLen:]
	if !verifyHMAC(hmacKey, data[:msgLen], expectedMAC) {
		return nil, errors.New("HMAC verification failed")
	}

	p := &InnerPayload{}
	p.Flags = data[3]
	p.SeqNum = binary.BigEndian.Uint32(data[4:8])
	p.Timestamp = int64(binary.BigEndian.Uint64(data[8:16]))

	offset := 16
	if p.Flags&FlagFragment != 0 {
		if offset+FragHeaderSize > msgLen {
			return nil, errors.New("truncated fragment header")
		}
		p.FragID = binary.BigEndian.Uint16(data[offset : offset+2])
		p.FragIndex = data[offset+2]
		p.FragTotal = data[offset+3]
		offset += FragHeaderSize
	}

	padLen := int(data[msgLen-1])
	payloadEnd := msgLen - PadLenSize - padLen
	if payloadEnd < offset {
		return nil, errors.New("invalid padding length")
	}

	p.Payload = make([]byte, payloadEnd-offset)
	copy(p.Payload, data[offset:payloadEnd])

	if padLen > 0 {
		p.Padding = make([]byte, padLen)
		copy(p.Padding, data[payloadEnd:payloadEnd+padLen])
	}

	return p, nil
}

// VerifyAndExtractInner checks if data contains a valid inner payload.
func VerifyAndExtractInner(data []byte, hmacKey []byte) (*InnerPayload, bool) {
	p, err := ParseInner(data, hmacKey)
	if err != nil {
		return nil, false
	}
	return p, true
}

// ComputeHMACPublic is a public wrapper for HMAC-SHA256 computation.
func ComputeHMACPublic(key, message []byte) []byte {
	return computeHMAC(key, message)
}

func computeHMAC(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

func verifyHMAC(key, message, expectedMAC []byte) bool {
	mac := computeHMAC(key, message)
	return hmac.Equal(mac, expectedMAC)
}
