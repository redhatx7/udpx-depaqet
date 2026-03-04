package protocol

import (
	"crypto/rand"
	"encoding/binary"
)

// STUN constants
const (
	STUNHeaderSize      = 20
	STUNMagicCookie     = 0x2112A442
	STUNBindingRequest  = 0x0001
	STUNBindingResponse = 0x0101
	STUNAttrFingerprint = 0x8028 // We reuse this type for our data
	STUNTxnIDSize       = 12
)

// WrapSTUN wraps inner payload data in a STUN Binding Request.
func WrapSTUN(innerData []byte) ([]byte, [STUNTxnIDSize]byte) {
	// Pad inner data to 4-byte boundary
	paddedLen := (len(innerData) + 3) &^ 3
	padded := make([]byte, paddedLen)
	copy(padded, innerData)

	// STUN attribute: type(2) + length(2) + value(paddedLen)
	attrLen := 4 + paddedLen

	// Transaction ID (12 random bytes)
	var txnID [STUNTxnIDSize]byte
	rand.Read(txnID[:])

	// STUN message length = total attributes length (not including header)
	msgLen := attrLen

	buf := make([]byte, 0, STUNHeaderSize+msgLen)

	// Header
	buf = binary.BigEndian.AppendUint16(buf, STUNBindingRequest) // Type
	buf = binary.BigEndian.AppendUint16(buf, uint16(msgLen))     // Length
	buf = binary.BigEndian.AppendUint32(buf, STUNMagicCookie)    // Magic Cookie
	buf = append(buf, txnID[:]...)                               // Transaction ID

	// Attribute
	buf = binary.BigEndian.AppendUint16(buf, STUNAttrFingerprint)    // Attribute Type
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(innerData))) // Attribute Length (unpadded)
	buf = append(buf, padded...)                                     // Attribute Value (padded)

	return buf, txnID
}

// UnwrapSTUN tries to extract inner payload from a STUN message.
func UnwrapSTUN(data []byte, hmacKey []byte) (inner []byte, txnID [STUNTxnIDSize]byte, ok bool) {
	if len(data) < STUNHeaderSize {
		return nil, txnID, false
	}

	// Verify magic cookie
	cookie := binary.BigEndian.Uint32(data[4:8])
	if cookie != STUNMagicCookie {
		return nil, txnID, false
	}

	copy(txnID[:], data[8:20])

	msgLen := int(binary.BigEndian.Uint16(data[2:4]))
	if 20+msgLen > len(data) {
		msgLen = len(data) - 20
	}

	// Parse attributes
	offset := STUNHeaderSize
	for offset+4 <= STUNHeaderSize+msgLen {
		attrType := binary.BigEndian.Uint16(data[offset : offset+2])
		attrLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		attrPaddedLen := (attrLen + 3) &^ 3

		if offset+4+attrLen > len(data) {
			break
		}

		if attrType == STUNAttrFingerprint {
			attrData := data[offset+4 : offset+4+attrLen]
			if _, valid := VerifyAndExtractInner(attrData, hmacKey); valid {
				result := make([]byte, len(attrData))
				copy(result, attrData)
				return result, txnID, true
			}
		}

		offset += 4 + attrPaddedLen
	}

	return nil, txnID, false
}

// WrapSTUNResponse wraps inner payload data in a STUN Binding Response.
func WrapSTUNResponse(innerData []byte, txnID [STUNTxnIDSize]byte) []byte {
	paddedLen := (len(innerData) + 3) &^ 3
	padded := make([]byte, paddedLen)
	copy(padded, innerData)

	attrLen := 4 + paddedLen
	msgLen := attrLen

	buf := make([]byte, 0, STUNHeaderSize+msgLen)

	// Header — response
	buf = binary.BigEndian.AppendUint16(buf, STUNBindingResponse)
	buf = binary.BigEndian.AppendUint16(buf, uint16(msgLen))
	buf = binary.BigEndian.AppendUint32(buf, STUNMagicCookie)
	buf = append(buf, txnID[:]...)

	// Attribute
	buf = binary.BigEndian.AppendUint16(buf, STUNAttrFingerprint)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(innerData)))
	buf = append(buf, padded...)

	return buf
}

// IsValidSTUNRequest checks if data looks like a valid STUN Binding Request.
func IsValidSTUNRequest(data []byte) bool {
	if len(data) < STUNHeaderSize {
		return false
	}
	msgType := binary.BigEndian.Uint16(data[0:2])
	cookie := binary.BigEndian.Uint32(data[4:8])
	if cookie != STUNMagicCookie {
		return false
	}
	// STUN message type should have first two bits = 0
	if msgType&0xC000 != 0 {
		return false
	}
	return msgType == STUNBindingRequest
}
