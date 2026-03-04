package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

// ── QUIC Variable-Length Integer Encoding (RFC 9000 Section 16) ──

// EncodeVarint encodes a value as a QUIC variable-length integer.
func EncodeVarint(v uint64) []byte {
	switch {
	case v <= 63:
		return []byte{byte(v)}
	case v <= 16383:
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(v)|0x4000)
		return b
	case v <= 1073741823:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(v)|0x80000000)
		return b
	default:
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, v|0xC000000000000000)
		return b
	}
}

// DecodeVarint decodes a QUIC variable-length integer from data.
// Returns (value, bytes consumed, ok).
func DecodeVarint(data []byte) (uint64, int, bool) {
	if len(data) == 0 {
		return 0, 0, false
	}
	prefix := data[0] >> 6
	switch prefix {
	case 0:
		return uint64(data[0] & 0x3F), 1, true
	case 1:
		if len(data) < 2 {
			return 0, 0, false
		}
		v := binary.BigEndian.Uint16(data[:2]) & 0x3FFF
		return uint64(v), 2, true
	case 2:
		if len(data) < 4 {
			return 0, 0, false
		}
		v := binary.BigEndian.Uint32(data[:4]) & 0x3FFFFFFF
		return uint64(v), 4, true
	case 3:
		if len(data) < 8 {
			return 0, 0, false
		}
		v := binary.BigEndian.Uint64(data[:8]) & 0x3FFFFFFFFFFFFFFF
		return uint64(v), 8, true
	}
	return 0, 0, false
}

// ── QUIC Connection ID Derivation ──

// DeriveQUICCID derives a Connection ID from the CID key and sequence number.
func DeriveQUICCID(cidKey []byte, seqNum uint32, length int) []byte {
	mac := hmac.New(sha256.New, cidKey)
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf, seqNum)
	mac.Write([]byte("quic-cid"))
	mac.Write(buf)
	full := mac.Sum(nil)
	if length > len(full) {
		length = len(full)
	}
	result := make([]byte, length)
	copy(result, full[:length])
	return result
}

// ── QUIC Short Header ──

// RandomQUICCID generates a random Connection ID of the given length.
func RandomQUICCID(length int) []byte {
	cid := make([]byte, length)
	rand.Read(cid)
	return cid
}

// WrapQUICShort wraps inner payload data in a QUIC short header.
//
// Format:
//
//	Header Byte (1B): [0][Spin][KeyPhase=0][00][PN Len=01]
//	DCID (cidLen bytes): derived from PSK or random
//	Packet Number (2B): incrementing
//	[inner payload data]
func WrapQUICShort(innerData []byte, cidKey []byte, cidLen int, pktNum uint16, seqNum uint32, cidMode string) []byte {
	// Header byte: Form bit = 0 (short header)
	// Spin bit = random, Key Phase = 0, reserved = 00, PN length = 01 (2 bytes)
	headerByte := byte(0x01) // 0_0_0_00_01
	if randBit() {
		headerByte |= 0x20 // set spin bit
	}

	var dcid []byte
	if cidMode == "random" {
		dcid = RandomQUICCID(cidLen)
	} else {
		dcid = DeriveQUICCID(cidKey, seqNum, cidLen)
	}

	buf := make([]byte, 0, 1+cidLen+2+len(innerData))
	buf = append(buf, headerByte)
	buf = append(buf, dcid...)
	buf = binary.BigEndian.AppendUint16(buf, pktNum)
	buf = append(buf, innerData...)

	return buf
}

// UnwrapQUICShort tries to extract inner payload from a QUIC short header packet.
// It tries multiple CID lengths since the server doesn't know the client's setting.
func UnwrapQUICShort(data []byte, hmacKey []byte, cidLens []int) (inner []byte, cidLen int, ok bool) {
	if len(data) == 0 {
		return nil, 0, false
	}
	// Short header: first bit must be 0
	if data[0]&0x80 != 0 {
		return nil, 0, false
	}

	for _, cl := range cidLens {
		offset := 1 + cl + 2 // header + CID + 2-byte packet number
		if offset >= len(data) {
			continue
		}
		payload := data[offset:]
		if _, valid := VerifyAndExtractInner(payload, hmacKey); valid {
			innerData := make([]byte, len(payload))
			copy(innerData, payload)
			return innerData, cl, true
		}
	}
	return nil, 0, false
}

// ── QUIC Initial (Long Header) ──

// WrapQUICInitial wraps inner payload data in a QUIC Initial (long header) packet.
func WrapQUICInitial(innerData []byte, cidKey []byte, cidLen int, version uint32, pktNum uint32, sni string, padInitial bool, seqNum uint32, cidMode string) []byte {
	// Build the fake ClientHello CRYPTO frame
	clientHello := buildFakeClientHello(sni)
	cryptoFrame := buildCryptoFrame(clientHello)

	var dcid []byte
	if cidMode == "random" {
		dcid = RandomQUICCID(cidLen)
	} else {
		dcid = DeriveQUICCID(cidKey, seqNum, cidLen)
	}

	// Random SCID (8 bytes)
	scid := make([]byte, 8)
	rand.Read(scid)

	// Calculate payload = packet number (4B) + crypto frame + inner data
	payloadContent := make([]byte, 0, 4+len(cryptoFrame)+len(innerData))
	b4 := make([]byte, 4)
	binary.BigEndian.PutUint32(b4, pktNum)
	payloadContent = append(payloadContent, b4...)
	payloadContent = append(payloadContent, cryptoFrame...)
	payloadContent = append(payloadContent, innerData...)

	// Pad to ≥1200 bytes total if requested
	if padInitial {
		// Header overhead: 1 (header) + 4 (version) + 1 (dcid len) + dcid + 1 (scid len) + scid + token varint + payload len varint
		headerSize := 1 + 4 + 1 + cidLen + 1 + 8 + 1 // token len = 0 (1 byte varint)
		payloadLenVarintMax := 4                     // worst case 4-byte varint
		totalMin := headerSize + payloadLenVarintMax + len(payloadContent)
		if totalMin < 1200 {
			padSize := 1200 - totalMin
			payloadContent = append(payloadContent, make([]byte, padSize)...)
		}
	}

	// Encode payload length as varint
	payloadLenVarint := EncodeVarint(uint64(len(payloadContent)))

	// Build packet
	buf := make([]byte, 0, 1+4+1+cidLen+1+8+1+len(payloadLenVarint)+len(payloadContent))

	// Header byte: 1100 0000 = 0xC0 (long header, Initial type)
	buf = append(buf, 0xC0)
	// Version
	buf = binary.BigEndian.AppendUint32(buf, version)
	// DCID
	buf = append(buf, byte(cidLen))
	buf = append(buf, dcid...)
	// SCID
	buf = append(buf, byte(len(scid)))
	buf = append(buf, scid...)
	// Token length = 0
	buf = append(buf, 0x00)
	// Payload length
	buf = append(buf, payloadLenVarint...)
	// Payload content (includes packet number)
	buf = append(buf, payloadContent...)

	return buf
}

// UnwrapQUICInitial tries to extract inner payload from a QUIC Initial packet.
func UnwrapQUICInitial(data []byte, hmacKey []byte) (inner []byte, ok bool) {
	if len(data) < 7 {
		return nil, false
	}
	// Must be long header with Initial type
	if data[0]&0xF0 != 0xC0 {
		return nil, false
	}

	offset := 1
	// Skip version (4 bytes)
	offset += 4

	// DCID length
	if offset >= len(data) {
		return nil, false
	}
	dcidLen := int(data[offset])
	offset++
	if offset+dcidLen > len(data) {
		return nil, false
	}
	offset += dcidLen

	// SCID length
	if offset >= len(data) {
		return nil, false
	}
	scidLen := int(data[offset])
	offset++
	if offset+scidLen > len(data) {
		return nil, false
	}
	offset += scidLen

	// Token length (varint)
	tokenLen, consumed, valid := DecodeVarint(data[offset:])
	if !valid {
		return nil, false
	}
	offset += consumed
	offset += int(tokenLen) // skip token
	if offset > len(data) {
		return nil, false
	}

	// Payload length (varint)
	payloadLen, consumed, valid := DecodeVarint(data[offset:])
	if !valid {
		return nil, false
	}
	offset += consumed

	if offset+int(payloadLen) > len(data) {
		// Use whatever is left
		payloadLen = uint64(len(data) - offset)
	}

	payloadData := data[offset : offset+int(payloadLen)]

	// Payload starts with 4-byte packet number
	if len(payloadData) < 4 {
		return nil, false
	}
	afterPktNum := payloadData[4:]

	// Scan for our inner payload — it could be after the crypto frame.
	// Try to find magic bytes and verify HMAC.
	// We must try different candidate lengths because QUIC padding may follow
	// the inner payload, and including those bytes would corrupt HMAC verification.
	for i := 0; i+MinInnerSize <= len(afterPktNum); i++ {
		if binary.BigEndian.Uint16(afterPktNum[i:i+2]) == Magic {
			// Try candidate lengths from MinInnerSize upward
			for end := i + MinInnerSize; end <= len(afterPktNum); end++ {
				candidate := afterPktNum[i:end]
				if _, valid := VerifyAndExtractInner(candidate, hmacKey); valid {
					result := make([]byte, len(candidate))
					copy(result, candidate)
					return result, true
				}
			}
		}
	}

	return nil, false
}

// ── QUIC Full Mode State ──

// QUICFullState tracks the transition from Initial to Short headers.
type QUICFullState struct {
	mu             sync.Mutex
	packetsSent    int
	initialPackets int
	pktNum         uint32
}

// NewQUICFullState creates a new QUIC full mode state tracker.
func NewQUICFullState(initialPackets int, startPktNum uint32) *QUICFullState {
	return &QUICFullState{
		initialPackets: initialPackets,
		pktNum:         startPktNum,
	}
}

// WrapNext wraps inner payload data using the appropriate QUIC header format.
func (s *QUICFullState) WrapNext(innerData []byte, cidKey []byte, cidLen int, version uint32, sni string, padInitial bool, seqNum uint32, cidMode string) []byte {
	s.mu.Lock()
	pktNum := s.pktNum
	useInitial := s.packetsSent < s.initialPackets
	s.packetsSent++
	s.pktNum++
	s.mu.Unlock()

	if useInitial {
		return WrapQUICInitial(innerData, cidKey, cidLen, version, pktNum, sni, padInitial, seqNum, cidMode)
	}
	return WrapQUICShort(innerData, cidKey, cidLen, uint16(pktNum), seqNum, cidMode)
}

// ── Fake TLS ClientHello Builder ──

// buildFakeClientHello builds a structurally valid TLS ClientHello for DPI.
func buildFakeClientHello(sni string) []byte {
	// TLS ClientHello structure:
	// HandshakeType(1) + Length(3) + ClientVersion(2) + Random(32) +
	// SessionIDLen(1) + SessionID(32) + CipherSuitesLen(2) + CipherSuites +
	// CompressionMethodsLen(1) + CompressionMethods(1) +
	// ExtensionsLen(2) + Extensions

	var extensions []byte

	// SNI extension (type 0x0000)
	sniExt := buildSNIExtension(sni)
	extensions = append(extensions, sniExt...)

	// Supported Versions extension (type 0x002b) — advertise TLS 1.3
	extensions = append(extensions, 0x00, 0x2b) // type
	extensions = append(extensions, 0x00, 0x03) // length
	extensions = append(extensions, 0x02)       // versions list length
	extensions = append(extensions, 0x03, 0x04) // TLS 1.3

	// Key Share extension (type 0x0033) — dummy x25519
	keyShareData := make([]byte, 32)
	rand.Read(keyShareData)
	extensions = append(extensions, 0x00, 0x33)                          // type
	extensions = append(extensions, 0x00, byte(2+2+2+len(keyShareData))) // extension length
	extensions = append(extensions, 0x00, byte(2+2+len(keyShareData)))   // client key share length
	extensions = append(extensions, 0x00, 0x1d)                          // x25519 group
	extensions = append(extensions, 0x00, byte(len(keyShareData)))       // key exchange length
	extensions = append(extensions, keyShareData...)

	// Supported Groups extension (type 0x000a)
	extensions = append(extensions, 0x00, 0x0a) // type
	extensions = append(extensions, 0x00, 0x04) // length
	extensions = append(extensions, 0x00, 0x02) // groups list length
	extensions = append(extensions, 0x00, 0x1d) // x25519

	// Signature Algorithms extension (type 0x000d)
	extensions = append(extensions, 0x00, 0x0d) // type
	extensions = append(extensions, 0x00, 0x04) // length
	extensions = append(extensions, 0x00, 0x02) // algorithms list length
	extensions = append(extensions, 0x04, 0x03) // ecdsa_secp256r1_sha256

	// Build the ClientHello body
	var body []byte

	// Client Version: TLS 1.2 (for compat, TLS 1.3 uses supported_versions ext)
	body = append(body, 0x03, 0x03)

	// Random (32 bytes)
	random := make([]byte, 32)
	rand.Read(random)
	body = append(body, random...)

	// Session ID (32 bytes, random — TLS 1.3 middlebox compat)
	body = append(body, 32) // session ID length
	sessID := make([]byte, 32)
	rand.Read(sessID)
	body = append(body, sessID...)

	// Cipher Suites
	cipherSuites := []uint16{
		0x1301, // TLS_AES_128_GCM_SHA256
		0x1302, // TLS_AES_256_GCM_SHA384
		0x1303, // TLS_CHACHA20_POLY1305_SHA256
		0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	}
	body = append(body, 0x00, byte(len(cipherSuites)*2))
	for _, cs := range cipherSuites {
		body = append(body, byte(cs>>8), byte(cs))
	}

	// Compression methods
	body = append(body, 0x01, 0x00) // 1 method, null compression

	// Extensions
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)

	// Wrap in Handshake message
	var handshake []byte
	handshake = append(handshake, 0x01) // ClientHello
	handshake = append(handshake, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	handshake = append(handshake, body...)

	return handshake
}

// buildSNIExtension builds a TLS Server Name Indication extension.
func buildSNIExtension(sni string) []byte {
	sniBytes := []byte(sni)
	// SNI list entry: type(1) + name length(2) + name
	entry := make([]byte, 0, 3+len(sniBytes))
	entry = append(entry, 0x00) // host name type
	entry = append(entry, byte(len(sniBytes)>>8), byte(len(sniBytes)))
	entry = append(entry, sniBytes...)

	// SNI list: total length(2) + entries
	sniList := make([]byte, 0, 2+len(entry))
	sniList = append(sniList, byte(len(entry)>>8), byte(len(entry)))
	sniList = append(sniList, entry...)

	// Extension: type(2) + length(2) + data
	ext := make([]byte, 0, 4+len(sniList))
	ext = append(ext, 0x00, 0x00)                                // SNI extension type
	ext = append(ext, byte(len(sniList)>>8), byte(len(sniList))) // extension data length
	ext = append(ext, sniList...)

	return ext
}

// buildCryptoFrame builds a QUIC CRYPTO frame containing the handshake data.
func buildCryptoFrame(handshakeData []byte) []byte {
	var frame []byte
	frame = append(frame, 0x06) // CRYPTO frame type
	frame = append(frame, 0x00) // offset = 0 (varint)
	frame = append(frame, EncodeVarint(uint64(len(handshakeData)))...)
	frame = append(frame, handshakeData...)
	return frame
}

func randBit() bool {
	b := make([]byte, 1)
	rand.Read(b)
	return b[0]&1 != 0
}
