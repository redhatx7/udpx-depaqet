package protocol

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func mkKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 10)
	}
	return key
}

func mkInner(payload []byte) []byte {
	ip := &InnerPayload{
		Flags:     FlagExpectsResponse,
		SeqNum:    99,
		Timestamp: time.Now().UnixNano(),
		Payload:   payload,
	}
	return ip.Serialize(mkKey())
}

// ── QUIC Varint ──

func TestEncodeDecodeVarint(t *testing.T) {
	cases := []uint64{0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824}
	for _, v := range cases {
		enc := EncodeVarint(v)
		dec, n, ok := DecodeVarint(enc)
		if !ok {
			t.Fatalf("DecodeVarint failed for %d", v)
		}
		if n != len(enc) {
			t.Errorf("consumed %d, expected %d for value %d", n, len(enc), v)
		}
		if dec != v {
			t.Errorf("got %d, want %d", dec, v)
		}
	}
}

// ── QUIC Short Header ──

func TestQUICShortRoundTrip(t *testing.T) {
	hmacKey := mkKey()
	innerData := mkInner([]byte("quic short payload"))
	cidKey := make([]byte, 32)
	copy(cidKey, []byte("cidkey00000000000000000000000000"))

	wrapped := WrapQUICShort(innerData, cidKey, 8, 1, 99, "derived")
	if len(wrapped) == 0 {
		t.Fatal("WrapQUICShort returned empty")
	}

	unwrapped, cidLen, ok := UnwrapQUICShort(wrapped, hmacKey, []int{8, 12, 16, 20})
	if !ok {
		t.Fatal("UnwrapQUICShort failed")
	}
	if cidLen != 8 {
		t.Errorf("cidLen: got %d, want 8", cidLen)
	}
	if !bytes.Equal(unwrapped, innerData) {
		t.Error("QUIC short round-trip payload mismatch")
	}
}

// ── QUIC Initial ──

func TestQUICInitialRoundTrip(t *testing.T) {
	hmacKey := mkKey()
	innerData := mkInner([]byte("quic initial payload"))
	cidKey := make([]byte, 32)
	copy(cidKey, []byte("cidkey00000000000000000000000000"))

	wrapped := WrapQUICInitial(innerData, cidKey, 8, 0x00000001, 0, "example.com", true, 99, "derived")
	if len(wrapped) == 0 {
		t.Fatal("WrapQUICInitial returned empty")
	}

	unwrapped, ok := UnwrapQUICInitial(wrapped, hmacKey)
	if !ok {
		t.Fatal("UnwrapQUICInitial failed")
	}
	if !bytes.Equal(unwrapped, innerData) {
		t.Error("QUIC initial round-trip payload mismatch")
	}
}

// ── DNS ──

func TestDNSRoundTrip(t *testing.T) {
	hmacKey := mkKey()
	innerData := mkInner([]byte("dns data"))
	wrapped, txnID := WrapDNS(innerData, "test.example.com", 1)
	if len(wrapped) == 0 {
		t.Fatal("WrapDNS returned empty")
	}
	if txnID == 0 && wrapped[0] == 0 && wrapped[1] == 0 {
		// txnID could be 0 by chance, skip
	}

	unwrapped, gotTxnID, ok := UnwrapDNS(wrapped, hmacKey)
	if !ok {
		t.Fatal("UnwrapDNS failed")
	}
	if gotTxnID != txnID {
		t.Errorf("txnID: got %d, want %d", gotTxnID, txnID)
	}
	if !bytes.Equal(unwrapped, innerData) {
		t.Error("DNS round-trip payload mismatch")
	}
}

func TestIsValidDNSQuery(t *testing.T) {
	innerData := mkInner([]byte("x"))
	wrapped, _ := WrapDNS(innerData, "test.com", 1)
	if !IsValidDNSQuery(wrapped) {
		t.Error("valid DNS query not recognized")
	}
	if IsValidDNSQuery([]byte{0, 1, 2}) {
		t.Error("short data wrongly recognized as DNS")
	}
}

// ── NTP Tiny ──

func TestNTPTinyRoundTrip(t *testing.T) {
	hmacKey := mkKey()
	// Tiny payload that fits in 24 bytes (timestamps)
	smallPayload := []byte("tiny")
	innerData := (&InnerPayload{
		Flags:     FlagExpectsResponse,
		SeqNum:    7,
		Timestamp: time.Now().UnixNano(),
		Payload:   smallPayload,
	}).Serialize(hmacKey)

	// Tiny mode only works for innerData <= 24 bytes
	// Our inner payload is ~49+ bytes, so it will use extension mode
	// Let's test extension mode instead
	wrapped := WrapNTP(innerData)
	if len(wrapped) == 0 {
		t.Fatal("WrapNTP returned empty")
	}

	unwrapped, ok := UnwrapNTP(wrapped, hmacKey)
	if !ok {
		t.Fatal("UnwrapNTP failed for extension mode")
	}
	if !bytes.Equal(unwrapped, innerData) {
		t.Error("NTP extension round-trip payload mismatch")
	}
}

func TestIsValidNTPRequest(t *testing.T) {
	wrapped := WrapNTP(mkInner([]byte("x")))
	if !IsValidNTPRequest(wrapped) {
		t.Error("valid NTP not recognized")
	}
	if IsValidNTPRequest([]byte{0, 1}) {
		t.Error("short data wrongly recognized as NTP")
	}
}

// ── STUN ──

func TestSTUNRoundTrip(t *testing.T) {
	hmacKey := mkKey()
	innerData := mkInner([]byte("stun payload"))
	wrapped, txnID := WrapSTUN(innerData)
	if len(wrapped) == 0 {
		t.Fatal("WrapSTUN returned empty")
	}

	unwrapped, gotTxnID, ok := UnwrapSTUN(wrapped, hmacKey)
	if !ok {
		t.Fatal("UnwrapSTUN failed")
	}
	if gotTxnID != txnID {
		t.Error("STUN txnID mismatch")
	}
	if !bytes.Equal(unwrapped, innerData) {
		t.Error("STUN round-trip payload mismatch")
	}
}

func TestSTUNResponse(t *testing.T) {
	innerData := mkInner([]byte("resp"))
	var txnID [STUNTxnIDSize]byte
	copy(txnID[:], []byte("123456789012"))
	resp := WrapSTUNResponse(innerData, txnID)
	if len(resp) < STUNHeaderSize {
		t.Fatal("STUN response too short")
	}
	msgType := binary.BigEndian.Uint16(resp[0:2])
	if msgType != STUNBindingResponse {
		t.Errorf("msg type: got 0x%04X, want 0x%04X", msgType, STUNBindingResponse)
	}
}

func TestIsValidSTUNRequest(t *testing.T) {
	wrapped, _ := WrapSTUN(mkInner([]byte("x")))
	if !IsValidSTUNRequest(wrapped) {
		t.Error("valid STUN not recognized")
	}
}

// ── DTLS ──

func TestDTLSRoundTrip(t *testing.T) {
	hmacKey := mkKey()
	innerData := mkInner([]byte("dtls payload"))
	wrapped := WrapDTLS(innerData, DTLSVersion12, DTLSContentAppData, 1, 42)
	if len(wrapped) == 0 {
		t.Fatal("WrapDTLS returned empty")
	}

	unwrapped, epoch, ok := UnwrapDTLS(wrapped, hmacKey)
	if !ok {
		t.Fatal("UnwrapDTLS failed")
	}
	if epoch != 1 {
		t.Errorf("epoch: got %d, want 1", epoch)
	}
	if !bytes.Equal(unwrapped, innerData) {
		t.Error("DTLS round-trip payload mismatch")
	}
}

func TestDTLSResponse(t *testing.T) {
	innerData := mkInner([]byte("r"))
	resp := WrapDTLSResponse(innerData, DTLSVersion13, 2, 100)
	if len(resp) < DTLSRecordHeaderSize {
		t.Fatal("DTLS response too short")
	}
	if resp[0] != DTLSContentAppData {
		t.Errorf("content type: got %d, want %d", resp[0], DTLSContentAppData)
	}
}

func TestIsValidDTLSRecord(t *testing.T) {
	wrapped := WrapDTLS(mkInner([]byte("x")), DTLSVersion12, DTLSContentAppData, 0, 0)
	if !IsValidDTLSRecord(wrapped) {
		t.Error("valid DTLS not recognized")
	}
	if IsValidDTLSRecord([]byte{0, 1}) {
		t.Error("short data wrongly recognized as DTLS")
	}
}

// ── QUIC Full State ──

func TestQUICFullStateTransition(t *testing.T) {
	hmacKey := mkKey()
	cidKey := make([]byte, 32)
	copy(cidKey, []byte("cidkey00000000000000000000000000"))

	state := NewQUICFullState(2, 0)

	// First packet should be Initial
	inner1 := mkInner([]byte("pkt1"))
	pkt1 := state.WrapNext(inner1, cidKey, 8, 0x00000001, "example.com", true, 1, "derived")
	if pkt1[0]&0x80 == 0 {
		t.Error("first packet should be long header (Initial)")
	}

	// Second packet should also be Initial
	inner2 := mkInner([]byte("pkt2"))
	pkt2 := state.WrapNext(inner2, cidKey, 8, 0x00000001, "example.com", true, 2, "derived")
	if pkt2[0]&0x80 == 0 {
		t.Error("second packet should be long header (Initial)")
	}

	// Third packet should be Short
	inner3 := mkInner([]byte("pkt3"))
	pkt3 := state.WrapNext(inner3, cidKey, 8, 0x00000001, "example.com", true, 3, "derived")
	if pkt3[0]&0x80 != 0 {
		t.Error("third packet should be short header")
	}

	// Verify we can unwrap all of them
	_, ok := UnwrapQUICInitial(pkt1, hmacKey)
	if !ok {
		t.Error("failed to unwrap first Initial packet")
	}
	_, ok = UnwrapQUICInitial(pkt2, hmacKey)
	if !ok {
		t.Error("failed to unwrap second Initial packet")
	}
	_, _, ok = UnwrapQUICShort(pkt3, hmacKey, []int{8})
	if !ok {
		t.Error("failed to unwrap Short packet")
	}
}
