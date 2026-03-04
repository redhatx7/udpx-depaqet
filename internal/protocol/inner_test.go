package protocol

import (
	"bytes"
	"testing"
	"time"
)

func testHMACKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func TestInnerSerializeAndParse(t *testing.T) {
	key := testHMACKey()
	payload := []byte("hello world test payload")
	padding := []byte{0xAA, 0xBB, 0xCC}

	inner := &InnerPayload{
		Flags:     FlagExpectsResponse,
		SeqNum:    42,
		Timestamp: time.Now().UnixNano(),
		Payload:   payload,
		Padding:   padding,
	}

	data := inner.Serialize(key)
	if len(data) < MinInnerSize {
		t.Fatalf("serialized data too small: %d < %d", len(data), MinInnerSize)
	}

	parsed, err := ParseInner(data, key)
	if err != nil {
		t.Fatalf("ParseInner failed: %v", err)
	}
	if parsed.SeqNum != inner.SeqNum {
		t.Errorf("SeqNum mismatch: got %d, want %d", parsed.SeqNum, inner.SeqNum)
	}
	if parsed.Flags != inner.Flags {
		t.Errorf("Flags mismatch: got %d, want %d", parsed.Flags, inner.Flags)
	}
	if !bytes.Equal(parsed.Payload, payload) {
		t.Errorf("Payload mismatch")
	}
}

func TestInnerFragmentRoundTrip(t *testing.T) {
	key := testHMACKey()
	inner := &InnerPayload{
		Flags:     FlagFragment | FlagExpectsResponse,
		SeqNum:    100,
		Timestamp: time.Now().UnixNano(),
		FragID:    5555,
		FragIndex: 2,
		FragTotal: 5,
		Payload:   []byte("fragment data"),
	}

	data := inner.Serialize(key)
	parsed, err := ParseInner(data, key)
	if err != nil {
		t.Fatalf("ParseInner failed: %v", err)
	}
	if parsed.FragID != 5555 {
		t.Errorf("FragID: got %d, want 5555", parsed.FragID)
	}
	if parsed.FragIndex != 2 {
		t.Errorf("FragIndex: got %d, want 2", parsed.FragIndex)
	}
	if parsed.FragTotal != 5 {
		t.Errorf("FragTotal: got %d, want 5", parsed.FragTotal)
	}
}

func TestInnerBadHMAC(t *testing.T) {
	key := testHMACKey()
	inner := &InnerPayload{SeqNum: 1, Payload: []byte("test")}
	data := inner.Serialize(key)
	data[10] ^= 0xFF
	_, err := ParseInner(data, key)
	if err == nil {
		t.Fatal("expected error for tampered HMAC")
	}
}

func TestInnerTooShort(t *testing.T) {
	_, err := ParseInner([]byte{1, 2, 3}, testHMACKey())
	if err == nil {
		t.Fatal("expected error for short data")
	}
}

func TestInnerBadMagic(t *testing.T) {
	data := make([]byte, MinInnerSize)
	data[0] = 0xFF
	data[1] = 0xFF
	_, err := ParseInner(data, testHMACKey())
	if err == nil {
		t.Fatal("expected error for bad magic")
	}
}
