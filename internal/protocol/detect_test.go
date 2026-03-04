package protocol

import (
	"testing"
	"time"
)

func detectKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 10)
	}
	return key
}

func detectInner(payload []byte) []byte {
	ip := &InnerPayload{
		Flags:     FlagExpectsResponse,
		SeqNum:    1,
		Timestamp: time.Now().UnixNano(),
		Payload:   payload,
	}
	return ip.Serialize(detectKey())
}

func TestClassifyRaw(t *testing.T) {
	key := detectKey()
	data := detectInner([]byte("raw packet"))
	cls := ClassifyPacket(data, key, 8080)
	if cls.Type != PacketOurs {
		t.Fatalf("expected PacketOurs, got %d", cls.Type)
	}
	if cls.Mimicry != "none" {
		t.Errorf("mimicry: got %q, want %q", cls.Mimicry, "none")
	}
}

func TestClassifyQUICShort(t *testing.T) {
	key := detectKey()
	innerData := detectInner([]byte("qs"))
	cidKey := make([]byte, 32)
	copy(cidKey, []byte("cidkey00000000000000000000000000"))
	wrapped := WrapQUICShort(innerData, cidKey, 8, 1, 1, "derived")

	cls := ClassifyPacket(wrapped, key, 443)
	if cls.Type != PacketOurs {
		t.Fatalf("expected PacketOurs, got %d", cls.Type)
	}
	if cls.Mimicry != "quic-short" {
		t.Errorf("mimicry: got %q, want %q", cls.Mimicry, "quic-short")
	}
	if cls.CIDLen != 8 {
		t.Errorf("CIDLen: got %d, want 8", cls.CIDLen)
	}
}

func TestClassifyQUICInitial(t *testing.T) {
	key := detectKey()
	innerData := detectInner([]byte("qi"))
	cidKey := make([]byte, 32)
	copy(cidKey, []byte("cidkey00000000000000000000000000"))
	wrapped := WrapQUICInitial(innerData, cidKey, 8, 0x00000001, 0, "example.com", true, 1, "derived")

	cls := ClassifyPacket(wrapped, key, 443)
	if cls.Type != PacketOurs {
		t.Fatalf("expected PacketOurs, got %d", cls.Type)
	}
	if cls.Mimicry != "quic-initial" {
		t.Errorf("mimicry: got %q, want %q", cls.Mimicry, "quic-initial")
	}
}

func TestClassifyNTP(t *testing.T) {
	key := detectKey()
	innerData := detectInner([]byte("ntp"))
	wrapped := WrapNTP(innerData)

	cls := ClassifyPacket(wrapped, key, 123)
	if cls.Type != PacketOurs {
		t.Fatalf("expected PacketOurs, got %d", cls.Type)
	}
	if cls.Mimicry != "ntp" {
		t.Errorf("mimicry: got %q, want %q", cls.Mimicry, "ntp")
	}
}

func TestClassifySTUN(t *testing.T) {
	key := detectKey()
	innerData := detectInner([]byte("stun"))
	wrapped, _ := WrapSTUN(innerData)

	cls := ClassifyPacket(wrapped, key, 3478)
	if cls.Type != PacketOurs {
		t.Fatalf("expected PacketOurs, got %d", cls.Type)
	}
	if cls.Mimicry != "stun" {
		t.Errorf("mimicry: got %q, want %q", cls.Mimicry, "stun")
	}
}

func TestClassifyDTLS(t *testing.T) {
	key := detectKey()
	innerData := detectInner([]byte("dtls"))
	wrapped := WrapDTLS(innerData, DTLSVersion12, DTLSContentAppData, 1, 0)

	cls := ClassifyPacket(wrapped, key, 443)
	if cls.Type != PacketOurs {
		t.Fatalf("expected PacketOurs, got %d", cls.Type)
	}
	if cls.Mimicry != "dtls" {
		t.Errorf("mimicry: got %q, want %q", cls.Mimicry, "dtls")
	}
}

func TestClassifyDNS(t *testing.T) {
	key := detectKey()
	innerData := detectInner([]byte("dns"))
	wrapped, _ := WrapDNS(innerData, "test.example.com", 1)

	cls := ClassifyPacket(wrapped, key, 53)
	if cls.Type != PacketOurs {
		t.Fatalf("expected PacketOurs, got %d", cls.Type)
	}
	if cls.Mimicry != "dns" {
		t.Errorf("mimicry: got %q, want %q", cls.Mimicry, "dns")
	}
}

func TestClassifyUnknown(t *testing.T) {
	key := detectKey()
	garbage := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04}
	cls := ClassifyPacket(garbage, key, 9999)
	if cls.Type != PacketUnknown {
		t.Errorf("expected PacketUnknown, got %d", cls.Type)
	}
}

func TestClassifyEmpty(t *testing.T) {
	cls := ClassifyPacket([]byte{}, detectKey(), 80)
	if cls.Type != PacketUnknown {
		t.Errorf("expected PacketUnknown for empty data, got %d", cls.Type)
	}
}

func TestClassifyProbeDNS(t *testing.T) {
	// Build a real DNS query (not ours) on port 53
	// Simple DNS query for "example.com" type A
	buf := make([]byte, 0, 50)
	buf = append(buf, 0x12, 0x34)   // Transaction ID
	buf = append(buf, 0x01, 0x00)   // Flags: standard query, RD
	buf = append(buf, 0x00, 0x01)   // Questions: 1
	buf = append(buf, 0x00, 0x00)   // Answers: 0
	buf = append(buf, 0x00, 0x00)   // Authority: 0
	buf = append(buf, 0x00, 0x00)   // Additional: 0
	buf = append(buf, 7)            // label length
	buf = append(buf, "example"...) // label
	buf = append(buf, 3)            // label length
	buf = append(buf, "com"...)     // label
	buf = append(buf, 0)            // root
	buf = append(buf, 0x00, 0x01)   // Type A
	buf = append(buf, 0x00, 0x01)   // Class IN

	cls := ClassifyPacket(buf, detectKey(), 53)
	if cls.Type != PacketProbe {
		t.Errorf("expected PacketProbe, got %d", cls.Type)
	}
	if cls.Protocol != "dns" {
		t.Errorf("protocol: got %q, want %q", cls.Protocol, "dns")
	}
}
