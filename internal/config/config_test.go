package config

import (
	"testing"
)

func TestDecodePSKValid(t *testing.T) {
	psk, err := DecodePSK("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("DecodePSK: %v", err)
	}
	if len(psk) != 32 {
		t.Errorf("PSK length: got %d, want 32", len(psk))
	}
}

func TestDecodePSKTooShort(t *testing.T) {
	_, err := DecodePSK("0123456789abcdef")
	if err == nil {
		t.Fatal("expected error for short PSK")
	}
}

func TestDecodePSKInvalidHex(t *testing.T) {
	_, err := DecodePSK("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ")
	if err == nil {
		t.Fatal("expected error for invalid hex")
	}
}

func TestDeriveKeys(t *testing.T) {
	psk, _ := DecodePSK("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	keys, err := DeriveKeys(psk)
	if err != nil {
		t.Fatalf("DeriveKeys: %v", err)
	}
	if len(keys.HMACKey) != 32 {
		t.Errorf("HMACKey length: %d", len(keys.HMACKey))
	}
	if len(keys.QUICCIDKey) != 32 {
		t.Errorf("QUICCIDKey length: %d", len(keys.QUICCIDKey))
	}
	if len(keys.XORKey) != 32 {
		t.Errorf("XORKey length: %d", len(keys.XORKey))
	}
	if string(keys.HMACKey) == string(keys.QUICCIDKey) {
		t.Error("HMACKey and QUICCIDKey should differ")
	}
	keys2, _ := DeriveKeys(psk)
	if string(keys.HMACKey) != string(keys2.HMACKey) {
		t.Error("HMACKey should be deterministic")
	}
}

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("53,123,443,3478")
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	if len(ports) != 4 {
		t.Fatalf("expected 4 ports, got %d", len(ports))
	}
	expected := []uint16{53, 123, 443, 3478}
	for i, p := range ports {
		if p != expected[i] {
			t.Errorf("port %d: got %d, want %d", i, p, expected[i])
		}
	}
}

func TestParsePortsInvalid(t *testing.T) {
	_, err := ParsePorts("abc")
	if err == nil {
		t.Fatal("expected error for invalid port")
	}
}

func TestClientConfigDefaults(t *testing.T) {
	cfg := &ClientConfig{}
	cfg.ApplyDefaults()
	if cfg.SourcePort.Mode != "ephemeral" {
		t.Errorf("SourcePort.Mode: got %q", cfg.SourcePort.Mode)
	}
	if cfg.Mimicry.Protocol != "none" {
		t.Errorf("Mimicry.Protocol: got %q", cfg.Mimicry.Protocol)
	}
	if cfg.Payload.Size != 64 {
		t.Errorf("Payload.Size: got %d", cfg.Payload.Size)
	}
	if cfg.Test.Count != 20 {
		t.Errorf("Test.Count: got %d", cfg.Test.Count)
	}
}

func TestServerConfigDefaults(t *testing.T) {
	cfg := &ServerConfig{}
	cfg.ApplyDefaults()
	if len(cfg.ListenPorts) == 0 {
		t.Error("expected default listen ports")
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel: got %q", cfg.LogLevel)
	}
}
