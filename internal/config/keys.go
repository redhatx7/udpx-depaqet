package config

import (
	"crypto/hkdf"
	"crypto/sha256"
)

// DerivedKeys holds all keys derived from the PSK via HKDF-SHA256.
type DerivedKeys struct {
	HMACKey    []byte // 32 bytes — for inner payload HMAC
	QUICCIDKey []byte // 32 bytes — for QUIC Connection ID derivation
	XORKey     []byte // 32 bytes — for XOR header obfuscation
}

// DeriveKeys derives all sub-keys from the raw 32-byte PSK using HKDF-SHA256.
// Salt is nil per design. Info strings differentiate each key.
func DeriveKeys(psk []byte) (*DerivedKeys, error) {
	hmacKey, err := hkdf.Key(sha256.New, psk, nil, "udp-lab-hmac", 32)
	if err != nil {
		return nil, err
	}
	quicCIDKey, err := hkdf.Key(sha256.New, psk, nil, "udp-lab-quic-cid", 32)
	if err != nil {
		return nil, err
	}
	xorKey, err := hkdf.Key(sha256.New, psk, nil, "udp-lab-xor", 32)
	if err != nil {
		return nil, err
	}
	return &DerivedKeys{
		HMACKey:    hmacKey,
		QUICCIDKey: quicCIDKey,
		XORKey:     xorKey,
	}, nil
}
