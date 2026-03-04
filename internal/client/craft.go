package client

import (
	"crypto/rand"
	"encoding/binary"
	"log"
	"math"
	mrand "math/rand/v2"
	"time"

	"udpx/internal/config"
	"udpx/internal/protocol"
)

// CraftPacket creates a wire-ready packet based on the client configuration.
func CraftPacket(cfg *config.ClientConfig, keys *config.DerivedKeys, seqNum uint32, quicState *protocol.QUICFullState, dtlsSeqNum uint64) []byte {
	// Generate test payload
	payload := generatePayload(cfg.Payload.Size, cfg.Payload.EntropyMode)

	// Apply padding
	padding := generatePadding(cfg)

	// Build inner payload
	inner := &protocol.InnerPayload{
		Flags:     protocol.FlagExpectsResponse,
		SeqNum:    seqNum,
		Timestamp: time.Now().UnixNano(),
		Payload:   payload,
		Padding:   padding,
	}

	// Serialize with HMAC
	innerData := inner.Serialize(keys.HMACKey)

	// Apply XOR obfuscation if enabled
	if cfg.Payload.XORHeader.Enabled {
		innerData = applyXOR(innerData, keys.XORKey, cfg.Payload.XORHeader.KeyMode, cfg.Payload.XORHeader.Bytes, seqNum)
	}

	// Wrap in mimicry format
	return wrapMimicry(innerData, cfg, keys, seqNum, quicState, dtlsSeqNum)
}

// CraftFragmentedPackets creates multiple packets for a fragmented payload.
func CraftFragmentedPackets(cfg *config.ClientConfig, keys *config.DerivedKeys, seqNum uint32, quicState *protocol.QUICFullState, dtlsSeqNum uint64) [][]byte {
	payload := generatePayload(cfg.Payload.Size, cfg.Payload.EntropyMode)

	fragSize := cfg.Fragment.MinFragSize
	if cfg.Fragment.MaxFragSize > cfg.Fragment.MinFragSize {
		fragSize = cfg.Fragment.MinFragSize + mrand.IntN(cfg.Fragment.MaxFragSize-cfg.Fragment.MinFragSize)
	}

	// Split payload into fragments
	var fragments [][]byte
	for i := 0; i < len(payload); i += fragSize {
		end := i + fragSize
		if end > len(payload) {
			end = len(payload)
		}
		fragments = append(fragments, payload[i:end])
	}
	if len(fragments) == 0 {
		fragments = [][]byte{payload}
	}

	fragID := uint16(mrand.IntN(65536))
	total := uint8(len(fragments))

	// Build ordering
	indices := make([]int, len(fragments))
	for i := range indices {
		indices[i] = i
	}
	switch cfg.Fragment.Order {
	case "random":
		mrand.Shuffle(len(indices), func(i, j int) { indices[i], indices[j] = indices[j], indices[i] })
	case "reverse":
		for i, j := 0, len(indices)-1; i < j; i, j = i+1, j-1 {
			indices[i], indices[j] = indices[j], indices[i]
		}
	}

	var packets [][]byte
	for _, idx := range indices {
		inner := &protocol.InnerPayload{
			Flags:     protocol.FlagFragment | protocol.FlagExpectsResponse,
			SeqNum:    seqNum,
			Timestamp: time.Now().UnixNano(),
			FragID:    fragID,
			FragIndex: uint8(idx),
			FragTotal: total,
			Payload:   fragments[idx],
		}

		innerData := inner.Serialize(keys.HMACKey)
		if cfg.Payload.XORHeader.Enabled {
			innerData = applyXOR(innerData, keys.XORKey, cfg.Payload.XORHeader.KeyMode, cfg.Payload.XORHeader.Bytes, seqNum+uint32(idx))
		}

		wrapped := wrapMimicry(innerData, cfg, keys, seqNum+uint32(idx), quicState, dtlsSeqNum+uint64(idx))
		packets = append(packets, wrapped)
	}

	return packets
}

func wrapMimicry(innerData []byte, cfg *config.ClientConfig, keys *config.DerivedKeys, seqNum uint32, quicState *protocol.QUICFullState, dtlsSeqNum uint64) []byte {
	switch cfg.Mimicry.Protocol {
	case "none":
		return innerData

	case "quic-short":
		return protocol.WrapQUICShort(innerData, keys.QUICCIDKey,
			cfg.Mimicry.QUIC.DCIDLength,
			uint16(cfg.Mimicry.QUIC.StartPacketNum+seqNum),
			seqNum,
			cfg.Mimicry.QUIC.CIDMode)

	case "quic-initial":
		return protocol.WrapQUICInitial(innerData, keys.QUICCIDKey,
			cfg.Mimicry.QUIC.DCIDLength,
			cfg.Mimicry.QUIC.Version,
			cfg.Mimicry.QUIC.StartPacketNum+seqNum,
			cfg.Mimicry.QUIC.SNI,
			cfg.Mimicry.QUIC.PadInitial,
			seqNum,
			cfg.Mimicry.QUIC.CIDMode)

	case "quic-full":
		if quicState == nil {
			quicState = protocol.NewQUICFullState(cfg.Mimicry.QUIC.InitialPackets, cfg.Mimicry.QUIC.StartPacketNum)
		}
		return quicState.WrapNext(innerData, keys.QUICCIDKey,
			cfg.Mimicry.QUIC.DCIDLength,
			cfg.Mimicry.QUIC.Version,
			cfg.Mimicry.QUIC.SNI,
			cfg.Mimicry.QUIC.PadInitial,
			seqNum,
			cfg.Mimicry.QUIC.CIDMode)

	case "dns":
		if cfg.Mimicry.DNS.MaxPayload > 0 && len(innerData) > cfg.Mimicry.DNS.MaxPayload {
			log.Printf("[craft] warning: inner payload (%d bytes) exceeds dns.max_payload (%d) — DNS query may be oversized and trigger DPI",
				len(innerData), cfg.Mimicry.DNS.MaxPayload)
		}
		wrapped, _ := protocol.WrapDNS(innerData, cfg.Mimicry.DNS.BaseDomain, cfg.Mimicry.DNS.QueryType)
		return wrapped

	case "ntp":
		return protocol.WrapNTP(innerData)

	case "stun":
		wrapped, _ := protocol.WrapSTUN(innerData)
		return wrapped

	case "dtls":
		return protocol.WrapDTLS(innerData,
			cfg.Mimicry.DTLS.Version,
			cfg.Mimicry.DTLS.ContentType,
			cfg.Mimicry.DTLS.Epoch,
			dtlsSeqNum)

	default:
		return innerData
	}
}

// generatePayload creates test payload bytes with the specified entropy mode.
func generatePayload(size int, entropyMode string) []byte {
	if size <= 0 {
		size = 64
	}
	payload := make([]byte, size)

	switch entropyMode {
	case "low":
		// Repeating pattern — looks like plaintext
		for i := range payload {
			payload[i] = byte(0xAA + (i % 4))
		}
	case "mixed":
		// Half random, half structured
		half := size / 2
		rand.Read(payload[:half])
		for i := half; i < size; i++ {
			payload[i] = byte(0x20 + (i % 95)) // printable ASCII-ish
		}
	case "shaped":
		// Mimics protocol-like byte distribution
		rand.Read(payload)
		// Add some structure: zero out some fields
		for i := 0; i < len(payload) && i < 16; i += 4 {
			payload[i] = 0
		}
	default: // "high"
		// Pure random — encrypted look
		rand.Read(payload)
	}

	return payload
}

// generatePadding creates padding bytes based on configuration.
func generatePadding(cfg *config.ClientConfig) []byte {
	var targetPadding int

	switch cfg.Payload.PaddingMode {
	case "fixed":
		// Pad to exact target size; calculate how much padding needed
		currentSize := protocol.MinInnerSize + cfg.Payload.Size
		targetPadding = cfg.Payload.FixedPadSize - currentSize
		if targetPadding < 0 {
			targetPadding = 0
		}
	case "random":
		if cfg.Payload.RandomPadMax > cfg.Payload.RandomPadMin {
			targetPadding = cfg.Payload.RandomPadMin + mrand.IntN(cfg.Payload.RandomPadMax-cfg.Payload.RandomPadMin)
		}
	case "common-size":
		// Pad to nearest common size
		currentSize := protocol.MinInnerSize + cfg.Payload.Size
		nearest := findNearestSize(currentSize, cfg.Payload.CommonSizes)
		targetPadding = nearest - currentSize
		if targetPadding < 0 {
			targetPadding = 0
		}
	default: // "none"
		return nil
	}

	if targetPadding <= 0 {
		return nil
	}
	if targetPadding > 255 {
		targetPadding = 255
	}

	padding := make([]byte, targetPadding)
	rand.Read(padding)
	return padding
}

func findNearestSize(current int, sizes []int) int {
	if len(sizes) == 0 {
		return current
	}
	nearest := sizes[0]
	minDist := int(math.Abs(float64(current - nearest)))
	for _, s := range sizes[1:] {
		dist := int(math.Abs(float64(current - s)))
		if dist < minDist {
			nearest = s
			minDist = dist
		}
	}
	// Only pad up, not down
	if nearest < current {
		// Find the smallest size >= current
		best := -1
		for _, s := range sizes {
			if s >= current && (best == -1 || s < best) {
				best = s
			}
		}
		if best >= 0 {
			return best
		}
		return current
	}
	return nearest
}

// applyXOR applies XOR obfuscation to the first N bytes of data.
func applyXOR(data []byte, xorKey []byte, keyMode string, numBytes int, counter uint32) []byte {
	if numBytes <= 0 || len(data) == 0 || len(xorKey) == 0 {
		return data
	}

	result := make([]byte, len(data))
	copy(result, data)

	var key []byte
	switch keyMode {
	case "rotating":
		// HMAC(xorKey, counter) as key stream
		counterBuf := make([]byte, 4)
		binary.BigEndian.PutUint32(counterBuf, counter)
		h := protocol.ComputeHMACPublic(xorKey, counterBuf)
		key = h
	default: // "static"
		key = xorKey
	}

	n := numBytes
	if n > len(result) {
		n = len(result)
	}
	for i := 0; i < n; i++ {
		result[i] ^= key[i%len(key)]
	}

	return result
}
