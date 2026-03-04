package server

import (
	"encoding/hex"
	"log"
	"sync"
	"time"

	"udpx/internal/config"
	"udpx/internal/probe"
	"udpx/internal/protocol"
)

// PacketHandler processes incoming packets from the MultiPortListener.
type PacketHandler struct {
	keys    *config.DerivedKeys
	cfg     *config.ServerConfig
	probes  map[string]ProbeHandler
	fragBuf *FragReassembler
	verbose bool
}

// ProbeHandler is the interface for probe responders.
type ProbeHandler interface {
	Handle(data []byte, srcAddr *interface{}, conn *interface{})
}

// NewPacketHandler creates a new packet handler with the given keys and config.
func NewPacketHandler(keys *config.DerivedKeys, cfg *config.ServerConfig) *PacketHandler {
	h := &PacketHandler{
		keys:    keys,
		cfg:     cfg,
		probes:  make(map[string]ProbeHandler),
		fragBuf: NewFragReassembler(30 * time.Second),
		verbose: cfg.LogLevel == "debug",
	}
	return h
}

// Run processes packets from the listener channel.
func (h *PacketHandler) Run(packets <-chan RawPacket) {
	for pkt := range packets {
		h.handlePacket(pkt)
	}
}

func (h *PacketHandler) handlePacket(pkt RawPacket) {
	// Recover from any panics — server must never crash
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[server] recovered from panic: %v", r)
		}
	}()

	if h.verbose {
		log.Printf("[server] received %d bytes from %s on port %d",
			len(pkt.Data), pkt.SrcAddr, pkt.DstPort)
		log.Printf("[server] hex: %s", hex.EncodeToString(pkt.Data))
	}

	// Classify the packet
	cls := protocol.ClassifyPacket(pkt.Data, h.keys.HMACKey, pkt.DstPort)

	switch cls.Type {
	case protocol.PacketOurs:
		h.handleOurPacket(cls, pkt)
	case protocol.PacketProbe:
		h.handleProbe(cls, pkt)
	case protocol.PacketUnknown:
		if h.verbose {
			log.Printf("[server] dropping unknown packet from %s", pkt.SrcAddr)
		}
	}
}

func (h *PacketHandler) handleOurPacket(cls protocol.PacketClass, pkt RawPacket) {
	inner := cls.Inner
	log.Printf("[server] client packet: mimicry=%s seq=%d from=%s port=%d",
		cls.Mimicry, inner.SeqNum, pkt.SrcAddr, pkt.DstPort)

	// Handle fragments
	if inner.Flags&protocol.FlagFragment != 0 {
		complete := h.fragBuf.Add(inner)
		if complete == nil {
			log.Printf("[server] fragment %d/%d for id=%d, waiting for more",
				inner.FragIndex+1, inner.FragTotal, inner.FragID)
			return
		}
		log.Printf("[server] reassembled fragment id=%d (%d bytes)", inner.FragID, len(complete))
		// For fragments, we still send a response for the last fragment
	}

	// Send response if client expects one
	if inner.Flags&protocol.FlagExpectsResponse != 0 {
		h.sendResponse(cls, pkt)
	}
}

func (h *PacketHandler) sendResponse(cls protocol.PacketClass, pkt RawPacket) {
	// Build response inner payload
	response := &protocol.InnerPayload{
		Flags:     0, // response, no flags
		SeqNum:    cls.Inner.SeqNum,
		Timestamp: time.Now().UnixNano(),
		Payload:   []byte("ACK"),
	}

	// Serialize the inner payload
	innerData := response.Serialize(h.keys.HMACKey)

	// Wrap in the same mimicry format the client used
	var wrapped []byte
	switch cls.Mimicry {
	case "none":
		wrapped = innerData
	case "quic-short":
		wrapped = protocol.WrapQUICShort(innerData, h.keys.QUICCIDKey, cls.CIDLen, uint16(cls.Inner.SeqNum), cls.Inner.SeqNum, "derived")
	case "quic-initial":
		wrapped = protocol.WrapQUICInitial(innerData, h.keys.QUICCIDKey, 8, 0x00000001, cls.Inner.SeqNum, "", false, cls.Inner.SeqNum, "derived")
	case "dns":
		wrapped = protocol.WrapDNSResponse(innerData, "cdn.example.com", 1, cls.DNSTransactionID)
	case "ntp":
		wrapped = protocol.WrapNTPResponse(innerData)
	case "stun":
		wrapped = protocol.WrapSTUNResponse(innerData, cls.STUNTransactionID)
	case "dtls":
		wrapped = protocol.WrapDTLS(innerData, protocol.DTLSVersion12, protocol.DTLSContentAppData, cls.DTLSEpoch, uint64(cls.Inner.SeqNum))
	default:
		wrapped = innerData
	}

	if h.verbose {
		log.Printf("[server] sending %d byte response to %s (mimicry=%s)",
			len(wrapped), pkt.SrcAddr, cls.Mimicry)
	}

	pkt.Conn.WriteToUDP(wrapped, pkt.SrcAddr)
}

func (h *PacketHandler) handleProbe(cls protocol.PacketClass, pkt RawPacket) {
	log.Printf("[server] probe response: protocol=%s from=%s port=%d",
		cls.Protocol, pkt.SrcAddr, pkt.DstPort)

	switch cls.Protocol {
	case "dns":
		if h.cfg.ProbeResponses.DNS.Enabled {
			r := &probe.DNSResponder{Upstream: h.cfg.ProbeResponses.DNS.Upstream}
			r.Handle(pkt.Data, pkt.SrcAddr, pkt.Conn)
		}
	case "ntp":
		if h.cfg.ProbeResponses.NTP.Enabled {
			r := &probe.NTPResponder{}
			r.Handle(pkt.Data, pkt.SrcAddr, pkt.Conn)
		}
	case "quic":
		if h.cfg.ProbeResponses.QUIC.Enabled {
			r := &probe.QUICResponder{}
			r.Handle(pkt.Data, pkt.SrcAddr, pkt.Conn)
		}
	case "stun":
		if h.cfg.ProbeResponses.STUN.Enabled {
			r := &probe.STUNResponder{}
			r.Handle(pkt.Data, pkt.SrcAddr, pkt.Conn)
		}
	}
}

// ── Fragment Reassembly ──

// FragReassembler reassembles fragmented packets.
type FragReassembler struct {
	mu      sync.Mutex
	buffers map[uint16]*fragBuffer
	timeout time.Duration
	stopCh  chan struct{}
}

type fragBuffer struct {
	fragments map[uint8][]byte
	total     uint8
	created   time.Time
}

// NewFragReassembler creates a new fragment reassembler.
func NewFragReassembler(timeout time.Duration) *FragReassembler {
	fr := &FragReassembler{
		buffers: make(map[uint16]*fragBuffer),
		timeout: timeout,
		stopCh:  make(chan struct{}),
	}
	go fr.cleanupLoop()
	return fr
}

// Add adds a fragment and returns the complete payload if all fragments received.
func (fr *FragReassembler) Add(inner *protocol.InnerPayload) []byte {
	fr.mu.Lock()
	defer fr.mu.Unlock()

	buf, exists := fr.buffers[inner.FragID]
	if !exists {
		buf = &fragBuffer{
			fragments: make(map[uint8][]byte),
			total:     inner.FragTotal,
			created:   time.Now(),
		}
		fr.buffers[inner.FragID] = buf
	}

	buf.fragments[inner.FragIndex] = make([]byte, len(inner.Payload))
	copy(buf.fragments[inner.FragIndex], inner.Payload)

	// Check if complete
	if uint8(len(buf.fragments)) < buf.total {
		return nil
	}

	// Reassemble in order
	var complete []byte
	for i := uint8(0); i < buf.total; i++ {
		frag, ok := buf.fragments[i]
		if !ok {
			return nil // shouldn't happen
		}
		complete = append(complete, frag...)
	}

	delete(fr.buffers, inner.FragID)
	return complete
}

// Stop stops the cleanup goroutine.
func (fr *FragReassembler) Stop() {
	close(fr.stopCh)
}

func (fr *FragReassembler) cleanupLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-fr.stopCh:
			return
		case <-ticker.C:
			fr.mu.Lock()
			now := time.Now()
			for id, buf := range fr.buffers {
				if now.Sub(buf.created) > fr.timeout {
					log.Printf("[server] fragment timeout: id=%d", id)
					delete(fr.buffers, id)
				}
			}
			fr.mu.Unlock()
		}
	}
}
