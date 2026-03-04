package client

import (
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"udpx/internal/config"
	"udpx/internal/protocol"
)

// ProbeEngine runs the send/receive test loop.
type ProbeEngine struct {
	cfg       *config.ClientConfig
	keys      *config.DerivedKeys
	timing    TimingStrategy
	quicState *protocol.QUICFullState
	verbose   bool
}

// NewProbeEngine creates a new probe engine.
func NewProbeEngine(cfg *config.ClientConfig, keys *config.DerivedKeys) *ProbeEngine {
	var quicState *protocol.QUICFullState
	if cfg.Mimicry.Protocol == "quic-full" {
		quicState = protocol.NewQUICFullState(cfg.Mimicry.QUIC.InitialPackets, cfg.Mimicry.QUIC.StartPacketNum)
	}

	return &ProbeEngine{
		cfg:       cfg,
		keys:      keys,
		timing:    NewTimingStrategy(cfg.Timing),
		quicState: quicState,
		verbose:   cfg.Test.Verbose,
	}
}

// RunTest executes the test run and returns results.
func (e *ProbeEngine) RunTest() *config.TestResult {
	result := &config.TestResult{
		Config: *e.cfg,
		MinRTT: time.Duration(1<<63 - 1),
		Probes: make([]config.ProbeResult, 0, e.cfg.Test.Count),
	}

	// Initial delay
	if e.cfg.Timing.InitialDelayMS > 0 {
		log.Printf("[client] waiting %dms initial delay...", e.cfg.Timing.InitialDelayMS)
		time.Sleep(time.Duration(e.cfg.Timing.InitialDelayMS) * time.Millisecond)
	}

	// Source port manager
	srcPortMgr := newSourcePortManager(e.cfg.SourcePort)

	// PCAP writer
	var pcap *PcapWriter
	if e.cfg.Test.CaptureFile != "" {
		var err error
		pcap, err = NewPcapWriter(e.cfg.Test.CaptureFile)
		if err != nil {
			log.Printf("[client] warning: could not create pcap file: %v", err)
		} else {
			defer pcap.Close()
		}
	}

	portIdx := 0
	var dtlsSeqNum uint64

	for i := 0; i < e.cfg.Test.Count; i++ {
		// Select destination port (cycle through configured ports)
		dstPort := e.cfg.ServerPorts[portIdx%len(e.cfg.ServerPorts)]
		portIdx++

		probe := e.sendProbe(i, uint32(i), dstPort, srcPortMgr, pcap, dtlsSeqNum)
		dtlsSeqNum++

		result.Probes = append(result.Probes, probe)

		if e.verbose {
			if probe.Success {
				log.Printf("[client] probe %d: seq=%d port=%d rtt=%v SUCCESS",
					i+1, probe.SeqNum, probe.ServerPort, probe.RTT)
			} else {
				log.Printf("[client] probe %d: seq=%d port=%d error=%s FAIL",
					i+1, probe.SeqNum, probe.ServerPort, probe.Error)
			}
		}

		// Wait before next packet
		if i < e.cfg.Test.Count-1 {
			time.Sleep(e.timing.NextDelay())
		}
	}

	// Calculate stats
	e.computeStats(result)
	return result
}

func (e *ProbeEngine) sendProbe(idx int, seqNum uint32, dstPort uint16, srcPortMgr *sourcePortManager, pcap *PcapWriter, dtlsSeqNum uint64) config.ProbeResult {
	pr := config.ProbeResult{
		SeqNum:      seqNum,
		ServerPort:  dstPort,
		MimicryMode: e.cfg.Mimicry.Protocol,
	}

	// Get a connection with appropriate source port
	conn, srcPort, err := srcPortMgr.GetConn(dstPort)
	if err != nil {
		pr.Error = fmt.Sprintf("connect: %v", err)
		return pr
	}
	pr.SrcPort = srcPort
	defer srcPortMgr.ReleaseConn(conn)

	// Craft packet
	var packets [][]byte
	if e.cfg.Fragment.Enabled {
		packets = CraftFragmentedPackets(e.cfg, e.keys, seqNum, e.quicState, dtlsSeqNum)
	} else {
		pkt := CraftPacket(e.cfg, e.keys, seqNum, e.quicState, dtlsSeqNum)
		packets = [][]byte{pkt}
	}

	serverAddr := &net.UDPAddr{
		IP:   net.ParseIP(e.cfg.ServerAddr),
		Port: int(dstPort),
	}

	pr.Sent = time.Now()

	// Send all packets (fragments)
	for fi, pkt := range packets {
		if e.verbose {
			log.Printf("[client] sending packet %d/%d (%d bytes): %s",
				fi+1, len(packets), len(pkt), hex.EncodeToString(pkt))
		}
		n, err := conn.WriteToUDP(pkt, serverAddr)
		if err != nil {
			pr.Error = fmt.Sprintf("send: %v", err)
			return pr
		}
		pr.BytesSent += n

		// Write to pcap
		if pcap != nil {
			pcap.WritePacket(pkt, time.Now())
		}

		// Delay between fragments
		if e.cfg.Fragment.Enabled && e.cfg.Fragment.FragDelayMS > 0 && fi < len(packets)-1 {
			time.Sleep(time.Duration(e.cfg.Fragment.FragDelayMS) * time.Millisecond)
		}
	}

	// Wait for response
	timeout := time.Duration(e.cfg.Test.TimeoutMS) * time.Millisecond
	conn.SetReadDeadline(time.Now().Add(timeout))

	buf := make([]byte, 65535)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		pr.Error = "timeout"
		return pr
	}

	pr.Received = time.Now()
	pr.RTT = pr.Received.Sub(pr.Sent)
	pr.BytesReceived = n
	pr.Success = true

	// Write response to pcap
	if pcap != nil {
		pcap.WritePacket(buf[:n], time.Now())
	}

	return pr
}

func (e *ProbeEngine) computeStats(result *config.TestResult) {
	var totalRTT time.Duration
	successes := 0
	firstSuccess := -1

	for i, p := range result.Probes {
		if p.Success {
			successes++
			totalRTT += p.RTT
			if firstSuccess < 0 {
				firstSuccess = i
			}
			if p.RTT < result.MinRTT {
				result.MinRTT = p.RTT
			}
			if p.RTT > result.MaxRTT {
				result.MaxRTT = p.RTT
			}
		}
	}

	if successes > 0 {
		result.AvgRTT = totalRTT / time.Duration(successes)
		result.SuccessRate = float64(successes) / float64(len(result.Probes))
	} else {
		result.MinRTT = 0
	}

	result.PacketLoss = 1.0 - result.SuccessRate
	result.FirstSuccess = firstSuccess

	// Detect quarantine: if first N probes fail then subsequent succeed
	if firstSuccess > 0 && successes > 0 {
		// Check if probes after firstSuccess are mostly successful
		postFirstSuccesses := 0
		for i := firstSuccess; i < len(result.Probes); i++ {
			if result.Probes[i].Success {
				postFirstSuccesses++
			}
		}
		postTotal := len(result.Probes) - firstSuccess
		if postTotal > 0 && float64(postFirstSuccesses)/float64(postTotal) > 0.7 {
			result.QuarantineDetected = true
			result.QuarantineDuration = result.Probes[firstSuccess].Sent.Sub(result.Probes[0].Sent)
		}
	}
}

// ── Source Port Manager ──

type sourcePortManager struct {
	cfg       config.SourcePortConfig
	fixedConn *net.UDPConn
	mu        sync.Mutex
	rangeIdx  uint16
}

func newSourcePortManager(cfg config.SourcePortConfig) *sourcePortManager {
	return &sourcePortManager{cfg: cfg, rangeIdx: cfg.RangeStart}
}

func (m *sourcePortManager) GetConn(dstPort uint16) (*net.UDPConn, uint16, error) {
	var srcPort int

	switch m.cfg.Mode {
	case "fixed":
		srcPort = int(m.cfg.FixedPort)
	case "mirror":
		srcPort = int(dstPort)
	case "range":
		m.mu.Lock()
		srcPort = int(m.rangeIdx)
		m.rangeIdx++
		if m.rangeIdx > m.cfg.RangeEnd {
			m.rangeIdx = m.cfg.RangeStart
		}
		m.mu.Unlock()
	default: // "ephemeral"
		srcPort = 0
	}

	// For fixed/mirror/range, reuse connection if same port
	if m.cfg.Mode == "fixed" || m.cfg.Mode == "mirror" {
		m.mu.Lock()
		if m.fixedConn != nil {
			m.mu.Unlock()
			return m.fixedConn, uint16(srcPort), nil
		}
		m.mu.Unlock()
	}

	addr := &net.UDPAddr{Port: srcPort}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, 0, err
	}

	localAddr := conn.LocalAddr().(*net.UDPAddr)

	if m.cfg.Mode == "fixed" || m.cfg.Mode == "mirror" {
		m.mu.Lock()
		m.fixedConn = conn
		m.mu.Unlock()
	}

	return conn, uint16(localAddr.Port), nil
}

func (m *sourcePortManager) ReleaseConn(conn *net.UDPConn) {
	if m.cfg.Mode == "ephemeral" {
		conn.Close()
	}
}
