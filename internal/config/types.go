package config

import "time"

// ServerConfig holds all server-side configuration.
type ServerConfig struct {
	ListenPorts    []uint16            `yaml:"listen_ports"`
	PSK            string              `yaml:"psk"`
	ProbeResponses ProbeResponseConfig `yaml:"probe_responses"`
	LogLevel       string              `yaml:"log_level"`
	LogFile        string              `yaml:"log_file"`
}

// ProbeResponseConfig configures which probe responders are active.
type ProbeResponseConfig struct {
	DNS  DNSProbeConfig  `yaml:"dns"`
	NTP  NTPProbeConfig  `yaml:"ntp"`
	QUIC QUICProbeConfig `yaml:"quic"`
	STUN STUNProbeConfig `yaml:"stun"`
}

type DNSProbeConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Upstream string `yaml:"upstream"`
}

type NTPProbeConfig struct {
	Enabled bool `yaml:"enabled"`
}

type QUICProbeConfig struct {
	Enabled bool `yaml:"enabled"`
}

type STUNProbeConfig struct {
	Enabled bool `yaml:"enabled"`
}

// ClientConfig holds all client-side configuration.
type ClientConfig struct {
	ServerAddr  string           `yaml:"server"`
	ServerPorts []uint16         `yaml:"server_ports"`
	SourcePort  SourcePortConfig `yaml:"source_port"`
	PSK         string           `yaml:"psk"`
	Mimicry     MimicryConfig    `yaml:"mimicry"`
	Payload     PayloadConfig    `yaml:"payload"`
	Timing      TimingConfig     `yaml:"timing"`
	Fragment    FragmentConfig   `yaml:"fragment"`
	IPTricks    IPTricksConfig   `yaml:"ip_tricks"`
	Test        TestConfig       `yaml:"test"`
}

type SourcePortConfig struct {
	Mode       string `yaml:"mode"`
	FixedPort  uint16 `yaml:"fixed_port"`
	RangeStart uint16 `yaml:"range_start"`
	RangeEnd   uint16 `yaml:"range_end"`
}

type MimicryConfig struct {
	Protocol string            `yaml:"protocol"`
	QUIC     QUICMimicryConfig `yaml:"quic"`
	DNS      DNSMimicryConfig  `yaml:"dns"`
	DTLS     DTLSMimicryConfig `yaml:"dtls"`
}

type QUICMimicryConfig struct {
	Version        uint32 `yaml:"version"`
	DCIDLength     int    `yaml:"dcid_length"`
	CIDMode        string `yaml:"cid_mode"`
	InitialPackets int    `yaml:"initial_packets"`
	SNI            string `yaml:"sni"`
	PadInitial     bool   `yaml:"pad_initial"`
	StartPacketNum uint32 `yaml:"start_packet_num"`
}

type DNSMimicryConfig struct {
	BaseDomain string `yaml:"base_domain"`
	QueryType  uint16 `yaml:"query_type"`
	MaxPayload int    `yaml:"max_payload"`
}

type DTLSMimicryConfig struct {
	Version     uint16 `yaml:"version"`
	ContentType uint8  `yaml:"content_type"`
	Epoch       uint16 `yaml:"epoch"`
}

type PayloadConfig struct {
	Size         int       `yaml:"size"`
	PaddingMode  string    `yaml:"padding_mode"`
	FixedPadSize int       `yaml:"fixed_pad_size"`
	RandomPadMin int       `yaml:"random_pad_min"`
	RandomPadMax int       `yaml:"random_pad_max"`
	CommonSizes  []int     `yaml:"common_sizes"`
	EntropyMode  string    `yaml:"entropy_mode"`
	XORHeader    XORConfig `yaml:"xor_header"`
}

type XORConfig struct {
	Enabled bool   `yaml:"enabled"`
	KeyMode string `yaml:"key_mode"`
	Bytes   int    `yaml:"bytes"`
}

type TimingConfig struct {
	Mode           string         `yaml:"mode"`
	IntervalMS     int            `yaml:"interval_ms"`
	MinIntervalMS  int            `yaml:"min_interval_ms"`
	MaxIntervalMS  int            `yaml:"max_interval_ms"`
	JitterMS       int            `yaml:"jitter_ms"`
	BurstSize      int            `yaml:"burst_size"`
	BurstGapMS     int            `yaml:"burst_gap_ms"`
	InitialDelayMS int            `yaml:"initial_delay_ms"`
	Coalesce       CoalesceConfig `yaml:"coalesce"`
}

type CoalesceConfig struct {
	Enabled    bool `yaml:"enabled"`
	MaxPackets int  `yaml:"max_packets"`
	WindowMS   int  `yaml:"window_ms"`
	MaxBytes   int  `yaml:"max_bytes"`
}

type FragmentConfig struct {
	Enabled     bool   `yaml:"enabled"`
	MinFragSize int    `yaml:"min_frag_size"`
	MaxFragSize int    `yaml:"max_frag_size"`
	FragDelayMS int    `yaml:"frag_delay_ms"`
	Order       string `yaml:"order"`
}

type IPTricksConfig struct {
	TTL          int            `yaml:"ttl"`
	DontFragment string         `yaml:"dont_fragment"`
	ForceIPFrag  bool           `yaml:"force_ip_frag"`
	IPFragSize   int            `yaml:"ip_frag_size"`
	DSCP         int            `yaml:"dscp"`
	TTLDecoy     TTLDecoyConfig `yaml:"ttl_decoy"`
}

type TTLDecoyConfig struct {
	Enabled      bool   `yaml:"enabled"`
	DecoyTTL     int    `yaml:"decoy_ttl"`
	DecoyPayload string `yaml:"decoy_payload"`
	DecoyDelayMS int    `yaml:"decoy_delay_ms"`
}

type TestConfig struct {
	Count            int    `yaml:"count"`
	TimeoutMS        int    `yaml:"timeout_ms"`
	SuccessThreshold int    `yaml:"success_threshold"`
	AutoSweep        bool   `yaml:"auto_sweep"`
	Verbose          bool   `yaml:"verbose"`
	CaptureFile      string `yaml:"capture_file"`
}

// ProbeResult holds the result of a single probe packet.
type ProbeResult struct {
	SeqNum        uint32
	Sent          time.Time
	Received      time.Time
	RTT           time.Duration
	Success       bool
	Error         string
	BytesSent     int
	BytesReceived int
	ServerPort    uint16
	MimicryMode   string
	SrcPort       uint16
}

// TestResult holds aggregated results for a test run.
type TestResult struct {
	Config             ClientConfig
	Probes             []ProbeResult
	SuccessRate        float64
	AvgRTT             time.Duration
	MinRTT             time.Duration
	MaxRTT             time.Duration
	PacketLoss         float64
	FirstSuccess       int
	QuarantineDetected bool
	QuarantineDuration time.Duration
}

// ApplyDefaults fills in default values for unset fields.
func (c *ClientConfig) ApplyDefaults() {
	if c.SourcePort.Mode == "" {
		c.SourcePort.Mode = "ephemeral"
	}
	if c.Mimicry.Protocol == "" {
		c.Mimicry.Protocol = "none"
	}
	if c.Mimicry.QUIC.Version == 0 {
		c.Mimicry.QUIC.Version = 1 // QUIC v1
	}
	if c.Mimicry.QUIC.DCIDLength == 0 {
		c.Mimicry.QUIC.DCIDLength = 8
	}
	if c.Mimicry.QUIC.CIDMode == "" {
		c.Mimicry.QUIC.CIDMode = "derived"
	}
	if c.Mimicry.QUIC.InitialPackets == 0 {
		c.Mimicry.QUIC.InitialPackets = 3
	}
	if c.Mimicry.QUIC.SNI == "" {
		c.Mimicry.QUIC.SNI = "www.google.com"
	}
	// PadInitial defaults to true if not explicitly set
	// Since bool zero value is false, we handle this in loader
	if c.Mimicry.DNS.BaseDomain == "" {
		c.Mimicry.DNS.BaseDomain = "cdn.example.com"
	}
	if c.Mimicry.DNS.QueryType == 0 {
		c.Mimicry.DNS.QueryType = 1 // A record
	}
	if c.Mimicry.DNS.MaxPayload == 0 {
		c.Mimicry.DNS.MaxPayload = 200
	}
	if c.Mimicry.DTLS.Version == 0 {
		c.Mimicry.DTLS.Version = 0xFEFD // DTLS 1.2
	}
	if c.Mimicry.DTLS.ContentType == 0 {
		c.Mimicry.DTLS.ContentType = 23 // Application Data
	}
	if c.Mimicry.DTLS.Epoch == 0 {
		c.Mimicry.DTLS.Epoch = 1
	}
	if c.Payload.Size == 0 {
		c.Payload.Size = 64
	}
	if c.Payload.PaddingMode == "" {
		c.Payload.PaddingMode = "none"
	}
	if len(c.Payload.CommonSizes) == 0 {
		c.Payload.CommonSizes = []int{56, 517, 1024, 1200, 1400}
	}
	if c.Payload.EntropyMode == "" {
		c.Payload.EntropyMode = "high"
	}
	if c.Payload.XORHeader.KeyMode == "" {
		c.Payload.XORHeader.KeyMode = "static"
	}
	if c.Payload.XORHeader.Bytes == 0 {
		c.Payload.XORHeader.Bytes = 16
	}
	if c.Timing.Mode == "" {
		c.Timing.Mode = "fixed"
	}
	if c.Timing.IntervalMS == 0 {
		c.Timing.IntervalMS = 100
	}
	if c.Timing.JitterMS == 0 {
		c.Timing.JitterMS = 20
	}
	if c.Timing.BurstSize == 0 {
		c.Timing.BurstSize = 5
	}
	if c.Timing.BurstGapMS == 0 {
		c.Timing.BurstGapMS = 200
	}
	if c.Fragment.MinFragSize == 0 {
		c.Fragment.MinFragSize = 100
	}
	if c.Fragment.MaxFragSize == 0 {
		c.Fragment.MaxFragSize = 500
	}
	if c.Fragment.Order == "" {
		c.Fragment.Order = "sequential"
	}
	if c.IPTricks.DontFragment == "" {
		c.IPTricks.DontFragment = "default"
	}
	if c.IPTricks.IPFragSize == 0 {
		c.IPTricks.IPFragSize = 500
	}
	if c.IPTricks.TTLDecoy.DecoyTTL == 0 {
		c.IPTricks.TTLDecoy.DecoyTTL = 3
	}
	if c.IPTricks.TTLDecoy.DecoyPayload == "" {
		c.IPTricks.TTLDecoy.DecoyPayload = "dns"
	}
	if c.IPTricks.TTLDecoy.DecoyDelayMS == 0 {
		c.IPTricks.TTLDecoy.DecoyDelayMS = 5
	}
	if c.Test.Count == 0 {
		c.Test.Count = 20
	}
	if c.Test.TimeoutMS == 0 {
		c.Test.TimeoutMS = 3000
	}
	if c.Test.SuccessThreshold == 0 {
		c.Test.SuccessThreshold = 5
	}
}

// ApplyDefaults fills in default values for server config.
func (s *ServerConfig) ApplyDefaults() {
	if len(s.ListenPorts) == 0 {
		s.ListenPorts = []uint16{53, 80, 123, 443, 500, 1194, 3478, 4500, 8443, 51820}
	}
	if s.LogLevel == "" {
		s.LogLevel = "info"
	}
	if !s.ProbeResponses.DNS.Enabled && s.ProbeResponses.DNS.Upstream == "" {
		s.ProbeResponses.DNS.Enabled = true
		s.ProbeResponses.DNS.Upstream = "8.8.8.8:53"
	}
	if !s.ProbeResponses.NTP.Enabled {
		s.ProbeResponses.NTP.Enabled = true
	}
	if !s.ProbeResponses.QUIC.Enabled {
		s.ProbeResponses.QUIC.Enabled = true
	}
	if !s.ProbeResponses.STUN.Enabled {
		s.ProbeResponses.STUN.Enabled = true
	}
}
