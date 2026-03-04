package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"udpx/internal/client"
	"udpx/internal/config"
)

func main() {
	var (
		configFile  string
		serverFlag  string
		portFlag    string
		pskFlag     string
		mimicryFlag string
		countFlag   int
		testFlag    string
		sweepFlag   bool
		skipRawFlag bool
		verboseFlag bool
		captureFlag string
		rawFlag     bool
	)

	flag.StringVar(&configFile, "config", "", "Path to client YAML config file")
	flag.StringVar(&serverFlag, "server", "", "Server IP address")
	flag.StringVar(&portFlag, "port", "", "Comma-separated server ports (e.g., 443)")
	flag.StringVar(&pskFlag, "psk", "", "256-bit pre-shared key as 64-char hex string")
	flag.StringVar(&mimicryFlag, "mimicry", "", "Mimicry protocol: none, quic-short, quic-initial, quic-full, dns, ntp, stun, dtls")
	flag.IntVar(&countFlag, "count", 0, "Number of probe packets to send")
	flag.StringVar(&testFlag, "test", "", "Run built-in test by name, or 'all' for all tests, or 'list' to list")
	flag.BoolVar(&sweepFlag, "sweep", false, "Run full auto-sweep")
	flag.BoolVar(&skipRawFlag, "skip-raw", false, "Skip Phase 1 raw port scan, run only mimicry (use with -sweep)")
	flag.BoolVar(&verboseFlag, "verbose", false, "Verbose output")
	flag.StringVar(&captureFlag, "capture", "", "Save pcap capture to file")
	flag.BoolVar(&rawFlag, "raw", false, "Enable raw socket features (TTL/DSCP/decoy, requires root)")
	flag.Parse()

	// Handle -test list
	if testFlag == "list" {
		fmt.Println("Available built-in tests:")
		for _, name := range client.ListBuiltInTestNames() {
			fmt.Printf("  %s\n", name)
		}
		return
	}

	var cfg *config.ClientConfig
	var err error

	if configFile != "" {
		cfg, err = config.LoadClientConfig(configFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
			os.Exit(1)
		}
	} else {
		cfg = &config.ClientConfig{}
	}

	// CLI flags override config file
	if serverFlag != "" {
		cfg.ServerAddr = serverFlag
	}
	if portFlag != "" {
		ports, err := config.ParsePorts(portFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid ports: %v\n", err)
			os.Exit(1)
		}
		cfg.ServerPorts = ports
	}
	if pskFlag != "" {
		cfg.PSK = pskFlag
	}
	if mimicryFlag != "" {
		cfg.Mimicry.Protocol = mimicryFlag
	}
	if countFlag > 0 {
		cfg.Test.Count = countFlag
	}
	if verboseFlag {
		cfg.Test.Verbose = true
	}
	if captureFlag != "" {
		cfg.Test.CaptureFile = captureFlag
	}
	if sweepFlag || skipRawFlag {
		cfg.Test.AutoSweep = true
	}

	// Validate PSK
	if cfg.PSK == "" {
		fmt.Fprintln(os.Stderr, "error: PSK is required (-psk flag or psk in config)")
		os.Exit(1)
	}
	psk, err := config.DecodePSK(cfg.PSK)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid PSK: %v\n", err)
		os.Exit(1)
	}

	// Validate server
	if cfg.ServerAddr == "" {
		fmt.Fprintln(os.Stderr, "error: server address is required (-server flag or server in config)")
		os.Exit(1)
	}

	// Derive keys
	keys, err := config.DeriveKeys(psk)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error deriving keys: %v\n", err)
		os.Exit(1)
	}

	// ICMP test (baseline)
	if testFlag == "baseline-icmp" {
		runICMPTest(cfg, rawFlag)
		return
	}

	// Handle built-in test
	if testFlag != "" && testFlag != "all" {
		runBuiltInTest(testFlag, cfg, keys)
		return
	}

	// Handle "all" built-in tests
	if testFlag == "all" {
		runAllBuiltInTests(cfg, keys)
		return
	}

	cfg.ApplyDefaults()

	// Validate ports
	if len(cfg.ServerPorts) == 0 {
		fmt.Fprintln(os.Stderr, "error: at least one server port required (-port flag or server_ports in config)")
		os.Exit(1)
	}

	// Print resolved configuration summary
	printConfigSummary(cfg, configFile, sweepFlag, skipRawFlag, rawFlag)

	// Auto-sweep mode
	if cfg.Test.AutoSweep {
		report := client.RunAutoSweep(cfg, keys, skipRawFlag)
		client.PrintSweepReport(report)
		return
	}

	// Apply IP tricks if raw mode enabled
	if rawFlag && (cfg.IPTricks.TTL > 0 || cfg.IPTricks.DSCP > 0 || cfg.IPTricks.DontFragment != "default") {
		log.Println("[client] raw socket mode enabled")
	}

	// Single test run
	log.Printf("[client] target: %s, ports: %s, mimicry: %s, count: %d",
		cfg.ServerAddr, joinPorts(cfg.ServerPorts), cfg.Mimicry.Protocol, cfg.Test.Count)

	engine := client.NewProbeEngine(cfg, keys)
	result := engine.RunTest()
	client.PrintTestResult(result)
}

func runICMPTest(cfg *config.ClientConfig, rawFlag bool) {
	if !rawFlag {
		fmt.Fprintln(os.Stderr, "error: ICMP test requires --raw flag (and root/CAP_NET_RAW)")
		os.Exit(1)
	}
	fmt.Printf("Sending ICMP ping to %s...\n", cfg.ServerAddr)

	timeout := cfg.Test.TimeoutMS
	if timeout == 0 {
		timeout = 3000
	}

	rtt, err := client.SendICMPPing(
		net.ParseIP(cfg.ServerAddr),
		timeout,
		cfg.Test.Verbose,
	)
	if err != nil {
		fmt.Printf("ICMP FAIL: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("ICMP OK: rtt=%v\n", rtt)
}

func runBuiltInTest(name string, cfg *config.ClientConfig, keys *config.DerivedKeys) {
	builtIn, ok := client.BuiltInTests[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "error: unknown built-in test %q\nUse -test list to see available tests\n", name)
		os.Exit(1)
	}

	// Merge with base config (server, psk)
	builtIn.ServerAddr = cfg.ServerAddr
	builtIn.PSK = cfg.PSK
	builtIn.ApplyDefaults()

	if cfg.Test.Verbose {
		builtIn.Test.Verbose = true
	}

	log.Printf("[client] running built-in test: %s", name)
	engine := client.NewProbeEngine(&builtIn, keys)
	result := engine.RunTest()
	client.PrintTestResult(result)
}

func runAllBuiltInTests(cfg *config.ClientConfig, keys *config.DerivedKeys) {
	log.Println("[client] running ALL built-in tests")
	for _, name := range client.ListBuiltInTestNames() {
		fmt.Printf("\n─── %s ───\n", name)
		builtIn := client.BuiltInTests[name]
		builtIn.ServerAddr = cfg.ServerAddr
		builtIn.PSK = cfg.PSK
		builtIn.ApplyDefaults()

		engine := client.NewProbeEngine(&builtIn, keys)
		result := engine.RunTest()
		client.PrintTestResult(result)
	}
}

func joinPorts(ports []uint16) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprintf("%d", p)
	}
	return strings.Join(parts, ", ")
}

func printConfigSummary(cfg *config.ClientConfig, configFile string, sweep, skipRaw, raw bool) {
	sep := "────────────────────────────────────────────────"
	fmt.Println(sep)
	fmt.Println("  UDP Bypass Lab — Active Configuration")
	fmt.Println(sep)

	if configFile != "" {
		fmt.Printf("  Config file : %s\n", configFile)
	} else {
		fmt.Println("  Config file : (none — CLI flags only)")
	}

	// Mode — sweep is active if CLI flag or config file says so
	isSweep := sweep || cfg.Test.AutoSweep
	mode := "single probe"
	if isSweep && skipRaw {
		mode = "sweep (mimicry only, skip raw)"
	} else if isSweep {
		mode = "sweep (raw + mimicry)"
	}
	fmt.Printf("  Mode        : %s\n", mode)

	// Connection
	fmt.Printf("  Server      : %s\n", cfg.ServerAddr)
	fmt.Printf("  Ports       : %s\n", joinPorts(cfg.ServerPorts))
	fmt.Printf("  PSK         : %s...%s\n", cfg.PSK[:8], cfg.PSK[len(cfg.PSK)-8:])

	// Source port
	switch cfg.SourcePort.Mode {
	case "fixed":
		fmt.Printf("  Source port  : fixed (%d)\n", cfg.SourcePort.FixedPort)
	case "range":
		fmt.Printf("  Source port  : range (%d–%d)\n", cfg.SourcePort.RangeStart, cfg.SourcePort.RangeEnd)
	default:
		fmt.Printf("  Source port  : %s\n", cfg.SourcePort.Mode)
	}

	// Mimicry
	if !isSweep {
		fmt.Printf("  Mimicry     : %s\n", cfg.Mimicry.Protocol)
		switch cfg.Mimicry.Protocol {
		case "quic-short", "quic-initial", "quic-full":
			fmt.Printf("    SNI       : %s\n", cfg.Mimicry.QUIC.SNI)
			fmt.Printf("    DCID len  : %d\n", cfg.Mimicry.QUIC.DCIDLength)
			if cfg.Mimicry.QUIC.PadInitial {
				fmt.Println("    Pad init  : yes")
			}
		case "dns":
			fmt.Printf("    Domain    : %s\n", cfg.Mimicry.DNS.BaseDomain)
			fmt.Printf("    Query type: %d\n", cfg.Mimicry.DNS.QueryType)
		case "dtls":
			fmt.Printf("    Version   : 0x%04x\n", cfg.Mimicry.DTLS.Version)
		}
	} else {
		fmt.Println("  Mimicry     : (all — sweep mode)")
	}

	// Payload
	fmt.Printf("  Payload     : %d bytes, entropy=%s\n", cfg.Payload.Size, cfg.Payload.EntropyMode)

	// Timing
	switch cfg.Timing.Mode {
	case "fixed":
		fmt.Printf("  Timing      : fixed %dms\n", cfg.Timing.IntervalMS)
	case "random":
		fmt.Printf("  Timing      : random %d–%dms\n", cfg.Timing.MinIntervalMS, cfg.Timing.MaxIntervalMS)
	case "burst":
		fmt.Printf("  Timing      : burst ×%d, gap %dms\n", cfg.Timing.BurstSize, cfg.Timing.BurstGapMS)
	default:
		fmt.Printf("  Timing      : %s\n", cfg.Timing.Mode)
	}

	// Test params
	fmt.Printf("  Count       : %d\n", cfg.Test.Count)
	fmt.Printf("  Timeout     : %dms\n", cfg.Test.TimeoutMS)
	fmt.Printf("  Verbose     : %v\n", cfg.Test.Verbose)

	// Optional features
	if raw {
		fmt.Println("  Raw sockets : enabled")
	}
	if cfg.Fragment.Enabled {
		fmt.Printf("  Fragmentation: %d–%d bytes\n", cfg.Fragment.MinFragSize, cfg.Fragment.MaxFragSize)
	}
	if cfg.IPTricks.TTL > 0 {
		fmt.Printf("  TTL         : %d\n", cfg.IPTricks.TTL)
	}
	if cfg.IPTricks.DSCP > 0 {
		fmt.Printf("  DSCP        : %d\n", cfg.IPTricks.DSCP)
	}
	if cfg.Test.CaptureFile != "" {
		fmt.Printf("  Capture     : %s\n", cfg.Test.CaptureFile)
	}

	fmt.Println(sep)
	fmt.Println()
}
