package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"udpx/internal/config"
	"udpx/internal/server"
)

func main() {
	var (
		configFile string
		portsFlag  string
		pskFlag    string
		logLevel   string
		logFile    string
	)

	flag.StringVar(&configFile, "config", "", "Path to server YAML config file")
	flag.StringVar(&portsFlag, "ports", "", "Comma-separated listen ports (e.g., 53,123,443,3478)")
	flag.StringVar(&pskFlag, "psk", "", "256-bit pre-shared key as 64-char hex string")
	flag.StringVar(&logLevel, "log", "info", "Log level: debug, info, warn, error")
	flag.StringVar(&logFile, "logfile", "", "Path to log file (default: stderr)")
	flag.Parse()

	var cfg *config.ServerConfig
	var err error

	if configFile != "" {
		cfg, err = config.LoadServerConfig(configFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
			os.Exit(1)
		}
	} else {
		cfg = &config.ServerConfig{}
	}

	// CLI flags override config file
	if portsFlag != "" {
		ports, err := config.ParsePorts(portsFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid ports: %v\n", err)
			os.Exit(1)
		}
		cfg.ListenPorts = ports
	}
	if pskFlag != "" {
		cfg.PSK = pskFlag
	}
	if logLevel != "" {
		cfg.LogLevel = logLevel
	}
	if logFile != "" {
		cfg.LogFile = logFile
	}

	cfg.ApplyDefaults()

	// Validate PSK
	if cfg.PSK == "" {
		fmt.Fprintln(os.Stderr, "error: PSK is required (-psk flag or psk in config)")
		os.Exit(1)
	}
	_, err = config.DecodePSK(cfg.PSK)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid PSK: %v\n", err)
		os.Exit(1)
	}

	// Setup log file
	if cfg.LogFile != "" {
		f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening log file: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		log.SetOutput(f)
	}

	// Derive keys
	psk, _ := config.DecodePSK(cfg.PSK)
	keys, err := config.DeriveKeys(psk)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error deriving keys: %v\n", err)
		os.Exit(1)
	}

	log.Printf("[server] starting udp-server")
	log.Printf("[server] listening on ports: %s", joinPorts(cfg.ListenPorts))
	log.Printf("[server] log level: %s", cfg.LogLevel)
	log.Printf("[server] probe responses: dns=%v ntp=%v quic=%v stun=%v",
		cfg.ProbeResponses.DNS.Enabled,
		cfg.ProbeResponses.NTP.Enabled,
		cfg.ProbeResponses.QUIC.Enabled,
		cfg.ProbeResponses.STUN.Enabled)

	srv := server.NewServer(cfg, keys)
	if err := srv.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}

func joinPorts(ports []uint16) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprintf("%d", p)
	}
	return strings.Join(parts, ", ")
}
