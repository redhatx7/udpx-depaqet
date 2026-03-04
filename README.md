# udpx — UDP DPI Bypass Lab - redhatx7/udpx

A comprehensive tool for testing UDP deep packet inspection (DPI) bypass strategies. Consists of two binaries:

- **udp-server** — multi-port UDP listener that auto-detects packet formats, responds to probe requests, and echoes authenticated client packets.
- **udp-client** — probe engine that tests various mimicry modes, timing strategies, fragmentation, and IP-level tricks to identify what passes through network filters.

## Features

### Protocol Mimicry Modes (7 total)
| Mode | Description | Best Port |
|------|-------------|-----------|
| `none` | Raw authenticated UDP | Any |
| `quic-short` | QUIC 1-RTT short header | 443 |
| `quic-initial` | QUIC Initial (Long Header) with fake ClientHello | 443 |
| `quic-full` | Initial → Short transition (most realistic) | 443 |
| `dns` | DNS query with base32-encoded payload | 53 |
| `ntp` | NTP request (tiny + extension field modes) | 123 |
| `stun` | STUN Binding Request | 3478 |
| `dtls` | DTLS 1.2/1.3 Application Data record | 443/4500 |

### Server Capabilities
- Multi-port UDP listener
- Auto-detects mimicry format (no configuration needed per-client)
- Probe resistance: responds to real DNS/NTP/QUIC/STUN probes
- HMAC-SHA256 authentication (PSK-based)
- Fragment reassembly

### Client Capabilities
- All 7 mimicry modes
- Timing strategies: fixed, random, jitter, burst
- Packet coalescing
- Application-layer fragmentation (sequential/random/reverse ordering)
- Entropy shaping: high, low, mixed, shaped
- XOR header obfuscation (static/rotating key)
- Padding modes: none, fixed, random, common-size
- Source port strategies: ephemeral, fixed, range, mirror
- IP tricks (raw socket, requires root): TTL, DSCP, DF bit, IP fragmentation, TTL decoy
- ICMP baseline test
- Auto-sweep mode (scans ports → tests mimicry → recommends best strategy)
- Built-in test scenarios
- pcap capture output
- Box-drawing formatted reports

## Build

```bash
go build -o udp-server ./cmd/server
go build -o udp-client ./cmd/client
```

## Quick Start

### 1. Generate a PSK

```bash
openssl rand -hex 32
# Output: e.g. aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44
```

### 2. Start the Server

```bash
./udp-server -ports 53,123,443,3478 -psk "aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44"
```

Or with a config file:
```bash
./udp-server -config configs/server.yaml
```

### 3. Run Client Tests

```bash
# Quick raw UDP test
./udp-client -server 1.2.3.4 -port 443 -psk "aa11bb22..." -mimicry none -count 10

# QUIC mimicry
./udp-client -server 1.2.3.4 -port 443 -psk "aa11bb22..." -mimicry quic-full

# Use a config file
./udp-client -config configs/tests/quic-443.yaml

# Run built-in test
./udp-client -server 1.2.3.4 -psk "aa11bb22..." -test quic-v1-443

# Run all built-in tests
./udp-client -server 1.2.3.4 -psk "aa11bb22..." -test all

# Full auto-sweep
./udp-client -config configs/tests/full-sweep.yaml -sweep

# ICMP baseline (requires root)
sudo ./udp-client -server 1.2.3.4 -psk "aa11bb22..." -test baseline-icmp --raw

# List available built-in tests
./udp-client -test list

# Save pcap capture
./udp-client -server 1.2.3.4 -port 443 -psk "aa11bb22..." -mimicry quic-full -capture output.pcap
```

## CLI Reference

### Server

```
Usage: udp-server [flags]

Flags:
  -config string   Path to server YAML config file
  -ports string    Comma-separated listen ports (e.g., 53,123,443,3478)
  -psk string      256-bit pre-shared key as 64-char hex string
  -log string      Log level: debug, info, warn, error (default "info")
  -logfile string  Path to log file (default: stderr)
```

### Client

```
Usage: udp-client [flags]

Flags:
  -config string   Path to client YAML config file
  -server string   Server IP address
  -port string     Comma-separated server ports (e.g., 443)
  -psk string      256-bit PSK as 64-char hex string
  -mimicry string  Protocol: none, quic-short, quic-initial, quic-full, dns, ntp, stun, dtls
  -count int       Number of probe packets
  -test string     Built-in test name, 'all', or 'list'
  -sweep           Run full auto-sweep
  -verbose         Verbose output
  -capture string  Save pcap to file
  -raw             Enable raw socket features (requires root/CAP_NET_RAW)
```

## Configuration

See [configs/](configs/) for example YAML configuration files.

### Key Derivation

All keys are derived from the PSK using HKDF-SHA256 with nil salt:
- HMAC key: `HKDF(PSK, info="udp-lab-hmac")` — authenticates inner payloads
- QUIC CID key: `HKDF(PSK, info="udp-lab-quic-cid")` — derives QUIC Connection IDs
- XOR key: `HKDF(PSK, info="udp-lab-xor")` — XOR header obfuscation

## Architecture

```
cmd/
  server/main.go          CLI entry point
  client/main.go          CLI entry point
internal/
  config/                 Config types, YAML loading, HKDF key derivation
  protocol/               Wire format: inner payload, QUIC/DNS/NTP/STUN/DTLS wrappers, auto-detect
  probe/                  Probe responders (DNS/NTP/QUIC/STUN)
  server/                 Multi-port listener, packet handler, fragment reassembly
  client/                 Probe engine, packet crafting, timing, sweep, reporting, pcap, IP tricks
configs/
  server.yaml             Example server config
  tests/*.yaml            Pre-built test configurations
```

## Requirements

- Go 1.24+ (uses `crypto/hkdf` from stdlib)
- Linux (raw socket features require `CAP_NET_RAW` or root)
- Only external dependency: `gopkg.in/yaml.v3`

## License

Internal tool — not for redistribution.
