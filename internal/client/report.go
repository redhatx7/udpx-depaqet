package client

import (
	"fmt"
	"strings"
	"time"

	"udpx/internal/config"
)

// ── Built-in test configs ──

// BuiltInTests contains pre-built test configurations keyed by name.
var BuiltInTests = map[string]config.ClientConfig{
	"raw-53": {
		ServerPorts: []uint16{53},
		Mimicry:     config.MimicryConfig{Protocol: "none"},
	},
	"raw-80": {
		ServerPorts: []uint16{80},
		Mimicry:     config.MimicryConfig{Protocol: "none"},
	},
	"raw-123": {
		ServerPorts: []uint16{123},
		Mimicry:     config.MimicryConfig{Protocol: "none"},
	},
	"raw-443": {
		ServerPorts: []uint16{443},
		Mimicry:     config.MimicryConfig{Protocol: "none"},
	},
	"raw-3478": {
		ServerPorts: []uint16{3478},
		Mimicry:     config.MimicryConfig{Protocol: "none"},
	},
	"quic-v1-443": {
		ServerPorts: []uint16{443},
		Mimicry: config.MimicryConfig{
			Protocol: "quic-full",
			QUIC: config.QUICMimicryConfig{
				Version:        1,
				DCIDLength:     8,
				CIDMode:        "derived",
				InitialPackets: 3,
				SNI:            "www.google.com",
				PadInitial:     true,
			},
		},
	},
	"quic-v2-443": {
		ServerPorts: []uint16{443},
		Mimicry: config.MimicryConfig{
			Protocol: "quic-full",
			QUIC: config.QUICMimicryConfig{
				Version:        0x6B3343CF,
				DCIDLength:     8,
				CIDMode:        "derived",
				InitialPackets: 3,
				SNI:            "www.google.com",
				PadInitial:     true,
			},
		},
	},
	"dns-53": {
		ServerPorts: []uint16{53},
		Mimicry: config.MimicryConfig{
			Protocol: "dns",
			DNS: config.DNSMimicryConfig{
				BaseDomain: "cdn.example.com",
				QueryType:  1,
			},
		},
	},
	"ntp-123": {
		ServerPorts: []uint16{123},
		Mimicry:     config.MimicryConfig{Protocol: "ntp"},
		Payload: config.PayloadConfig{
			Size:        24,
			EntropyMode: "mixed",
		},
	},
	"stun-3478": {
		ServerPorts: []uint16{3478},
		Mimicry:     config.MimicryConfig{Protocol: "stun"},
	},
	"dtls-443": {
		ServerPorts: []uint16{443},
		Mimicry: config.MimicryConfig{
			Protocol: "dtls",
			DTLS: config.DTLSMimicryConfig{
				Version:     0xFEFD,
				ContentType: 23,
				Epoch:       1,
			},
		},
	},
	"quarantine-probe": {
		ServerPorts: []uint16{443},
		Mimicry:     config.MimicryConfig{Protocol: "none"},
		Timing: config.TimingConfig{
			Mode:       "fixed",
			IntervalMS: 1500,
		},
		Test: config.TestConfig{
			Count:     60,
			TimeoutMS: 2000,
		},
	},
	"ttl-decoy-443": {
		ServerPorts: []uint16{443},
		Mimicry:     config.MimicryConfig{Protocol: "quic-short"},
		IPTricks: config.IPTricksConfig{
			TTLDecoy: config.TTLDecoyConfig{
				Enabled:      true,
				DecoyTTL:     3,
				DecoyPayload: "dns",
			},
		},
	},
}

// ListBuiltInTestNames returns sorted names of all built-in tests.
func ListBuiltInTestNames() []string {
	names := make([]string, 0, len(BuiltInTests))
	for name := range BuiltInTests {
		names = append(names, name)
	}
	// Simple sort
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	return names
}

// ── Pretty printing ──

// PrintTestResult prints a single test result with a bordered box format.
func PrintTestResult(result *config.TestResult) {
	w := 72
	border := strings.Repeat("═", w)

	fmt.Printf("╔%s╗\n", border)
	printCenter(w, "TEST RESULT")
	fmt.Printf("╠%s╣\n", border)

	printKV(w, "Server", result.Config.ServerAddr)
	printKV(w, "Port(s)", portsStr(result.Config.ServerPorts))
	printKV(w, "Mimicry", result.Config.Mimicry.Protocol)
	printKV(w, "Packets", fmt.Sprintf("%d sent", len(result.Probes)))

	fmt.Printf("╠%s╣\n", border)

	// Success rate bar
	pct := result.SuccessRate * 100
	bar := renderBar(20, result.SuccessRate)
	printKV(w, "Success", fmt.Sprintf("%s │ %.0f%%", bar, pct))

	if result.SuccessRate > 0 {
		printKV(w, "Avg RTT", result.AvgRTT.Truncate(time.Microsecond).String())
		printKV(w, "Min RTT", result.MinRTT.Truncate(time.Microsecond).String())
		printKV(w, "Max RTT", result.MaxRTT.Truncate(time.Microsecond).String())
	}

	printKV(w, "Loss", fmt.Sprintf("%.0f%%", result.PacketLoss*100))

	if result.QuarantineDetected {
		printKV(w, "Quarantine", fmt.Sprintf("DETECTED (first success at probe %d, duration %v)",
			result.FirstSuccess, result.QuarantineDuration.Truncate(time.Millisecond)))
	}

	// Verdict
	fmt.Printf("╠%s╣\n", border)
	verdict := classifyResult(result)
	printCenter(w, verdict)

	fmt.Printf("╚%s╝\n", border)
}

// PrintSweepReport prints the full sweep report with the spec's box-drawing format.
func PrintSweepReport(report *SweepReport) {
	w := 72
	border := strings.Repeat("═", w)

	fmt.Printf("╔%s╗\n", border)
	printCenter(w, "UDP DPI BYPASS SWEEP REPORT")
	printCenter(w, fmt.Sprintf("Date: %s", report.StartTime.Format("2006-01-02 15:04:05")))
	printCenter(w, fmt.Sprintf("Server: %s", report.ServerAddr))
	fmt.Printf("╠%s╣\n", border)

	// Phase 1
	if phase1 := report.Phases[1]; len(phase1) > 0 {
		printCenter(w, "PHASE 1: PORT SCAN (raw UDP, no mimicry)")
		printLine(w, strings.Repeat("─", 42))

		for _, sr := range phase1 {
			bar := renderBar(20, sr.Result.SuccessRate)
			pct := fmt.Sprintf("%3.0f%%", sr.Result.SuccessRate*100)
			avg := "timeout"
			if sr.Result.SuccessRate > 0 {
				avg = fmt.Sprintf("avg %v", sr.Result.AvgRTT.Truncate(time.Millisecond))
			}
			status := classifyResult(sr.Result)
			printLine(w, fmt.Sprintf("Port %-5d │ %s │ %s │ %-10s │ %s",
				sr.Case.Port, bar, pct, avg, status))
		}
	}

	// Phase 2
	if phase2 := report.Phases[2]; len(phase2) > 0 {
		fmt.Printf("║%s║\n", strings.Repeat(" ", w))
		phase1 := report.Phases[1]
		if len(phase1) == 0 {
			// Phase 1 was skipped (--skip-raw)
			printCenter(w, "MIMICRY SWEEP ON ALL PORTS")
		} else if passingPorts := report.PassingPorts(); len(passingPorts) > 0 {
			printCenter(w, "PHASE 2: MIMICRY ON PASSING PORTS")
		} else {
			printCenter(w, "PHASE 2: MIMICRY ON ALL PORTS (raw blocked)")
		}
		printLine(w, strings.Repeat("─", 38))

		for _, sr := range phase2 {
			bar := renderBar(20, sr.Result.SuccessRate)
			pct := fmt.Sprintf("%3.0f%%", sr.Result.SuccessRate*100)
			avg := "timeout"
			if sr.Result.SuccessRate > 0 {
				avg = fmt.Sprintf("%v", sr.Result.AvgRTT.Truncate(time.Millisecond))
			}
			star := " "
			if isPass(sr.Result) {
				star = "★"
			}
			label := fmt.Sprintf("Port %-5d + %-13s", sr.Case.Port, sr.Case.Mimicry)
			printLine(w, fmt.Sprintf("%s │ %s │ %s │ %-7s │ %s",
				label, bar, pct, avg, star))
		}
	}

	// Recommendations
	recommended := report.Recommended()
	if len(recommended) > 0 {
		fmt.Printf("║%s║\n", strings.Repeat(" ", w))
		printCenter(w, "★ = RECOMMENDED (100% success, lowest latency)")
		fmt.Printf("║%s║\n", strings.Repeat(" ", w))
		printCenter(w, "BEST STRATEGIES:")

		for i, sr := range recommended {
			if i >= 4 {
				break
			}
			label := fmt.Sprintf("%d. Port %d + %s mimicry",
				i+1, sr.Case.Port, sr.Case.Mimicry)
			printLine(w, label)
		}
	}

	fmt.Printf("║%s║\n", strings.Repeat(" ", w))
	printLine(w, fmt.Sprintf("Duration: %v", report.EndTime.Sub(report.StartTime).Truncate(time.Second)))

	fmt.Printf("╚%s╝\n", border)
}

// ── Helpers ──

func classifyResult(r *config.TestResult) string {
	switch {
	case isPass(r):
		return "PASS"
	case r.SuccessRate >= 0.5:
		return "THROTTLED"
	case r.SuccessRate > 0:
		return "HEAVY THROTTLE"
	default:
		return "BLOCKED"
	}
}

// isPass checks whether a test result meets the configured success threshold.
// If SuccessThreshold is set (>0), the test passes when the number of successful
// probes >= threshold. Otherwise falls back to SuccessRate >= 0.9 (90%).
func isPass(r *config.TestResult) bool {
	threshold := r.Config.Test.SuccessThreshold
	if threshold > 0 {
		successes := int(r.SuccessRate * float64(len(r.Probes)))
		return successes >= threshold
	}
	return r.SuccessRate >= 0.9
}

func renderBar(width int, fraction float64) string {
	filled := int(fraction * float64(width))
	if filled > width {
		filled = width
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

func printCenter(w int, text string) {
	pad := w - len(text)
	if pad < 0 {
		pad = 0
	}
	left := pad / 2
	right := pad - left
	fmt.Printf("║%s%s%s║\n", strings.Repeat(" ", left), text, strings.Repeat(" ", right))
}

func printKV(w int, key, val string) {
	line := fmt.Sprintf("  %s: %s", key, val)
	pad := w - len(line)
	if pad < 0 {
		pad = 0
	}
	fmt.Printf("║%s%s║\n", line, strings.Repeat(" ", pad))
}

func printLine(w int, text string) {
	line := "  " + text
	pad := w - len(line)
	if pad < 0 {
		pad = 0
	}
	fmt.Printf("║%s%s║\n", line, strings.Repeat(" ", pad))
}

func portsStr(ports []uint16) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprintf("%d", p)
	}
	return strings.Join(parts, ", ")
}
