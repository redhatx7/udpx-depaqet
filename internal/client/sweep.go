package client

import (
	"fmt"
	"log"
	"time"

	"udpx/internal/config"
)

// SweepCase represents a single test case in the auto-sweep.
type SweepCase struct {
	Name    string
	Port    uint16
	Mimicry string
	Phase   int
}

// SweepResult holds the outcome of a single sweep case.
type SweepResult struct {
	Case   SweepCase
	Result *config.TestResult
}

// SweepReport aggregates all sweep results.
type SweepReport struct {
	ServerAddr string
	StartTime  time.Time
	EndTime    time.Time
	Results    []SweepResult
	Phases     map[int][]SweepResult
}

// NewSweepReport creates an empty sweep report.
func NewSweepReport(serverAddr string) *SweepReport {
	return &SweepReport{
		ServerAddr: serverAddr,
		StartTime:  time.Now(),
		Phases:     make(map[int][]SweepResult),
	}
}

// Add adds a result to the sweep report.
func (r *SweepReport) Add(sc SweepCase, result *config.TestResult) {
	sr := SweepResult{Case: sc, Result: result}
	r.Results = append(r.Results, sr)
	r.Phases[sc.Phase] = append(r.Phases[sc.Phase], sr)
}

// Recommended returns the best performing configs (100% success + lowest latency).
func (r *SweepReport) Recommended() []SweepResult {
	var best []SweepResult
	for _, sr := range r.Results {
		if sr.Result.SuccessRate >= 1.0 {
			best = append(best, sr)
		}
	}
	// Sort by avg RTT (simple selection)
	for i := 0; i < len(best); i++ {
		for j := i + 1; j < len(best); j++ {
			if best[j].Result.AvgRTT < best[i].Result.AvgRTT {
				best[i], best[j] = best[j], best[i]
			}
		}
	}
	return best
}

// PassingPorts returns ports that had any success in Phase 1.
func (r *SweepReport) PassingPorts() []uint16 {
	seen := make(map[uint16]bool)
	var ports []uint16
	for _, sr := range r.Phases[1] {
		if sr.Result.SuccessRate > 0 && !seen[sr.Case.Port] {
			seen[sr.Case.Port] = true
			ports = append(ports, sr.Case.Port)
		}
	}
	return ports
}

// ── Phase 1 scan ports ──

var defaultSweepPorts = []uint16{53, 80, 123, 443, 500, 1194, 3478, 4500, 8443, 51820}

// phase1Cases generates the initial port scan test cases.
// Uses user-configured ports if set, otherwise falls back to defaults.
func phase1Cases(userPorts []uint16) []SweepCase {
	ports := userPorts
	if len(ports) == 0 {
		ports = defaultSweepPorts
	}
	var cases []SweepCase
	for _, p := range ports {
		cases = append(cases, SweepCase{
			Name:    fmt.Sprintf("port-%d-raw", p),
			Port:    p,
			Mimicry: "none",
			Phase:   1,
		})
	}
	return cases
}

// allMimicryModes lists every supported mimicry protocol.
var allMimicryModes = []string{
	"quic-short", "quic-initial", "quic-full", "dns", "ntp", "stun", "dtls",
}

// generateMimicryTests creates Phase 2 mimicry tests for a given port.
// If userMimicry is set (not "" and not "none"), only that single mode is tested.
// Otherwise all mimicry modes are tested on every port.
func generateMimicryTests(port uint16, userMimicry string) []SweepCase {
	var modes []string

	if userMimicry != "" && userMimicry != "none" {
		// User explicitly chose a mimicry — test only that one
		modes = []string{userMimicry}
	} else {
		// Test all mimicry modes on every port
		modes = allMimicryModes
	}

	var cases []SweepCase
	for _, m := range modes {
		cases = append(cases, SweepCase{
			Name:    fmt.Sprintf("port-%d-%s", port, m),
			Port:    port,
			Mimicry: m,
			Phase:   2,
		})
	}

	return cases
}

// sweepCaseToConfig converts a SweepCase into a full ClientConfig.
func sweepCaseToConfig(sc SweepCase, base *config.ClientConfig) *config.ClientConfig {
	cfg := *base // copy
	cfg.ServerPorts = []uint16{sc.Port}
	cfg.Mimicry.Protocol = sc.Mimicry

	// Use base config values if set, otherwise apply sweep defaults
	if cfg.Test.Count == 0 {
		cfg.Test.Count = 10
	}
	if cfg.Test.TimeoutMS == 0 {
		cfg.Test.TimeoutMS = 3000
	}
	// cfg.Test.Verbose is inherited from user's config — do not override

	// Apply sensible defaults per mimicry type (only when user hasn't set them)
	switch sc.Mimicry {
	case "dns":
		if cfg.Mimicry.DNS.BaseDomain == "" {
			cfg.Mimicry.DNS.BaseDomain = "cdn.example.com"
		}
	case "ntp":
		if cfg.Payload.Size == 0 || cfg.Payload.Size > 48 {
			cfg.Payload.Size = 24 // fits in NTP timestamps
		}
		// Note: do NOT force source port 123 — it requires root/CAP_NET_BIND_SERVICE
		// and NTP mimicry works fine from ephemeral source ports.
	case "quic-full", "quic-initial":
		if cfg.Mimicry.QUIC.SNI == "" {
			cfg.Mimicry.QUIC.SNI = "www.google.com"
		}
		// PadInitial is inherited from user's config — do not override
	}

	cfg.ApplyDefaults()
	return &cfg
}

// RunAutoSweep executes the full auto-sweep: port scan → mimicry → analyse.
// If skipRaw is true, Phase 1 (raw port scan) is skipped entirely and mimicry
// is tested on all ports directly.
func RunAutoSweep(base *config.ClientConfig, keys *config.DerivedKeys, skipRaw bool) *SweepReport {
	report := NewSweepReport(base.ServerAddr)

	var mimicryPorts []uint16

	if !skipRaw {
		log.Println("[sweep] ═══ PHASE 1: PORT SCAN (raw UDP, no mimicry) ═══")

		// Phase 1: port scan — use user's configured ports
		for _, sc := range phase1Cases(base.ServerPorts) {
			cfg := sweepCaseToConfig(sc, base)
			engine := NewProbeEngine(cfg, keys)
			result := engine.RunTest()

			report.Add(sc, result)

			status := "BLOCKED"
			if isPass(result) {
				status = "PASS"
			} else if result.SuccessRate >= 0.5 {
				status = "THROTTLED"
			} else if result.SuccessRate > 0 {
				status = "HEAVY THROTTLE"
			}

			log.Printf("[sweep] Port %-5d │ %3.0f%% │ %s", sc.Port, result.SuccessRate*100, status)
		}

		// If some ports passed raw, test mimicry only on those.
		// If ALL ports were blocked, test mimicry on ALL ports — mimicry is
		// specifically designed to bypass DPI that blocks raw UDP.
		passingPorts := report.PassingPorts()

		if len(passingPorts) > 0 {
			mimicryPorts = passingPorts
			log.Println("[sweep] ═══ PHASE 2: MIMICRY ON PASSING PORTS ═══")
		} else {
			// Use user-specified ports; fall back to default list only if none set
			if len(base.ServerPorts) > 0 {
				mimicryPorts = make([]uint16, len(base.ServerPorts))
				copy(mimicryPorts, base.ServerPorts)
			} else {
				mimicryPorts = make([]uint16, len(defaultSweepPorts))
				copy(mimicryPorts, defaultSweepPorts)
			}
			log.Println("[sweep] ═══ PHASE 2: MIMICRY ON ALL PORTS (raw UDP blocked) ═══")
		}
	} else {
		log.Println("[sweep] Skipping Phase 1 (raw port scan)")
		// Use user-specified ports from config; fall back to default list only if none set
		if len(base.ServerPorts) > 0 {
			mimicryPorts = make([]uint16, len(base.ServerPorts))
			copy(mimicryPorts, base.ServerPorts)
		} else {
			mimicryPorts = make([]uint16, len(defaultSweepPorts))
			copy(mimicryPorts, defaultSweepPorts)
		}
		log.Println("[sweep] ═══ MIMICRY SWEEP ON ALL PORTS ═══")
	}

	var phase2Cases []SweepCase
	for _, port := range mimicryPorts {
		phase2Cases = append(phase2Cases, generateMimicryTests(port, base.Mimicry.Protocol)...)
	}

	for _, sc := range phase2Cases {
		cfg := sweepCaseToConfig(sc, base)
		engine := NewProbeEngine(cfg, keys)
		result := engine.RunTest()
		report.Add(sc, result)

		star := " "
		if isPass(result) {
			star = "★"
		}

		avgStr := "timeout"
		if result.SuccessRate > 0 {
			avgStr = fmt.Sprintf("%v", result.AvgRTT.Truncate(time.Millisecond))
		} else if len(result.Probes) > 0 && result.Probes[0].Error != "" && result.Probes[0].Error != "timeout" {
			avgStr = result.Probes[0].Error
		}

		log.Printf("[sweep] Port %-5d + %-14s │ %3.0f%% │ %-8s │ %s",
			sc.Port, sc.Mimicry, result.SuccessRate*100, avgStr, star)
	}

	report.EndTime = time.Now()

	log.Printf("[sweep] Sweep completed in %v", report.EndTime.Sub(report.StartTime).Truncate(time.Second))

	return report
}
