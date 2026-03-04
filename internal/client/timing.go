package client

import (
	mrand "math/rand/v2"
	"time"

	"udpx/internal/config"
)

// TimingStrategy determines delays between packets.
type TimingStrategy interface {
	NextDelay() time.Duration
}

// NewTimingStrategy creates a timing strategy from config.
func NewTimingStrategy(cfg config.TimingConfig) TimingStrategy {
	switch cfg.Mode {
	case "random":
		return &RandomTiming{
			Min: time.Duration(cfg.MinIntervalMS) * time.Millisecond,
			Max: time.Duration(cfg.MaxIntervalMS) * time.Millisecond,
		}
	case "jitter":
		return &JitterTiming{
			Base:   time.Duration(cfg.IntervalMS) * time.Millisecond,
			Jitter: time.Duration(cfg.JitterMS) * time.Millisecond,
		}
	case "burst":
		return &BurstTiming{
			BurstSize: cfg.BurstSize,
			BurstGap:  time.Duration(cfg.BurstGapMS) * time.Millisecond,
			count:     0,
		}
	default: // "fixed"
		return &FixedTiming{
			Interval: time.Duration(cfg.IntervalMS) * time.Millisecond,
		}
	}
}

// FixedTiming sends packets at a constant interval.
type FixedTiming struct {
	Interval time.Duration
}

func (t *FixedTiming) NextDelay() time.Duration {
	return t.Interval
}

// RandomTiming sends packets at random intervals between Min and Max.
type RandomTiming struct {
	Min, Max time.Duration
}

func (t *RandomTiming) NextDelay() time.Duration {
	if t.Max <= t.Min {
		return t.Min
	}
	delta := t.Max - t.Min
	return t.Min + time.Duration(mrand.Int64N(int64(delta)))
}

// JitterTiming adds random jitter to a base interval.
type JitterTiming struct {
	Base   time.Duration
	Jitter time.Duration
}

func (t *JitterTiming) NextDelay() time.Duration {
	j := time.Duration(mrand.Int64N(int64(t.Jitter)))
	return t.Base + j
}

// BurstTiming sends N packets quickly then pauses.
type BurstTiming struct {
	BurstSize int
	BurstGap  time.Duration
	count     int
}

func (t *BurstTiming) NextDelay() time.Duration {
	t.count++
	if t.count >= t.BurstSize {
		t.count = 0
		return t.BurstGap
	}
	return time.Millisecond // minimal delay within burst
}

// CoalesceBuffer accumulates payloads and flushes them as a batch.
type CoalesceBuffer struct {
	cfg     config.CoalesceConfig
	buf     [][]byte
	size    int
	timer   *time.Timer
	flushCh chan [][]byte
}

// NewCoalesceBuffer creates a new coalescing buffer.
func NewCoalesceBuffer(cfg config.CoalesceConfig) *CoalesceBuffer {
	return &CoalesceBuffer{
		cfg:     cfg,
		flushCh: make(chan [][]byte, 16),
	}
}

// Add adds a payload to the buffer, flushing if thresholds are met.
func (cb *CoalesceBuffer) Add(payload []byte) [][]byte {
	cb.buf = append(cb.buf, payload)
	cb.size += len(payload)

	if len(cb.buf) >= cb.cfg.MaxPackets || cb.size >= cb.cfg.MaxBytes {
		return cb.Flush()
	}

	// Start timer if this is the first item
	if len(cb.buf) == 1 && cb.cfg.WindowMS > 0 {
		cb.timer = time.NewTimer(time.Duration(cb.cfg.WindowMS) * time.Millisecond)
		go func() {
			<-cb.timer.C
			if result := cb.Flush(); len(result) > 0 {
				cb.flushCh <- result
			}
		}()
	}

	return nil
}

// Flush returns and clears all buffered payloads.
func (cb *CoalesceBuffer) Flush() [][]byte {
	if len(cb.buf) == 0 {
		return nil
	}
	result := cb.buf
	cb.buf = nil
	cb.size = 0
	if cb.timer != nil {
		cb.timer.Stop()
		cb.timer = nil
	}
	return result
}

// FlushCh returns the channel that receives auto-flushed batches.
func (cb *CoalesceBuffer) FlushCh() <-chan [][]byte {
	return cb.flushCh
}
