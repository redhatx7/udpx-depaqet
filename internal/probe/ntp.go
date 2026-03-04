package probe

import (
	"encoding/binary"
	"net"
	"time"
)

const ntpEpochOffset = 2208988800

// NTPResponder handles NTP probe packets by responding with valid NTP server data.
type NTPResponder struct{}

// Handle processes an NTP probe and sends a valid NTP response.
// Input must be a valid NTP client request (48 bytes, mode=3).
// Response: 48 bytes, LI=0, Version=4, Mode=4 (server), Stratum=2.
func (r *NTPResponder) Handle(data []byte, srcAddr *net.UDPAddr, conn *net.UDPConn) {
	if len(data) < 48 {
		return
	}

	// Verify it's a client request (mode=3)
	mode := data[0] & 0x07
	if mode != 3 {
		return
	}

	now := time.Now()
	ntpSec := uint32(now.Unix() + ntpEpochOffset)
	ntpFrac := uint32(now.Nanosecond()) * 4 // rough approximation

	resp := make([]byte, 48)

	// Byte 0: LI=0 (00), Version=4 (100), Mode=4 server (100)
	// = 0b00_100_100 = 0x24
	resp[0] = 0x24
	// Stratum = 2 (secondary reference)
	resp[1] = 2
	// Poll interval = same as client or 6
	resp[2] = data[2]
	if resp[2] == 0 {
		resp[2] = 6
	}
	// Precision = -20 (0xEC)
	resp[3] = 0xEC

	// Root Delay (bytes 4-7): small value
	binary.BigEndian.PutUint32(resp[4:8], 0x00000100) // ~0.015 seconds

	// Root Dispersion (bytes 8-11): small value
	binary.BigEndian.PutUint32(resp[8:12], 0x00000100)

	// Reference ID (bytes 12-15): "GPS\0" or similar
	resp[12] = 'G'
	resp[13] = 'P'
	resp[14] = 'S'
	resp[15] = 0

	// Reference Timestamp (bytes 16-23): current time
	binary.BigEndian.PutUint32(resp[16:20], ntpSec)
	binary.BigEndian.PutUint32(resp[20:24], ntpFrac)

	// Origin Timestamp (bytes 24-31): copy client's Transmit Timestamp
	copy(resp[24:32], data[40:48])

	// Receive Timestamp (bytes 32-39): current time
	binary.BigEndian.PutUint32(resp[32:36], ntpSec)
	binary.BigEndian.PutUint32(resp[36:40], ntpFrac)

	// Transmit Timestamp (bytes 40-47): current time
	binary.BigEndian.PutUint32(resp[40:44], ntpSec)
	binary.BigEndian.PutUint32(resp[44:48], ntpFrac)

	conn.WriteToUDP(resp, srcAddr)
}
