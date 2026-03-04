package server

import (
	"fmt"
	"log"
	"net"
	"sync"
)

// RawPacket represents a received UDP packet with metadata.
type RawPacket struct {
	Data    []byte
	SrcAddr *net.UDPAddr
	DstPort uint16
	Conn    *net.UDPConn
}

// MultiPortListener manages UDP listeners on multiple ports.
type MultiPortListener struct {
	ports     []uint16
	listeners []*net.UDPConn
	packets   chan RawPacket
	wg        sync.WaitGroup
	stopCh    chan struct{}
}

// NewMultiPortListener creates a new listener for the given ports.
func NewMultiPortListener(ports []uint16, packetBufSize int) *MultiPortListener {
	if packetBufSize <= 0 {
		packetBufSize = 1024
	}
	return &MultiPortListener{
		ports:   ports,
		packets: make(chan RawPacket, packetBufSize),
		stopCh:  make(chan struct{}),
	}
}

// Start opens UDP listeners on all configured ports and begins receiving packets.
func (l *MultiPortListener) Start() error {
	for _, port := range l.ports {
		addr := &net.UDPAddr{Port: int(port)}
		conn, err := net.ListenUDP("udp", addr)
		if err != nil {
			// Close any already opened listeners
			l.closeAll()
			return fmt.Errorf("listen on port %d: %w", port, err)
		}
		l.listeners = append(l.listeners, conn)

		l.wg.Add(1)
		go l.readLoop(conn, port)
		log.Printf("[server] listening on UDP port %d", port)
	}
	return nil
}

// Packets returns the channel of received packets.
func (l *MultiPortListener) Packets() <-chan RawPacket {
	return l.packets
}

// Stop closes all listeners and waits for goroutines to finish.
func (l *MultiPortListener) Stop() {
	close(l.stopCh)
	l.closeAll()
	l.wg.Wait()
	close(l.packets)
}

func (l *MultiPortListener) readLoop(conn *net.UDPConn, port uint16) {
	defer l.wg.Done()

	buf := make([]byte, 65535)
	for {
		select {
		case <-l.stopCh:
			return
		default:
		}

		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-l.stopCh:
				return
			default:
				log.Printf("[server] read error on port %d: %v", port, err)
				continue
			}
		}

		if n == 0 {
			continue
		}

		// Copy data to avoid buffer reuse issues
		data := make([]byte, n)
		copy(data, buf[:n])

		l.packets <- RawPacket{
			Data:    data,
			SrcAddr: addr,
			DstPort: port,
			Conn:    conn,
		}
	}
}

func (l *MultiPortListener) closeAll() {
	for _, conn := range l.listeners {
		conn.Close()
	}
}
