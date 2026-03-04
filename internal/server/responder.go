package server

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"udpx/internal/config"
)

// Server is the main server orchestrator.
type Server struct {
	cfg      *config.ServerConfig
	keys     *config.DerivedKeys
	listener *MultiPortListener
	handler  *PacketHandler
}

// NewServer creates a new server instance.
func NewServer(cfg *config.ServerConfig, keys *config.DerivedKeys) *Server {
	return &Server{
		cfg:  cfg,
		keys: keys,
	}
}

// Run starts the server and blocks until interrupted.
func (s *Server) Run() error {
	// Create listener
	s.listener = NewMultiPortListener(s.cfg.ListenPorts, 4096)

	// Start listening
	if err := s.listener.Start(); err != nil {
		return err
	}

	// Create handler
	s.handler = NewPacketHandler(s.keys, s.cfg)

	// Handle graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Run handler in background
	doneCh := make(chan struct{})
	go func() {
		s.handler.Run(s.listener.Packets())
		close(doneCh)
	}()

	log.Printf("[server] running, press Ctrl+C to stop")

	// Wait for signal
	<-sigCh
	log.Printf("[server] shutting down...")

	s.listener.Stop()
	s.handler.fragBuf.Stop()
	<-doneCh

	log.Printf("[server] stopped")
	return nil
}
