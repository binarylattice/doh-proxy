// Package main implements the DNS over HTTPS (DoH) helper binary that runs as SUID root
// to bind port 53 and forward DNS queries via HTTPS. This helper serves statistics
// over HTTP for communication with the user-level tray application.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// Args holds all command-line arguments and configuration options for the DNS helper.
var Args struct {
	// ListenAddr specifies the IP address and port where the DNS proxy will listen
	ListenAddr string

	// DoHURL contains the HTTPS endpoint URL for the upstream DNS over HTTPS server
	DoHURL string

	// Timeout defines the maximum duration to wait for HTTP requests to complete
	Timeout time.Duration

	// Verbose enables detailed logging of DNS operations and HTTP requests
	Verbose bool

	// StatsAddr specifies the HTTP address for serving statistics to tray app
	StatsAddr string
}

func init() {
	flag.StringVar(&Args.ListenAddr, "listen", "127.0.0.1:53",
		"IP address and port to listen on for DNS queries (port 53 requires sudo/admin privileges)")

	flag.StringVar(&Args.DoHURL, "upstream", "https://1.1.1.1/dns-query",
		"Upstream DNS over HTTPS server URL (Cloudflare by default)")

	flag.DurationVar(&Args.Timeout, "timeout", 10*time.Second,
		"Timeout for HTTP requests to upstream DoH server")

	flag.BoolVar(&Args.Verbose, "verbose", false,
		"Enable verbose logging of DNS operations and HTTP requests")

	flag.StringVar(&Args.StatsAddr, "stats", "127.0.0.1:8080",
		"HTTP address for statistics endpoint (for tray app communication)")
}

// DNSProxy represents the core DNS proxy server that handles both UDP and TCP DNS queries
// and forwards them to a DNS over HTTPS upstream server.
type DNSProxy struct {
	// httpClient is the configured HTTP client used for making DoH requests
	httpClient *http.Client

	// running indicates whether the proxy server is currently active
	running bool

	// mu protects the running field from concurrent access
	mu sync.RWMutex

	// stats tracks operational statistics
	stats struct {
		// udpQueries counts total UDP DNS queries processed
		udpQueries uint64
		// tcpQueries counts total TCP DNS queries processed  
		tcpQueries uint64
		// errors counts total errors encountered during operation
		errors uint64
		// startTime records when the proxy started
		startTime time.Time
		// mu protects concurrent access to statistics counters
		mu sync.Mutex
	}
}

// Stats represents the statistics data structure for JSON serialization
type Stats struct {
	UDPQueries uint64        `json:"udp_queries"`
	TCPQueries uint64        `json:"tcp_queries"`
	Errors     uint64        `json:"errors"`
	Uptime     time.Duration `json:"uptime_seconds"`
	Running    bool          `json:"running"`
}

// NewDNSProxy creates and configures a new DNS proxy instance with strict TLS 1.3 settings
func NewDNSProxy() *DNSProxy {
	// Configure custom TLS settings with strict security requirements
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
		ClientSessionCache: tls.NewLRUClientSessionCache(32),
		Renegotiation:      tls.RenegotiateNever,
		ServerName:         "",
	}

	// Configure HTTP transport with security and performance settings
	tr := &http.Transport{
		TLSClientConfig:     tlsConfig,
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		DisableKeepAlives:   false,
		MaxIdleConnsPerHost: 2,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		ForceAttemptHTTP2:   true,
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   Args.Timeout,
	}

	proxy := &DNSProxy{
		httpClient: client,
		running:    false,
	}
	proxy.stats.startTime = time.Now()

	return proxy
}

// IsRunning returns whether the DNS proxy is currently active
func (p *DNSProxy) IsRunning() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.running
}

// SetRunning updates the running status of the DNS proxy
func (p *DNSProxy) SetRunning(running bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = running
}

// GetStats returns current operational statistics
func (p *DNSProxy) GetStats() Stats {
	p.stats.mu.Lock()
	defer p.stats.mu.Unlock()
	
	return Stats{
		UDPQueries: p.stats.udpQueries,
		TCPQueries: p.stats.tcpQueries,
		Errors:     p.stats.errors,
		Uptime:     time.Since(p.stats.startTime),
		Running:    p.IsRunning(),
	}
}

// incrementUDPQueries atomically increments the UDP query counter
func (p *DNSProxy) incrementUDPQueries() {
	p.stats.mu.Lock()
	defer p.stats.mu.Unlock()
	p.stats.udpQueries++
}

// incrementTCPQueries atomically increments the TCP query counter
func (p *DNSProxy) incrementTCPQueries() {
	p.stats.mu.Lock()
	defer p.stats.mu.Unlock()
	p.stats.tcpQueries++
}

// incrementErrors atomically increments the error counter
func (p *DNSProxy) incrementErrors() {
	p.stats.mu.Lock()
	defer p.stats.mu.Unlock()
	p.stats.errors++
}

// forwardQuery sends a DNS query to the upstream DoH server and returns the response
func (p *DNSProxy) forwardQuery(query []byte) ([]byte, error) {
	// Create HTTP POST request with DNS query as body
	req, err := http.NewRequest("POST", Args.DoHURL, bytes.NewReader(query))
	if err != nil {
		return nil, fmt.Errorf("creating HTTP request: %w", err)
	}

	// Set required headers for DNS over HTTPS protocol
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Cache-Control", "no-cache")

	// Log request details if verbose logging is enabled
	if Args.Verbose {
		slog.Info("DoH request", "url", Args.DoHURL, "query_size", len(query))
	}

	// Execute HTTP request to upstream DoH server
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP request to %s failed: %w", Args.DoHURL, err)
	}
	defer resp.Body.Close()

	// Check HTTP response status
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream server returned HTTP %d: %s", resp.StatusCode, resp.Status)
	}

	// Read DNS response from HTTP response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading DoH response body: %w", err)
	}

	// Log response details if verbose logging is enabled
	if Args.Verbose {
		slog.Info("DoH response", "response_size", len(body), "http_status", resp.StatusCode)
	}

	return body, nil
}

// handleUDPQuery processes a single UDP DNS query
func (p *DNSProxy) handleUDPQuery(conn *net.UDPConn, addr *net.UDPAddr, query []byte) {
	p.incrementUDPQueries()

	if Args.Verbose {
		slog.Info("UDP query", "client", addr.String(), "query_size", len(query))
	}

	response, err := p.forwardQuery(query)
	if err != nil {
		slog.Error("UDP query forwarding failed", "error", err)
		p.incrementErrors()

		if servFailMsg := createServFailResponse(query); servFailMsg != nil {
			_, writeErr := conn.WriteToUDP(servFailMsg, addr)
			if writeErr != nil {
				slog.Error("Failed to send SERVFAIL response", "error", writeErr)
			}
		}
		return
	}

	_, err = conn.WriteToUDP(response, addr)
	if err != nil {
		slog.Error("UDP response write failed", "client", addr.String(), "error", err)
		p.incrementErrors()
		return
	}

	if Args.Verbose {
		slog.Info("UDP response sent", "client", addr.String(), "response_size", len(response))
	}
}

// handleTCPConnection processes a single TCP DNS connection
func (p *DNSProxy) handleTCPConnection(conn net.Conn) {
	defer conn.Close()
	
	p.incrementTCPQueries()

	if Args.Verbose {
		slog.Info("TCP connection", "client", conn.RemoteAddr().String())
	}

	err := conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err != nil {
		slog.Error("Failed to set TCP read deadline", "error", err)
		return
	}

	// Read 2-byte length prefix (big-endian)
	var length uint16
	err = binary.Read(conn, binary.BigEndian, &length)
	if err != nil {
		slog.Error("TCP read length prefix failed", "client", conn.RemoteAddr().String(), "error", err)
		p.incrementErrors()
		return
	}

	if length > 65535 || length == 0 {
		slog.Error("TCP invalid query length", "client", conn.RemoteAddr().String(), "length", length)
		p.incrementErrors()
		return
	}

	query := make([]byte, length)
	_, err = io.ReadFull(conn, query)
	if err != nil {
		slog.Error("TCP read query failed", "client", conn.RemoteAddr().String(), "error", err)
		p.incrementErrors()
		return
	}

	if Args.Verbose {
		slog.Info("TCP query", "client", conn.RemoteAddr().String(), "query_size", len(query))
	}

	response, err := p.forwardQuery(query)
	if err != nil {
		slog.Error("TCP query forwarding failed", "client", conn.RemoteAddr().String(), "error", err)
		p.incrementErrors()

		if servFailMsg := createServFailResponse(query); servFailMsg != nil {
			writeErr := conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if writeErr == nil {
				binary.Write(conn, binary.BigEndian, uint16(len(servFailMsg)))
				conn.Write(servFailMsg)
			}
		}
		return
	}

	err = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err != nil {
		slog.Error("Failed to set TCP write deadline", "error", err)
		p.incrementErrors()
		return
	}

	err = binary.Write(conn, binary.BigEndian, uint16(len(response)))
	if err != nil {
		slog.Error("TCP write length prefix failed", "client", conn.RemoteAddr().String(), "error", err)
		p.incrementErrors()
		return
	}

	_, err = conn.Write(response)
	if err != nil {
		slog.Error("TCP write response failed", "client", conn.RemoteAddr().String(), "error", err)
		p.incrementErrors()
		return
	}

	if Args.Verbose {
		slog.Info("TCP response sent", "client", conn.RemoteAddr().String(), "response_size", len(response))
	}
}

// createServFailResponse creates a DNS SERVFAIL response for a given query
func createServFailResponse(query []byte) []byte {
	msg := &dns.Msg{}
	err := msg.Unpack(query)
	if err != nil {
		slog.Error("Cannot parse DNS query for SERVFAIL response", "error", err)
		return nil
	}

	msg.Response = true
	msg.Rcode = dns.RcodeServerFailure
	msg.Answer = nil
	msg.Ns = nil
	msg.Extra = nil

	response, err := msg.Pack()
	if err != nil {
		slog.Error("Cannot pack SERVFAIL response", "error", err)
		return nil
	}

	return response
}

// startUDPServer starts the UDP DNS server
func (p *DNSProxy) startUDPServer(ctx context.Context) error {
	addr, err := net.ResolveUDPAddr("udp", Args.ListenAddr)
	if err != nil {
		return fmt.Errorf("resolving UDP listen address %s: %w", Args.ListenAddr, err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		if addr.Port == 53 {
			return fmt.Errorf("binding UDP socket to %s: %w\n\nTip: Port 53 requires admin privileges. Try:\n  sudo %s\n  or use alternate port: %s --listen=127.0.0.1:5353", 
				Args.ListenAddr, err, os.Args[0], os.Args[0])
		}
		return fmt.Errorf("binding UDP socket to %s: %w", Args.ListenAddr, err)
	}
	defer conn.Close()

	slog.Info("UDP DNS server listening", "address", Args.ListenAddr)

	for {
		select {
		case <-ctx.Done():
			slog.Info("UDP server shutdown requested")
			return ctx.Err()
		default:
			err := conn.SetReadDeadline(time.Now().Add(1 * time.Second))
			if err != nil {
				slog.Error("Failed to set UDP read deadline", "error", err)
				continue
			}

			buffer := make([]byte, 4096)
			n, clientAddr, err := conn.ReadFromUDP(buffer)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue
				}
				slog.Error("UDP read error", "client", clientAddr.String(), "error", err)
				continue
			}

			query := buffer[:n]
			go p.handleUDPQuery(conn, clientAddr, query)
		}
	}
}

// startTCPServer starts the TCP DNS server
func (p *DNSProxy) startTCPServer(ctx context.Context) error {
	listener, err := net.Listen("tcp", Args.ListenAddr)
	if err != nil {
		_, portStr, _ := net.SplitHostPort(Args.ListenAddr)
		if portStr == "53" {
			return fmt.Errorf("binding TCP socket to %s: %w\n\nTip: Port 53 requires admin privileges. Try:\n  sudo %s\n  or use alternate port: %s --listen=127.0.0.1:5353", 
				Args.ListenAddr, err, os.Args[0], os.Args[0])
		}
		return fmt.Errorf("binding TCP socket to %s: %w", Args.ListenAddr, err)
	}
	defer listener.Close()

	slog.Info("TCP DNS server listening", "address", Args.ListenAddr)

	go func() {
		<-ctx.Done()
		slog.Info("TCP server shutdown requested")
		listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				slog.Error("TCP accept error", "error", err)
				continue
			}
		}

		go p.handleTCPConnection(conn)
	}
}

// startStatsServer starts the HTTP statistics server for tray app communication
func (p *DNSProxy) startStatsServer(ctx context.Context) error {
	mux := http.NewServeMux()
	
	// Stats endpoint returns JSON statistics
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*") // Allow CORS if needed
		
		stats := p.GetStats()
		json.NewEncoder(w).Encode(stats)
	})
	
	// Health check endpoint
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	server := &http.Server{
		Addr:    Args.StatsAddr,
		Handler: mux,
	}

	slog.Info("Stats HTTP server listening", "address", Args.StatsAddr)

	// Shutdown server when context is cancelled
	go func() {
		<-ctx.Done()
		slog.Info("Stats server shutdown requested")
		server.Shutdown(context.Background())
	}()

	return server.ListenAndServe()
}

// Run starts the DNS proxy servers and HTTP stats server
func (p *DNSProxy) Run() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Set up signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigChan
		slog.Info("Received shutdown signal", "signal", sig.String())
		cancel()
	}()

	p.SetRunning(true)
	defer p.SetRunning(false)

	slog.Info("Starting DNS helper", "upstream", Args.DoHURL)

	var wg sync.WaitGroup

	// Start UDP server
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := p.startUDPServer(ctx)
		if err != nil && err != context.Canceled {
			slog.Error("UDP server error", "error", err)
		}
	}()

	// Start TCP server
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := p.startTCPServer(ctx)
		if err != nil && err != context.Canceled {
			slog.Error("TCP server error", "error", err)
		}
	}()

	// Start stats HTTP server
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := p.startStatsServer(ctx)
		if err != nil && err != context.Canceled && err != http.ErrServerClosed {
			slog.Error("Stats server error", "error", err)
		}
	}()

	wg.Wait()

	stats := p.GetStats()
	slog.Info("Helper shutdown complete", "udp_queries", stats.UDPQueries, "tcp_queries", stats.TCPQueries, "errors", stats.Errors)

	return nil
}

func main() {
	flag.Parse()

	// Validate configuration
	if Args.ListenAddr == "" {
		slog.Error("Listen address cannot be empty")
		os.Exit(1)
	}
	if Args.DoHURL == "" {
		slog.Error("Upstream DoH URL cannot be empty")
		os.Exit(1)
	}

	proxy := NewDNSProxy()

	slog.Info("DNS helper starting", 
		"listen", Args.ListenAddr, 
		"upstream", Args.DoHURL, 
		"timeout", Args.Timeout,
		"stats", Args.StatsAddr)

	if err := proxy.Run(); err != nil {
		slog.Error("Helper execution failed", "error", err)
		os.Exit(1)
	}

	slog.Info("Helper shutdown complete")
}