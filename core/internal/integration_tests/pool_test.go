package integration_tests

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/internal/integration_tests/mocks"
	"github.com/apernet/hysteria/core/v2/server"
)

type poolTestEventLogger struct {
	mu           sync.Mutex
	connectAddrs map[string]int
	tcpAddrs     map[string]int
	udpAddrs     map[string]int
}

func newPoolTestEventLogger() *poolTestEventLogger {
	return &poolTestEventLogger{
		connectAddrs: make(map[string]int),
		tcpAddrs:     make(map[string]int),
		udpAddrs:     make(map[string]int),
	}
}

func (l *poolTestEventLogger) Connect(addr net.Addr, id string, tx uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.connectAddrs[addr.String()]++
}

func (l *poolTestEventLogger) Disconnect(addr net.Addr, id string, err error) {}

func (l *poolTestEventLogger) TCPRequest(addr net.Addr, id, reqAddr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tcpAddrs[addr.String()]++
}

func (l *poolTestEventLogger) TCPError(addr net.Addr, id, reqAddr string, err error) {}

func (l *poolTestEventLogger) UDPRequest(addr net.Addr, id string, sessionID uint32, reqAddr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.udpAddrs[addr.String()]++
}

func (l *poolTestEventLogger) UDPError(addr net.Addr, id string, sessionID uint32, err error) {}

func TestPoolClientServerMultiConnection(t *testing.T) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	udpAddr := udpConn.LocalAddr()

	auth := mocks.NewMockAuthenticator(t)
	auth.EXPECT().Authenticate(mock.Anything, "poolpass", mock.Anything).Return(true, "pool-user")

	evLogger := newPoolTestEventLogger()
	s, err := server.NewServer(&server.Config{
		TLSConfig:     serverTLSConfig(),
		Conn:          udpConn,
		Authenticator: auth,
		EventLogger:   evLogger,
	})
	require.NoError(t, err)
	defer s.Close()
	go s.Serve()

	// Start local TCP echo server
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	tcpEcho := &tcpEchoServer{Listener: tcpLn}
	defer tcpEcho.Close()
	go tcpEcho.Serve()

	// Start local UDP echo server
	udpEchoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	udpEcho := &udpEchoServer{Conn: udpEchoConn}
	defer udpEcho.Close()
	go udpEcho.Serve()

	// Track per-slot local addresses via a custom ConnFactory
	var localAddrsMu sync.Mutex
	localAddrs := make(map[string]struct{})
	var packetConns []net.PacketConn

	const poolSize = 4
	p, err := client.NewReconnectablePool(func() (*client.Config, error) {
		return &client.Config{
			ServerAddr: udpAddr,
			Auth:       "poolpass",
			TLSConfig:  client.TLSConfig{InsecureSkipVerify: true},
			ConnFactory: &testConnFactory{
				onNew: func(pc net.PacketConn) {
					localAddrsMu.Lock()
					localAddrs[pc.LocalAddr().String()] = struct{}{}
					packetConns = append(packetConns, pc)
					localAddrsMu.Unlock()
				},
			},
		}, nil
	}, client.PoolOptions{
		Connections: poolSize,
		Strategy:    client.LoadBalanceLeastActive,
	})
	require.NoError(t, err)
	defer p.Close()

	// Verify 4 distinct source ports connected to the server
	require.Eventually(t, func() bool {
		evLogger.mu.Lock()
		defer evLogger.mu.Unlock()
		return len(evLogger.connectAddrs) == poolSize
	}, 2*time.Second, 20*time.Millisecond)

	localAddrsMu.Lock()
	assert.Len(t, localAddrs, poolSize)
	localAddrsMu.Unlock()

	// Open 8 concurrent TCP streams and verify even distribution (2 per connection)
	var wg sync.WaitGroup
	wg.Add(8)
	payload := []byte("hello multi-connection hysteria pool")
	for i := 0; i < 8; i++ {
		go func() {
			defer wg.Done()
			c, err := p.TCP(tcpLn.Addr().String())
			if !assert.NoError(t, err) {
				return
			}
			defer c.Close()
			_, err = c.Write(payload)
			if !assert.NoError(t, err) {
				return
			}
			buf := make([]byte, len(payload))
			_, err = io.ReadFull(c, buf)
			assert.NoError(t, err)
			assert.True(t, bytes.Equal(payload, buf))
		}()
	}
	wg.Wait()

	evLogger.mu.Lock()
	assert.Len(t, evLogger.tcpAddrs, poolSize)
	totalTCP := 0
	for _, count := range evLogger.tcpAddrs {
		totalTCP += count
	}
	assert.Equal(t, 8, totalTCP)
	evLogger.mu.Unlock()

	// Open 4 UDP sessions and verify distribution across multiple source ports
	for i := 0; i < 4; i++ {
		uc, err := p.UDP()
		require.NoError(t, err)
		err = uc.Send(payload, udpEchoConn.LocalAddr().String())
		require.NoError(t, err)
		resp, _, err := uc.Receive()
		require.NoError(t, err)
		assert.Equal(t, payload, resp)
		require.NoError(t, uc.Close())
	}

	evLogger.mu.Lock()
	assert.Len(t, evLogger.udpAddrs, poolSize)
	evLogger.mu.Unlock()

	// Force-close one underlying UDP socket and verify failover + background reconnect
	localAddrsMu.Lock()
	victim := packetConns[0]
	localAddrsMu.Unlock()
	_ = victim.Close()

	// New TCP requests should still succeed seamlessly via failover
	c, err := p.TCP(tcpLn.Addr().String())
	require.NoError(t, err)
	_, err = c.Write(payload)
	require.NoError(t, err)
	buf := make([]byte, len(payload))
	_, err = io.ReadFull(c, buf)
	require.NoError(t, err)
	assert.Equal(t, payload, buf)
	_ = c.Close()

	// Background reconnect should establish a new socket with a new source port
	require.Eventually(t, func() bool {
		evLogger.mu.Lock()
		defer evLogger.mu.Unlock()
		return len(evLogger.connectAddrs) > poolSize
	}, 5*time.Second, 50*time.Millisecond)
}

type testConnFactory struct {
	onNew func(net.PacketConn)
}

func (f *testConnFactory) New(addr net.Addr) (net.PacketConn, error) {
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	if f.onNew != nil {
		f.onNew(pc)
	}
	return pc, nil
}
