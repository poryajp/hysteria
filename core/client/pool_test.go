package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

type fakePoolConn struct {
	id       int
	addr     net.Addr
	ctx      context.Context
	cancel   context.CancelFunc
	closed   atomic.Bool
	tcpCount atomic.Int64
	udpCount atomic.Int64

	tcpFn func(addr string) (net.Conn, error)
	udpFn func() (HyUDPConn, error)
}

func newFakePoolConn(id int) *fakePoolConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &fakePoolConn{
		id:     id,
		addr:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000 + id},
		ctx:    ctx,
		cancel: cancel,
	}
}

func (f *fakePoolConn) TCP(addr string) (net.Conn, error) {
	f.tcpCount.Add(1)
	if f.tcpFn != nil {
		return f.tcpFn(addr)
	}
	if f.closed.Load() {
		return nil, coreErrs.ClosedError{}
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (f *fakePoolConn) UDP() (HyUDPConn, error) {
	f.udpCount.Add(1)
	if f.udpFn != nil {
		return f.udpFn()
	}
	if f.closed.Load() {
		return nil, coreErrs.ClosedError{}
	}
	return &fakeHyUDPConn{}, nil
}

func (f *fakePoolConn) Close() error {
	f.closed.Store(true)
	f.cancel()
	return nil
}

func (f *fakePoolConn) localAddr() net.Addr {
	return f.addr
}

func (f *fakePoolConn) done() <-chan struct{} {
	return f.ctx.Done()
}

type fakeHyUDPConn struct {
	closed atomic.Bool
}

func (u *fakeHyUDPConn) Receive() ([]byte, string, error) { return nil, "", errors.New("eof") }
func (u *fakeHyUDPConn) Send([]byte, string) error        { return nil }
func (u *fakeHyUDPConn) Close() error                     { u.closed.Store(true); return nil }

func dummyPoolConfigFunc() (*Config, error) {
	return &Config{}, nil
}

func TestNewReconnectablePoolValidation(t *testing.T) {
	defer goleak.VerifyNone(t)

	_, err := NewReconnectablePool(nil, PoolOptions{Connections: 1})
	require.ErrorAs(t, err, &coreErrs.ConfigError{})

	for _, n := range []int{0, -1, 33, 100} {
		_, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{Connections: n}, nil, time.Millisecond, time.Millisecond)
		require.ErrorAs(t, err, &coreErrs.ConfigError{}, "connections=%d should fail", n)
	}

	_, err = newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
		Connections: 2,
		Strategy:    LoadBalanceStrategy("random"),
	}, nil, time.Millisecond, time.Millisecond)
	require.ErrorAs(t, err, &coreErrs.ConfigError{})

	for _, n := range []int{1, 32} {
		p, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
			Connections: n,
			Lazy:        true,
		}, func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error) {
			return newFakePoolConn(1), &HandshakeInfo{}, nil
		}, time.Millisecond, time.Millisecond)
		require.NoError(t, err, "connections=%d should succeed", n)
		require.NoError(t, p.Close())
	}
}

func TestPoolLeastActiveDistributionAndLongLived(t *testing.T) {
	defer goleak.VerifyNone(t)

	var nextID atomic.Int32
	var mu sync.Mutex
	conns := make([]*fakePoolConn, 0, 4)

	p, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
		Connections: 4,
		Strategy:    LoadBalanceLeastActive,
	}, func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error) {
		id := int(nextID.Add(1))
		fc := newFakePoolConn(id)
		fc.tcpFn = func(addr string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		mu.Lock()
		conns = append(conns, fc)
		mu.Unlock()
		return fc, &HandshakeInfo{UDPEnabled: true}, nil
	}, 10*time.Millisecond, 50*time.Millisecond)
	require.NoError(t, err)
	defer p.Close()

	// Open 4 long-lived streams; tie-breaking RR should hit all 4 slots once.
	opened := make([]net.Conn, 4)
	for i := 0; i < 4; i++ {
		c, err := p.TCP("example.com:443")
		require.NoError(t, err)
		opened[i] = c
	}
	for _, fc := range conns {
		assert.Equal(t, int64(1), fc.tcpCount.Load())
	}

	// Keep slot 0 busy (close slots 1..3), then open 6 more streams;
	// least-active should avoid the busy slot and spread across the 3 idle slots.
	for i := 1; i < 4; i++ {
		require.NoError(t, opened[i].Close())
	}
	for i := 0; i < 6; i++ {
		c, err := p.TCP("example.com:443")
		require.NoError(t, err)
		require.NoError(t, c.Close())
	}

	// Identify which conn still has the open stream (count == 1) vs the 3 idle ones (count == 3).
	oneCount := 0
	threeCount := 0
	for _, fc := range conns {
		switch fc.tcpCount.Load() {
		case 1:
			oneCount++
		case 3:
			threeCount++
		}
	}
	assert.Equal(t, 1, oneCount)
	assert.Equal(t, 3, threeCount)
	require.NoError(t, opened[0].Close())
}

func TestPoolLeastActiveConcurrentBurst(t *testing.T) {
	defer goleak.VerifyNone(t)

	var nextID atomic.Int32
	var mu sync.Mutex
	conns := make([]*fakePoolConn, 0, 4)

	p, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
		Connections: 4,
		Strategy:    LoadBalanceLeastActive,
	}, func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error) {
		fc := newFakePoolConn(int(nextID.Add(1)))
		fc.tcpFn = func(addr string) (net.Conn, error) {
			time.Sleep(15 * time.Millisecond)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		mu.Lock()
		conns = append(conns, fc)
		mu.Unlock()
		return fc, &HandshakeInfo{}, nil
	}, 10*time.Millisecond, 50*time.Millisecond)
	require.NoError(t, err)
	defer p.Close()

	// Concurrent burst of 8 dials: pending counter must spread them 2 per slot.
	var wg sync.WaitGroup
	wg.Add(8)
	for i := 0; i < 8; i++ {
		go func() {
			defer wg.Done()
			c, err := p.TCP("example.com:443")
			if err == nil {
				_ = c.Close()
			}
		}()
	}
	wg.Wait()

	for _, fc := range conns {
		assert.Equal(t, int64(2), fc.tcpCount.Load())
	}
}

func TestPoolRoundRobinAndDownSlot(t *testing.T) {
	defer goleak.VerifyNone(t)

	var nextID atomic.Int32
	var mu sync.Mutex
	conns := make([]*fakePoolConn, 0, 3)

	p, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
		Connections: 3,
		Strategy:    LoadBalanceRoundRobin,
	}, func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error) {
		fc := newFakePoolConn(int(nextID.Add(1)))
		mu.Lock()
		conns = append(conns, fc)
		mu.Unlock()
		return fc, &HandshakeInfo{UDPEnabled: true}, nil
	}, 500*time.Millisecond, time.Second)
	require.NoError(t, err)
	defer p.Close()

	for i := 0; i < 6; i++ {
		c, err := p.TCP("example.com:443")
		require.NoError(t, err)
		require.NoError(t, c.Close())
	}
	for _, fc := range conns {
		assert.Equal(t, int64(2), fc.tcpCount.Load())
	}

	// Kill one slot and verify RR distributes evenly across the remaining 2 slots.
	_ = conns[0].Close()
	require.Eventually(t, func() bool {
		return conns[0].closed.Load()
	}, time.Second, 5*time.Millisecond)

	for i := 0; i < 4; i++ {
		u, err := p.UDP()
		require.NoError(t, err)
		require.NoError(t, u.Close())
	}
	assert.Equal(t, int64(2), conns[1].udpCount.Load())
	assert.Equal(t, int64(2), conns[2].udpCount.Load())
}

func TestPoolFailoverErrors(t *testing.T) {
	defer goleak.VerifyNone(t)

	var nextID atomic.Int32
	var mu sync.Mutex
	conns := make([]*fakePoolConn, 0, 3)

	p, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
		Connections: 3,
		Strategy:    LoadBalanceRoundRobin,
	}, func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error) {
		id := int(nextID.Add(1))
		fc := newFakePoolConn(id)
		switch id {
		case 1:
			fc.tcpFn = func(addr string) (net.Conn, error) {
				return nil, coreErrs.ClosedError{Err: errors.New("broken")}
			}
		case 2:
			fc.tcpFn = func(addr string) (net.Conn, error) {
				return nil, quic.StreamLimitReachedError{}
			}
		}
		mu.Lock()
		conns = append(conns, fc)
		mu.Unlock()
		return fc, &HandshakeInfo{}, nil
	}, 500*time.Millisecond, time.Second)
	require.NoError(t, err)
	defer p.Close()

	// Should transparently fail over from ClosedError and StreamLimitReachedError to slot 3.
	c, err := p.TCP("example.com:443")
	require.NoError(t, err)
	require.NoError(t, c.Close())

	// DialError must NOT retry across other slots.
	for _, fc := range conns {
		fc.tcpCount.Store(0)
		fc.tcpFn = func(addr string) (net.Conn, error) {
			return nil, coreErrs.DialError{Message: "connection refused"}
		}
	}
	_, err = p.TCP("example.com:443")
	require.ErrorAs(t, err, &coreErrs.DialError{})
	var totalCalls int64
	for _, fc := range conns {
		totalCalls += fc.tcpCount.Load()
	}
	assert.Equal(t, int64(1), totalCalls)
}

func TestPoolStartupPartialFailureAndAuthFailure(t *testing.T) {
	defer goleak.VerifyNone(t)

	// AuthError must abort startup immediately and close already-opened connections.
	var opened []*fakePoolConn
	var openedMu sync.Mutex
	_, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
		Connections: 3,
	}, func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error) {
		openedMu.Lock()
		id := len(opened) + 1
		if id == 2 {
			openedMu.Unlock()
			return nil, nil, coreErrs.AuthError{StatusCode: 404}
		}
		fc := newFakePoolConn(id)
		opened = append(opened, fc)
		openedMu.Unlock()
		return fc, &HandshakeInfo{}, nil
	}, 10*time.Millisecond, 50*time.Millisecond)
	require.ErrorAs(t, err, &coreErrs.AuthError{})
	for _, fc := range opened {
		assert.True(t, fc.closed.Load())
	}

	// Partial transient failure: pool starts and recovers the failed slot in background.
	var attempt atomic.Int32
	var connectedSlots atomic.Int32
	p, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
		Connections: 3,
		ConnectedFunc: func(Client, *HandshakeInfo, PoolEvent) {
			connectedSlots.Add(1)
		},
	}, func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error) {
		n := attempt.Add(1)
		if n == 2 {
			return nil, nil, coreErrs.ConnectError{Err: errors.New("temporary timeout")}
		}
		return newFakePoolConn(int(n)), &HandshakeInfo{}, nil
	}, 15*time.Millisecond, 50*time.Millisecond)
	require.NoError(t, err)
	defer p.Close()

	require.Eventually(t, func() bool {
		return connectedSlots.Load() == 3
	}, 2*time.Second, 10*time.Millisecond)
}

func TestPoolLazyModeAndProactiveDisconnect(t *testing.T) {
	defer goleak.VerifyNone(t)

	var dialCount atomic.Int32
	var mu sync.Mutex
	conns := make([]*fakePoolConn, 0, 3)

	p, err := newReconnectablePool(dummyPoolConfigFunc, PoolOptions{
		Connections: 3,
		Strategy:    LoadBalanceRoundRobin,
		Lazy:        true,
	}, func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error) {
		id := int(dialCount.Add(1))
		fc := newFakePoolConn(id)
		mu.Lock()
		conns = append(conns, fc)
		mu.Unlock()
		return fc, &HandshakeInfo{}, nil
	}, 10*time.Millisecond, 50*time.Millisecond)
	require.NoError(t, err)
	defer p.Close()

	assert.Equal(t, int32(0), dialCount.Load())

	for i := 0; i < 3; i++ {
		c, err := p.TCP("example.com:443")
		require.NoError(t, err)
		require.NoError(t, c.Close())
	}
	assert.Equal(t, int32(3), dialCount.Load())

	// Simulate proactive disconnect on slot 0; in lazy mode it must not auto-reconnect in background.
	conns[0].cancel()
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, int32(3), dialCount.Load())
}
