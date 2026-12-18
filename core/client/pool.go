package client

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

const (
	MinPoolConnections = 1
	MaxPoolConnections = 32

	defaultPoolInitialBackoff = 1 * time.Second
	defaultPoolMaxBackoff     = 30 * time.Second
	maxPoolDialFailures       = 3
)

// LoadBalanceStrategy defines how new TCP streams and UDP sessions are
// distributed across active connections in the pool.
type LoadBalanceStrategy string

const (
	LoadBalanceLeastActive LoadBalanceStrategy = "least-active"
	LoadBalanceRoundRobin  LoadBalanceStrategy = "round-robin"
)

// PoolEvent describes a connection lifecycle event for a single pool slot.
type PoolEvent struct {
	Slot      int
	Total     int
	Count     int
	LocalAddr net.Addr
}

// PoolOptions configures a multi-connection reconnectable client pool.
type PoolOptions struct {
	Connections   int
	Strategy      LoadBalanceStrategy
	Lazy          bool
	ConnectedFunc func(Client, *HandshakeInfo, PoolEvent)
	ErrorFunc     func(slot int, total int, err error)
}

type poolClientConn interface {
	localAddr() net.Addr
	done() <-chan struct{}
}

type poolDialFunc func(ctx context.Context, cfg *Config) (Client, *HandshakeInfo, error)

// NewReconnectablePool creates a Client backed by a pool of 1..32 independent
// QUIC connections with load balancing, failover, and per-connection reconnect.
func NewReconnectablePool(configFunc func() (*Config, error), opts PoolOptions) (Client, error) {
	return newReconnectablePool(
		configFunc,
		opts,
		newClientWithContext,
		defaultPoolInitialBackoff,
		defaultPoolMaxBackoff,
	)
}

func newReconnectablePool(
	configFunc func() (*Config, error),
	opts PoolOptions,
	dialFn poolDialFunc,
	initialBackoff time.Duration,
	maxBackoff time.Duration,
) (Client, error) {
	if configFunc == nil {
		return nil, coreErrs.ConfigError{Field: "configFunc", Reason: "must be set"}
	}
	if opts.Connections < MinPoolConnections || opts.Connections > MaxPoolConnections {
		return nil, coreErrs.ConfigError{
			Field:  "Connections",
			Reason: fmt.Sprintf("must be between %d and %d", MinPoolConnections, MaxPoolConnections),
		}
	}
	switch opts.Strategy {
	case "":
		opts.Strategy = LoadBalanceLeastActive
	case LoadBalanceLeastActive, LoadBalanceRoundRobin:
	default:
		return nil, coreErrs.ConfigError{
			Field:  "Strategy",
			Reason: fmt.Sprintf("unsupported load balance strategy %q", opts.Strategy),
		}
	}
	if dialFn == nil {
		dialFn = newClientWithContext
	}
	if initialBackoff <= 0 {
		initialBackoff = defaultPoolInitialBackoff
	}
	if maxBackoff < initialBackoff {
		maxBackoff = initialBackoff
	}

	ctx, cancel := context.WithCancel(context.Background())
	p := &poolClient{
		configFunc:     configFunc,
		opts:           opts,
		dialFn:         dialFn,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		ctx:            ctx,
		cancel:         cancel,
		slots:          make([]*poolSlot, opts.Connections),
	}
	for i := range p.slots {
		p.slots[i] = &poolSlot{index: i}
	}

	if !opts.Lazy {
		if err := p.connectAllInitial(); err != nil {
			_ = p.Close()
			return nil, err
		}
	}
	return p, nil
}

type poolClient struct {
	configFunc     func() (*Config, error)
	opts           PoolOptions
	dialFn         poolDialFunc
	initialBackoff time.Duration
	maxBackoff     time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed atomic.Bool

	pickMu   sync.Mutex
	rrCursor int
	slots    []*poolSlot
}

type slotConn struct {
	client Client
	active atomic.Int64
}

type poolSlot struct {
	index int

	mu           sync.Mutex
	current      *slotConn
	connectCount int
	reconnecting bool
	closed       bool

	// Atomic mirrors read by pickSlot without acquiring mu.
	connected         atomic.Bool
	activePtr         atomic.Pointer[slotConn]
	pending           atomic.Int64
	everTried         atomic.Bool
	nextRetryUnixNano atomic.Int64
}

func (s *poolSlot) load() int64 {
	l := s.pending.Load()
	if sc := s.activePtr.Load(); sc != nil {
		l += sc.active.Load()
	}
	return l
}

func (p *poolClient) connectAllInitial() error {
	n := len(p.slots)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i, s := range p.slots {
		go func(idx int, slot *poolSlot) {
			defer wg.Done()
			errs[idx] = slot.connectInitial(p)
		}(i, s)
	}
	wg.Wait()

	var firstErr error
	successes := 0
	for _, err := range errs {
		if err == nil {
			successes++
			continue
		}
		if firstErr == nil {
			firstErr = err
		}
		if isFatalPoolError(err) {
			return err
		}
	}
	if successes == 0 {
		return firstErr
	}
	for i, err := range errs {
		if err != nil {
			p.notifyError(i+1, err)
			p.slots[i].scheduleReconnect(p)
		}
	}
	return nil
}

func (s *poolSlot) connectInitial(p *poolClient) error {
	s.everTried.Store(true)
	cfg, err := p.configFunc()
	if err != nil {
		s.nextRetryUnixNano.Store(time.Now().Add(p.initialBackoff).UnixNano())
		return err
	}
	c, info, err := p.dialFn(p.ctx, cfg)
	if err != nil {
		s.nextRetryUnixNano.Store(time.Now().Add(p.initialBackoff).UnixNano())
		return err
	}

	s.mu.Lock()
	if s.closed || p.closed.Load() {
		s.mu.Unlock()
		_ = c.Close()
		return coreErrs.ClosedError{}
	}
	sc := &slotConn{client: c}
	s.current = sc
	s.activePtr.Store(sc)
	s.connected.Store(true)
	s.nextRetryUnixNano.Store(0)
	s.connectCount++
	count := s.connectCount
	s.startWatcherLocked(p, sc)
	s.mu.Unlock()

	p.notifyConnected(s.index+1, info, count, localAddrOf(c))
	return nil
}

func (s *poolSlot) ensureConnected(p *poolClient) (*slotConn, error) {
	s.mu.Lock()
	if s.closed || p.closed.Load() {
		s.mu.Unlock()
		return nil, coreErrs.ClosedError{}
	}
	if s.current != nil {
		sc := s.current
		s.mu.Unlock()
		return sc, nil
	}

	s.everTried.Store(true)
	cfg, err := p.configFunc()
	if err != nil {
		s.nextRetryUnixNano.Store(time.Now().Add(p.initialBackoff).UnixNano())
		s.mu.Unlock()
		return nil, err
	}
	c, info, err := p.dialFn(p.ctx, cfg)
	if err != nil {
		s.nextRetryUnixNano.Store(time.Now().Add(p.initialBackoff).UnixNano())
		s.mu.Unlock()
		if !p.closed.Load() {
			p.notifyError(s.index+1, err)
		}
		return nil, err
	}
	if s.closed || p.closed.Load() {
		s.mu.Unlock()
		_ = c.Close()
		return nil, coreErrs.ClosedError{}
	}
	sc := &slotConn{client: c}
	s.current = sc
	s.activePtr.Store(sc)
	s.connected.Store(true)
	s.nextRetryUnixNano.Store(0)
	s.connectCount++
	count := s.connectCount
	s.startWatcherLocked(p, sc)
	s.mu.Unlock()

	p.notifyConnected(s.index+1, info, count, localAddrOf(c))
	return sc, nil
}

func (s *poolSlot) startWatcherLocked(p *poolClient, sc *slotConn) {
	pc, ok := sc.client.(poolClientConn)
	if !ok {
		return
	}
	doneCh := pc.done()
	if doneCh == nil {
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		select {
		case <-doneCh:
			s.invalidate(p, sc, !p.opts.Lazy)
		case <-p.ctx.Done():
		}
	}()
}

func (s *poolSlot) invalidate(p *poolClient, sc *slotConn, schedule bool) {
	var toClose Client
	s.mu.Lock()
	if s.current != nil && (sc == nil || s.current == sc) {
		toClose = s.current.client
		s.current = nil
		s.connected.Store(false)
		s.activePtr.Store(nil)
	}
	s.mu.Unlock()

	if toClose != nil {
		_ = toClose.Close()
	}
	if schedule && !p.opts.Lazy && !p.closed.Load() {
		s.scheduleReconnect(p)
	}
}

func (s *poolSlot) scheduleReconnect(p *poolClient) {
	s.mu.Lock()
	if s.closed || p.closed.Load() || s.reconnecting || s.current != nil {
		s.mu.Unlock()
		return
	}
	s.reconnecting = true
	p.wg.Add(1)
	s.mu.Unlock()

	go s.reconnectLoop(p)
}

func (s *poolSlot) reconnectLoop(p *poolClient) {
	defer p.wg.Done()
	defer func() {
		s.mu.Lock()
		s.reconnecting = false
		s.mu.Unlock()
	}()

	backoff := p.initialBackoff
	for {
		delay := jitterDuration(backoff)
		s.nextRetryUnixNano.Store(time.Now().Add(delay).UnixNano())
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-p.ctx.Done():
			timer.Stop()
			return
		}

		s.mu.Lock()
		if s.closed || p.closed.Load() || s.current != nil {
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()

		s.everTried.Store(true)
		cfg, err := p.configFunc()
		if err == nil {
			var c Client
			var info *HandshakeInfo
			c, info, err = p.dialFn(p.ctx, cfg)
			if err == nil {
				s.mu.Lock()
				if s.closed || p.closed.Load() || s.current != nil {
					s.mu.Unlock()
					_ = c.Close()
					return
				}
				sc := &slotConn{client: c}
				s.current = sc
				s.activePtr.Store(sc)
				s.connected.Store(true)
				s.nextRetryUnixNano.Store(0)
				s.connectCount++
				count := s.connectCount
				s.startWatcherLocked(p, sc)
				s.mu.Unlock()

				p.notifyConnected(s.index+1, info, count, localAddrOf(c))
				return
			}
		}

		if p.closed.Load() {
			return
		}
		p.notifyError(s.index+1, err)
		if isFatalPoolError(err) {
			return
		}
		backoff *= 2
		if backoff > p.maxBackoff {
			backoff = p.maxBackoff
		}
	}
}

func (p *poolClient) pickSlot(exclude uint32) (*poolSlot, bool) {
	p.pickMu.Lock()
	defer p.pickMu.Unlock()

	if p.closed.Load() {
		return nil, false
	}

	n := len(p.slots)
	now := time.Now().UnixNano()
	var chosen *poolSlot
	var bestLoad int64

	// Primary tier: healthy connected slots (or undialed/past-backoff slots in lazy mode).
	for offset := 0; offset < n; offset++ {
		idx := (p.rrCursor + offset) % n
		if exclude&(1<<uint(idx)) != 0 {
			continue
		}
		s := p.slots[idx]
		eligible := s.connected.Load()
		if !eligible && p.opts.Lazy {
			eligible = !s.everTried.Load() || now >= s.nextRetryUnixNano.Load()
		}
		if !eligible {
			continue
		}
		if p.opts.Strategy == LoadBalanceRoundRobin {
			chosen = s
			break
		}
		l := s.load()
		if chosen == nil || l < bestLoad {
			chosen = s
			bestLoad = l
		}
	}

	// Fallback tier: all primary slots are down or in backoff; pick a non-excluded slot to dial.
	if chosen == nil {
		for offset := 0; offset < n; offset++ {
			idx := (p.rrCursor + offset) % n
			if exclude&(1<<uint(idx)) != 0 {
				continue
			}
			s := p.slots[idx]
			if p.opts.Strategy == LoadBalanceRoundRobin {
				chosen = s
				break
			}
			l := s.load()
			if chosen == nil || l < bestLoad {
				chosen = s
				bestLoad = l
			}
		}
	}

	if chosen == nil {
		return nil, false
	}

	p.rrCursor = (chosen.index + 1) % n
	chosen.pending.Add(1)
	return chosen, true
}

func (p *poolClient) TCP(addr string) (net.Conn, error) {
	if p.closed.Load() {
		return nil, coreErrs.ClosedError{}
	}

	var exclude uint32
	dialFailures := 0
	maxDialFailures := min(len(p.slots), maxPoolDialFailures)
	var lastErr error

	for attempt := 0; attempt < len(p.slots); attempt++ {
		slot, ok := p.pickSlot(exclude)
		if !ok {
			break
		}
		sc, err := slot.ensureConnected(p)
		if err != nil {
			slot.pending.Add(-1)
			lastErr = err
			if p.closed.Load() {
				return nil, coreErrs.ClosedError{}
			}
			if isFatalPoolError(err) {
				return nil, err
			}
			exclude |= 1 << uint(slot.index)
			dialFailures++
			if dialFailures >= maxDialFailures {
				break
			}
			continue
		}

		conn, err := sc.client.TCP(addr)
		if err != nil {
			slot.pending.Add(-1)
			lastErr = err
			var closedErr coreErrs.ClosedError
			if errors.As(err, &closedErr) {
				slot.invalidate(p, sc, !p.opts.Lazy)
				exclude |= 1 << uint(slot.index)
				continue
			}
			if errors.Is(err, quic.StreamLimitReachedError{}) {
				exclude |= 1 << uint(slot.index)
				continue
			}
			return nil, err
		}

		sc.active.Add(1)
		slot.pending.Add(-1)
		return &trackedTCPConn{Conn: conn, sc: sc}, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, coreErrs.ClosedError{}
}

func (p *poolClient) UDP() (HyUDPConn, error) {
	if p.closed.Load() {
		return nil, coreErrs.ClosedError{}
	}

	var exclude uint32
	dialFailures := 0
	maxDialFailures := min(len(p.slots), maxPoolDialFailures)
	var lastErr error

	for attempt := 0; attempt < len(p.slots); attempt++ {
		slot, ok := p.pickSlot(exclude)
		if !ok {
			break
		}
		sc, err := slot.ensureConnected(p)
		if err != nil {
			slot.pending.Add(-1)
			lastErr = err
			if p.closed.Load() {
				return nil, coreErrs.ClosedError{}
			}
			if isFatalPoolError(err) {
				return nil, err
			}
			exclude |= 1 << uint(slot.index)
			dialFailures++
			if dialFailures >= maxDialFailures {
				break
			}
			continue
		}

		uConn, err := sc.client.UDP()
		if err != nil {
			slot.pending.Add(-1)
			lastErr = err
			var closedErr coreErrs.ClosedError
			if errors.As(err, &closedErr) {
				slot.invalidate(p, sc, !p.opts.Lazy)
				exclude |= 1 << uint(slot.index)
				continue
			}
			if errors.Is(err, quic.StreamLimitReachedError{}) {
				exclude |= 1 << uint(slot.index)
				continue
			}
			return nil, err
		}

		sc.active.Add(1)
		slot.pending.Add(-1)
		return &trackedUDPConn{HyUDPConn: uConn, sc: sc}, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, coreErrs.ClosedError{}
}

func (p *poolClient) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	// Cancel context before locking slots so any in-flight handshakes,
	// watchers, and backoff timers unblock immediately.
	p.cancel()

	for _, s := range p.slots {
		var toClose Client
		s.mu.Lock()
		s.closed = true
		if s.current != nil {
			toClose = s.current.client
			s.current = nil
			s.connected.Store(false)
			s.activePtr.Store(nil)
		}
		s.mu.Unlock()
		if toClose != nil {
			_ = toClose.Close()
		}
	}

	p.wg.Wait()
	return nil
}

func (p *poolClient) notifyConnected(slot int, info *HandshakeInfo, count int, localAddr net.Addr) {
	if p.opts.ConnectedFunc != nil && !p.closed.Load() {
		p.opts.ConnectedFunc(p, info, PoolEvent{
			Slot:      slot,
			Total:     len(p.slots),
			Count:     count,
			LocalAddr: localAddr,
		})
	}
}

func (p *poolClient) notifyError(slot int, err error) {
	if p.opts.ErrorFunc != nil && !p.closed.Load() {
		p.opts.ErrorFunc(slot, len(p.slots), err)
	}
}

func isFatalPoolError(err error) bool {
	var cfgErr coreErrs.ConfigError
	if errors.As(err, &cfgErr) {
		return true
	}
	var authErr coreErrs.AuthError
	return errors.As(err, &authErr)
}

func localAddrOf(c Client) net.Addr {
	if pc, ok := c.(poolClientConn); ok {
		return pc.localAddr()
	}
	return nil
}

func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	// ±20% jitter
	fifth := d / 5
	if fifth <= 0 {
		return d
	}
	delta := rand.Int63n(int64(fifth)*2+1) - int64(fifth)
	return d + time.Duration(delta)
}

type trackedTCPConn struct {
	net.Conn
	sc   *slotConn
	once sync.Once
}

func (c *trackedTCPConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.sc.active.Add(-1)
	})
	return err
}

type trackedUDPConn struct {
	HyUDPConn
	sc   *slotConn
	once sync.Once
}

func (c *trackedUDPConn) Close() error {
	err := c.HyUDPConn.Close()
	c.once.Do(func() {
		c.sc.active.Add(-1)
	})
	return err
}
