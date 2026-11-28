package freeze

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	ErrFreezeTimeout = errors.New("connection frozen timeout: proxy did not recover (fail-closed)")
	ErrHoldQueueFull = errors.New("freeze hold queue full (fail-closed)")
)

type State string

const (
	StateConnected    State = "CONNECTED"
	StateReconnecting State = "RECONNECTING"
	StateFrozenHold   State = "FROZEN_HOLD"
	StateFailed       State = "FAILED_BLOCKED"
)

type StatusSnapshot struct {
	OutboundID        string `json:"outbound_id"`
	State             State  `json:"state"`
	HeldCount         int    `json:"held_count"`
	ReconnectAttempts int    `json:"reconnect_attempts"`
	LastError         string `json:"last_error,omitempty"`
}

type ProbeFunc func(ctx context.Context) error

type Options struct {
	OutboundID  string
	HoldTimeout time.Duration
	MaxHeld     int
	Probe       ProbeFunc
	OnState     func(StatusSnapshot)
}

type waiter struct {
	ch chan error
}

// Engine wraps an N.Dialer with a Fail-Closed Freeze FSM and Hold Queue.
type Engine struct {
	inner N.Dialer
	opts  Options

	mu        sync.Mutex
	state     State
	attempts  int
	lastErr   string
	waiters   []*waiter
	probing   bool
	closed    bool
	closeCh   chan struct{}
}

func NewEngine(inner N.Dialer, opts Options) *Engine {
	if opts.HoldTimeout <= 0 {
		opts.HoldTimeout = 25 * time.Second
	}
	if opts.MaxHeld <= 0 {
		opts.MaxHeld = 256
	}
	return &Engine{
		inner:   inner,
		opts:    opts,
		state:   StateConnected,
		closeCh: make(chan struct{}),
	}
}

func (e *Engine) Snapshot() StatusSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	return StatusSnapshot{
		OutboundID:        e.opts.OutboundID,
		State:             e.state,
		HeldCount:         len(e.waiters),
		ReconnectAttempts: e.attempts,
		LastError:         e.lastErr,
	}
}

func (e *Engine) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	close(e.closeCh)
	e.rejectAllLocked(errors.New("freeze engine closed"))
	e.mu.Unlock()
}

// DialContext routes through the inner dialer, freezing new attempts in the Hold Queue if upstream blinks.
func (e *Engine) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := e.waitIfFrozen(ctx); err != nil {
		return nil, err
	}
	conn, err := e.inner.DialContext(ctx, network, destination)
	if err == nil {
		return conn, nil
	}
	// If context was canceled by caller, don't freeze.
	if ctx.Err() != nil {
		return nil, err
	}
	// Upstream failed: trigger freeze + hold queue, then retry once recovered.
	e.TriggerDrop(err)
	if waitErr := e.waitIfFrozen(ctx); waitErr != nil {
		return nil, waitErr
	}
	return e.inner.DialContext(ctx, network, destination)
}

func (e *Engine) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := e.waitIfFrozen(ctx); err != nil {
		return nil, err
	}
	pc, err := e.inner.ListenPacket(ctx, destination)
	if err == nil {
		return pc, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}
	e.TriggerDrop(err)
	if waitErr := e.waitIfFrozen(ctx); waitErr != nil {
		return nil, waitErr
	}
	return e.inner.ListenPacket(ctx, destination)
}

// TriggerDrop transitions the engine into FROZEN_HOLD and ensures a background recovery loop runs.
func (e *Engine) TriggerDrop(cause error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	if cause != nil {
		e.lastErr = cause.Error()
	}
	if e.state == StateConnected {
		e.state = StateFrozenHold
		e.attempts = 0
	}
	startLoop := !e.probing
	if startLoop {
		e.probing = true
	}
	snap := e.snapshotLocked()
	e.mu.Unlock()

	e.notify(snap)
	if startLoop {
		go e.probeLoop()
	}
}

// MarkRecovered manually marks the upstream healthy and unblocks all frozen connections.
func (e *Engine) MarkRecovered() {
	e.mu.Lock()
	e.state = StateConnected
	e.attempts = 0
	e.lastErr = ""
	e.probing = false
	for _, w := range e.waiters {
		select {
		case w.ch <- nil:
		default:
		}
	}
	e.waiters = nil
	snap := e.snapshotLocked()
	e.mu.Unlock()
	e.notify(snap)
}

func (e *Engine) waitIfFrozen(ctx context.Context) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return errors.New("freeze engine closed")
	}
	if e.state == StateConnected {
		e.mu.Unlock()
		return nil
	}
	if len(e.waiters) >= e.opts.MaxHeld {
		e.mu.Unlock()
		return ErrHoldQueueFull
	}
	w := &waiter{ch: make(chan error, 1)}
	e.waiters = append(e.waiters, w)
	snap := e.snapshotLocked()
	e.mu.Unlock()

	e.notify(snap)

	timer := time.NewTimer(e.opts.HoldTimeout)
	defer timer.Stop()

	select {
	case err := <-w.ch:
		return err
	case <-timer.C:
		e.removeWaiter(w)
		return fmt.Errorf("%w (%s)", ErrFreezeTimeout, e.opts.HoldTimeout)
	case <-ctx.Done():
		e.removeWaiter(w)
		return ctx.Err()
	case <-e.closeCh:
		return errors.New("freeze engine closed")
	}
}

func (e *Engine) removeWaiter(target *waiter) {
	e.mu.Lock()
	for i, w := range e.waiters {
		if w == target {
			e.waiters = append(e.waiters[:i], e.waiters[i+1:]...)
			break
		}
	}
	snap := e.snapshotLocked()
	e.mu.Unlock()
	e.notify(snap)
}

func (e *Engine) probeLoop() {
	backoffs := []time.Duration{
		500 * time.Millisecond,
		1 * time.Second,
		2 * time.Second,
		5 * time.Second,
	}
	idx := 0
	for {
		e.mu.Lock()
		if e.closed {
			e.probing = false
			e.mu.Unlock()
			return
		}
		e.state = StateReconnecting
		e.attempts++
		snap := e.snapshotLocked()
		e.mu.Unlock()
		e.notify(snap)

		if e.opts.Probe != nil {
			probeCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			err := e.opts.Probe(probeCtx)
			cancel()
			if err == nil {
				e.MarkRecovered()
				return
			}
			e.mu.Lock()
			e.lastErr = err.Error()
			e.state = StateFrozenHold
			e.mu.Unlock()
		}

		delay := backoffs[idx]
		if idx+1 < len(backoffs) {
			idx++
		}
		select {
		case <-time.After(delay):
		case <-e.closeCh:
			return
		}
	}
}

func (e *Engine) rejectAllLocked(err error) {
	for _, w := range e.waiters {
		select {
		case w.ch <- err:
		default:
		}
	}
	e.waiters = nil
}

func (e *Engine) snapshotLocked() StatusSnapshot {
	return StatusSnapshot{
		OutboundID:        e.opts.OutboundID,
		State:             e.state,
		HeldCount:         len(e.waiters),
		ReconnectAttempts: e.attempts,
		LastError:         e.lastErr,
	}
}

func (e *Engine) notify(s StatusSnapshot) {
	if e.opts.OnState != nil {
		e.opts.OnState(s)
	}
}
