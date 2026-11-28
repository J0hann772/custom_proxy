package freeze

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type mockDialer struct {
	up atomic.Bool
}

func (m *mockDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !m.up.Load() {
		return nil, errors.New("upstream unreachable")
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (m *mockDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

func TestFreezeHoldAndRecover(t *testing.T) {
	d := &mockDialer{}
	d.up.Store(false)

	eng := NewEngine(d, Options{
		OutboundID:  "test-proxy",
		HoldTimeout: 2 * time.Second,
		MaxHeld:     10,
		Probe: func(ctx context.Context) error {
			if d.up.Load() {
				return nil
			}
			return errors.New("still down")
		},
	})
	defer eng.Close()

	// Recover upstream after 350ms
	go func() {
		time.Sleep(350 * time.Millisecond)
		d.up.Store(true)
	}()

	start := time.Now()
	conn, err := eng.DialContext(context.Background(), "tcp", M.ParseSocksaddr("claude.ai:443"))
	if err != nil {
		t.Fatalf("expected connection to unfreeze and succeed, got error: %v", err)
	}
	_ = conn.Close()
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Fatalf("expected connection to be held while upstream was down, elapsed=%v", elapsed)
	}
}

func TestFreezeFailClosedTimeout(t *testing.T) {
	d := &mockDialer{}
	d.up.Store(false)

	eng := NewEngine(d, Options{
		OutboundID:  "test-proxy",
		HoldTimeout: 250 * time.Millisecond,
		MaxHeld:     10,
		Probe: func(ctx context.Context) error {
			return errors.New("down")
		},
	})
	defer eng.Close()

	_, err := eng.DialContext(context.Background(), "tcp", M.ParseSocksaddr("chatgpt.com:443"))
	if !errors.Is(err, ErrFreezeTimeout) {
		t.Fatalf("expected ErrFreezeTimeout (fail-closed), got: %v", err)
	}
}

func TestFreezeQueueLimit(t *testing.T) {
	d := &mockDialer{}
	d.up.Store(false)

	eng := NewEngine(d, Options{
		OutboundID:  "test-proxy",
		HoldTimeout: 2 * time.Second,
		MaxHeld:     1,
	})
	defer eng.Close()
	eng.TriggerDrop(errors.New("drop"))

	// Hold 1st request
	go func() {
		_, _ = eng.DialContext(context.Background(), "tcp", M.ParseSocksaddr("a.com:443"))
	}()
	time.Sleep(50 * time.Millisecond)

	// 2nd request should fail-closed immediately with ErrHoldQueueFull
	_, err := eng.DialContext(context.Background(), "tcp", M.ParseSocksaddr("b.com:443"))
	if !errors.Is(err, ErrHoldQueueFull) {
		t.Fatalf("expected ErrHoldQueueFull, got: %v", err)
	}
}
