package core

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
)

type ConnectionEvent struct {
	ID            string    `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	ProcessName   string    `json:"process_name"`
	ProcessPath   string    `json:"process_path"`
	Destination   string    `json:"destination"`
	Network       string    `json:"network"`
	Protocol      string    `json:"protocol,omitempty"`
	Rule          string    `json:"rule"`
	Outbound      string    `json:"outbound"`
	Status        string    `json:"status"` // ACTIVE | FROZEN | BLOCKED | DIRECT | CLOSED
	UploadBytes   int64     `json:"upload_bytes"`
	DownloadBytes int64     `json:"download_bytes"`
}

type ConnectionTracker struct {
	mu      sync.RWMutex
	seq     atomic.Uint64
	maxSize int
	events  []*ConnectionEvent
	subs    map[chan ConnectionEvent]struct{}
}

func NewConnectionTracker(maxSize int) *ConnectionTracker {
	if maxSize <= 0 {
		maxSize = 500
	}
	return &ConnectionTracker{
		maxSize: maxSize,
		subs:    make(map[chan ConnectionEvent]struct{}),
	}
}

func (t *ConnectionTracker) Snapshot(limit int) []ConnectionEvent {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if limit <= 0 || limit > len(t.events) {
		limit = len(t.events)
	}
	start := len(t.events) - limit
	out := make([]ConnectionEvent, 0, limit)
	included := make(map[string]struct{}, limit)
	for i := len(t.events) - 1; i >= start; i-- {
		ev := *t.events[i]
		out = append(out, ev)
		included[ev.ID] = struct{}{}
	}
	// Ensure long-lived ACTIVE/FROZEN connections aren't pushed out by short-lived CLOSED churn.
	for i := start - 1; i >= 0; i-- {
		ev := *t.events[i]
		if ev.Status == "ACTIVE" || ev.Status == "FROZEN" {
			if _, ok := included[ev.ID]; !ok {
				out = append(out, ev)
			}
		}
	}
	return out
}

func (t *ConnectionTracker) Subscribe() (<-chan ConnectionEvent, func()) {
	ch := make(chan ConnectionEvent, 64)
	t.mu.Lock()
	t.subs[ch] = struct{}{}
	t.mu.Unlock()
	return ch, func() {
		t.mu.Lock()
		delete(t.subs, ch)
		close(ch)
		t.mu.Unlock()
	}
}

func (t *ConnectionTracker) record(ev *ConnectionEvent) {
	t.mu.Lock()
	if len(t.events) >= t.maxSize {
		t.events = append(t.events[1:], ev)
	} else {
		t.events = append(t.events, ev)
	}
	snap := *ev
	for ch := range t.subs {
		select {
		case ch <- snap:
		default:
		}
	}
	t.mu.Unlock()
}

func (t *ConnectionTracker) emitUpdate(ev *ConnectionEvent) {
	t.mu.RLock()
	snap := *ev
	for ch := range t.subs {
		select {
		case ch <- snap:
		default:
		}
	}
	t.mu.RUnlock()
}

func (t *ConnectionTracker) buildEvent(metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) *ConnectionEvent {
	id := fmt.Sprintf("conn-%d", t.seq.Add(1))
	procPath := ""
	procName := ""
	if metadata.ProcessInfo != nil {
		procPath = metadata.ProcessInfo.ProcessPath
		if procPath != "" {
			procName = filepath.Base(procPath)
		}
	}
	dest := metadata.Destination.String()
	if metadata.Domain != "" {
		dest = fmt.Sprintf("%s:%d", metadata.Domain, metadata.Destination.Port)
	}
	outTag := "direct"
	if matchOutbound != nil {
		outTag = matchOutbound.Tag()
	}
	ruleName := "Default"
	if matchedRule != nil {
		ruleName = matchedRule.Type()
		if metadata.RouteRule != "" {
			ruleName = metadata.RouteRule
		}
	}
	status := "ACTIVE"
	if outTag == "direct" {
		status = "DIRECT"
	} else if outTag == "block" {
		status = "BLOCKED"
	}
	return &ConnectionEvent{
		ID:          id,
		Timestamp:   time.Now(),
		ProcessName: procName,
		ProcessPath: procPath,
		Destination: dest,
		Network:     metadata.Network,
		Protocol:    metadata.Protocol,
		Rule:        ruleName,
		Outbound:    outTag,
		Status:      status,
	}
}

func (t *ConnectionTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	ev := t.buildEvent(metadata, matchedRule, matchOutbound)
	t.record(ev)
	return &trackedConn{Conn: conn, tracker: t, ev: ev}
}

func (t *ConnectionTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	ev := t.buildEvent(metadata, matchedRule, matchOutbound)
	t.record(ev)
	return &trackedPacketConn{PacketConn: conn, tracker: t, ev: ev}
}

func (t *ConnectionTracker) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	ev := t.buildEvent(metadata, matchedRule, matchOutbound)
	t.record(ev)
	return &trackedFlow{tracker: t, ev: ev}
}

type trackedConn struct {
	net.Conn
	tracker *ConnectionTracker
	ev      *ConnectionEvent
	closed  atomic.Bool
}

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		atomic.AddInt64(&c.ev.DownloadBytes, int64(n))
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		atomic.AddInt64(&c.ev.UploadBytes, int64(n))
	}
	return n, err
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.tracker.mu.Lock()
		if c.ev.Status == "ACTIVE" || c.ev.Status == "DIRECT" {
			c.ev.Status = "CLOSED"
		}
		c.tracker.mu.Unlock()
		c.tracker.emitUpdate(c.ev)
	}
	return c.Conn.Close()
}

type trackedPacketConn struct {
	N.PacketConn
	tracker *ConnectionTracker
	ev      *ConnectionEvent
	closed  atomic.Bool
}

func (c *trackedPacketConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.tracker.mu.Lock()
		if c.ev.Status == "ACTIVE" || c.ev.Status == "DIRECT" {
			c.ev.Status = "CLOSED"
		}
		c.tracker.mu.Unlock()
		c.tracker.emitUpdate(c.ev)
	}
	return c.PacketConn.Close()
}

type trackedFlow struct {
	tracker *ConnectionTracker
	ev      *ConnectionEvent
}

func (f *trackedFlow) AttachFlow(handle tun.FlowHandle) {}
func (f *trackedFlow) CountForward(n int) {
	atomic.AddInt64(&f.ev.UploadBytes, int64(n))
}
func (f *trackedFlow) CountReverse(n int) {
	atomic.AddInt64(&f.ev.DownloadBytes, int64(n))
}
func (f *trackedFlow) FlowEstablished() {}
func (f *trackedFlow) CloseFlow(reason tun.FlowCloseReason) {
	f.tracker.mu.Lock()
	if f.ev.Status == "ACTIVE" || f.ev.Status == "DIRECT" {
		f.ev.Status = "CLOSED"
	}
	f.tracker.mu.Unlock()
	f.tracker.emitUpdate(f.ev)
}
