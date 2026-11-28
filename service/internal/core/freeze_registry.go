package core

import (
	"context"
	"net"
	"time"

	"custom-proxy/service/internal/config"
	"custom-proxy/service/internal/freeze"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

// FreezePolicy defines Fail-Closed Hold Queue parameters attached to an outbound tag.
type FreezePolicy struct {
	Enabled     bool
	HoldTimeout time.Duration
	MaxHeld     int
	ProbeHost   string
	ProbePort   uint16
}

// BuildFreezePolicies derives outbound freeze policies from active proxy routing rules.
func BuildFreezePolicies(cfg config.AppConfig) map[string]FreezePolicy {
	policies := make(map[string]FreezePolicy)
	for _, r := range cfg.Rules {
		if !r.Enabled || r.Action.Type != config.ActionProxy || r.Action.OutboundID == "" {
			continue
		}
		if !r.Action.FreezeOnDrop {
			continue
		}
		tag := "out-" + r.Action.OutboundID
		timeoutSec := r.Action.HoldTimeoutSec
		if timeoutSec <= 0 {
			timeoutSec = cfg.Global.DefaultHoldTimeoutSec
		}
		policies[tag] = FreezePolicy{
			Enabled:     true,
			HoldTimeout: time.Duration(timeoutSec) * time.Second,
			MaxHeld:     cfg.Global.MaxHeldConnections,
			ProbeHost:   "1.1.1.1",
			ProbePort:   443,
		}
	}
	return policies
}

// FreezeOutboundRegistry intercepts outbound creation to attach FreezeEngine wrappers.
type FreezeOutboundRegistry struct {
	*outbound.Registry
	Policies map[string]FreezePolicy
	OnEngine func(tag string, eng *freeze.Engine)
}

func (r *FreezeOutboundRegistry) CreateOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, outboundType string, options any) (adapter.Outbound, error) {
	inner, err := r.Registry.CreateOutbound(ctx, router, logger, tag, outboundType, options)
	if err != nil {
		return nil, err
	}
	pol, ok := r.Policies[tag]
	if !ok || !pol.Enabled {
		return inner, nil
	}
	eng := freeze.NewEngine(inner, freeze.Options{
		OutboundID:  tag,
		HoldTimeout: pol.HoldTimeout,
		MaxHeld:     pol.MaxHeld,
		Probe: func(pctx context.Context) error {
			if pol.ProbeHost == "" || pol.ProbePort == 0 {
				return nil
			}
			conn, err := inner.DialContext(pctx, "tcp", M.ParseSocksaddrHostPort(pol.ProbeHost, pol.ProbePort))
			if err != nil {
				return err
			}
			_ = conn.Close()
			return nil
		},
	})
	if r.OnEngine != nil {
		r.OnEngine(tag, eng)
	}
	return &freezeOutboundAdapter{inner: inner, engine: eng}, nil
}

type freezeOutboundAdapter struct {
	inner  adapter.Outbound
	engine *freeze.Engine
}

func (a *freezeOutboundAdapter) Type() string           { return a.inner.Type() }
func (a *freezeOutboundAdapter) Tag() string            { return a.inner.Tag() }
func (a *freezeOutboundAdapter) Network() []string      { return a.inner.Network() }
func (a *freezeOutboundAdapter) Dependencies() []string { return a.inner.Dependencies() }

func (a *freezeOutboundAdapter) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return a.engine.DialContext(ctx, network, destination)
}

func (a *freezeOutboundAdapter) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return a.engine.ListenPacket(ctx, destination)
}

func (a *freezeOutboundAdapter) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if lc, ok := a.inner.(adapter.Lifecycle); ok {
		return lc.Start(stage, scope)
	}
	if slc, ok := a.inner.(adapter.SimpleLifecycle); ok && stage == adapter.StartStateStart {
		return slc.Start()
	}
	return nil
}

func (a *freezeOutboundAdapter) Close() error {
	a.engine.Close()
	if slc, ok := a.inner.(adapter.SimpleLifecycle); ok {
		return slc.Close()
	}
	return nil
}
