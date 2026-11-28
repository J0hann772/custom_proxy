//go:build windows

package core

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"custom-proxy/service/internal/config"
	"custom-proxy/service/internal/freeze"
	"custom-proxy/service/internal/rules"
	"custom-proxy/service/internal/wfp"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type RuntimeStatus struct {
	Running           bool                    `json:"running"`
	KillSwitchActive  bool                    `json:"kill_switch_active"`
	TunInterface      string                  `json:"tun_interface"`
	PhysicalInterface string                  `json:"physical_interface,omitempty"`
	ActiveVPNs        []string                `json:"active_vpns,omitempty"`
	LastError         string                  `json:"last_error,omitempty"`
	FreezeStates      []freeze.StatusSnapshot `json:"freeze_states"`
	ActiveConns       int                     `json:"active_conns"`
	ChildEventSeq     uint64                  `json:"child_event_seq,omitempty"`
}

// Manager orchestrates sing-box, Wintun, Freeze engines, WFP Kill-Switch, and ConnectionTracker.
type Manager struct {
	mu            sync.Mutex
	boxInst       *box.Box
	wfp           *wfp.Guard
	tracker       *ConnectionTracker
	engines       map[string]*freeze.Engine
	running       bool
	tunName       string
	physicalIF    string
	activeVPNs    []string
	lastErr       string
	childEventSeq uint64
}

func NewManager() *Manager {
	return &Manager{
		wfp:     wfp.NewGuard(),
		tracker: NewConnectionTracker(500),
		engines: make(map[string]*freeze.Engine),
	}
}

func (m *Manager) SetChildEventSeq(seq uint64) {
	m.mu.Lock()
	m.childEventSeq = seq
	m.mu.Unlock()
}

func (m *Manager) SetNetworkSnapshot(physicalIF string, activeVPNs []string) {
	m.mu.Lock()
	m.physicalIF = physicalIF
	m.activeVPNs = append([]string(nil), activeVPNs...)
	m.mu.Unlock()
}

func (m *Manager) Tracker() *ConnectionTracker {
	return m.tracker
}

func (m *Manager) Start(cfg config.AppConfig, cctx rules.CompileContext) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running {
		_ = m.stopLocked(false)
	}

	opts, err := rules.CompileSingBoxOptions(cfg, cctx)
	if err != nil {
		m.lastErr = err.Error()
		return err
	}

	policies := BuildFreezePolicies(cfg)
	m.engines = make(map[string]*freeze.Engine)

	reg := &FreezeOutboundRegistry{
		Registry: include.OutboundRegistry(),
		Policies: policies,
		OnEngine: func(tag string, eng *freeze.Engine) {
			m.engines[tag] = eng
		},
	}

	ctx := box.Context(
		context.Background(),
		include.InboundRegistry(),
		reg,
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)

	inst, err := box.New(box.Options{
		Options: opts,
		Context: ctx,
	})
	if err != nil {
		m.lastErr = err.Error()
		return fmt.Errorf("create sing-box instance: %w", err)
	}

	inst.Router().AppendTracker(m.tracker)

	if err := inst.Start(); err != nil {
		_ = inst.Close()
		m.lastErr = err.Error()
		return fmt.Errorf("start sing-box instance: %w", err)
	}

	m.boxInst = inst
	m.running = true
	m.tunName = cfg.Global.TunInterfaceName
	m.physicalIF = cctx.PhysicalInterface
	m.lastErr = ""

	// Apply WFP Fail-Closed Kill Switch / strict VPN bypass if enabled
	if needsWFPProtection(cfg.Global) {
		m.applyWFPLocked(cfg, cctx.ChildProcessPaths)
	}
	return nil
}

func needsWFPProtection(g config.GlobalConfig) bool {
	return g.StrictKillSwitch || g.StrictVPNBypassAI || g.StrictVPNBypassAll
}

// UpdateWFP atomically updates WFP filters when background child process discovery adds new executables.
func (m *Manager) UpdateWFP(cfg config.AppConfig, childPaths map[string][]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running || !needsWFPProtection(cfg.Global) {
		return nil
	}
	return m.applyWFPLocked(cfg, childPaths)
}

func (m *Manager) applyWFPLocked(cfg config.AppConfig, childPaths map[string][]string) error {
	protectedExes := collectProtectedExes(cfg, childPaths)
	luid := findInterfaceLUIDByName(cfg.Global.TunInterfaceName)
	if wfpErr := m.wfp.ApplyPolicy(wfp.Policy{
		ProtectedExePaths: protectedExes,
		TunInterfaceLUID:  luid,
		BlockFakeIP:       cfg.Global.FakeIPEnabled,
		BlockSTUNWebRTC:   cfg.Global.BlockSTUNWebRTC,
		BlockIPv6:         cfg.Global.BlockIPv6OnProxy,
	}); wfpErr != nil {
		// Surface error cleanly without crashing runtime; caller sees status
		m.lastErr = fmt.Sprintf("wfp policy warning: %v", wfpErr)
		return wfpErr
	}
	return nil
}

func collectProtectedExes(cfg config.AppConfig, childPaths map[string][]string) []string {
	var protectedExes []string
	seen := make(map[string]struct{})
	add := func(p string) {
		if p == "" {
			return
		}
		k := strings.ToLower(p)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		protectedExes = append(protectedExes, p)
	}
	for _, r := range cfg.Rules {
		if !r.Enabled || r.Action.Type != config.ActionProxy || r.Action.OutboundID == "" {
			continue
		}
		if !cfg.Global.StrictKillSwitch && !cfg.Global.StrictVPNBypassAll && cfg.Global.StrictVPNBypassAI && r.Source != "ai_card" {
			continue
		}
		for _, item := range r.Apps.Items {
			if item.AutoChild && !r.Apps.IncludeChildren {
				continue
			}
			for _, p := range resolveProtectedItemPaths(item) {
				add(p)
			}
		}
		for _, cp := range childPaths[r.ID] {
			add(cp)
		}
	}
	return protectedExes
}

func (m *Manager) Stop(keepStrictKillSwitch bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopLocked(keepStrictKillSwitch)
}

func (m *Manager) stopLocked(keepStrictKillSwitch bool) error {
	for _, eng := range m.engines {
		eng.Close()
	}
	m.engines = make(map[string]*freeze.Engine)

	var closeErr error
	if m.boxInst != nil {
		closeErr = m.boxInst.Close()
		m.boxInst = nil
	}
	m.running = false
	if !keepStrictKillSwitch && m.wfp.Active() {
		if err := m.wfp.Clear(); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	return closeErr
}

func (m *Manager) Status() RuntimeStatus {
	m.mu.Lock()
	defer m.mu.Unlock()

	states := make([]freeze.StatusSnapshot, 0, len(m.engines))
	for _, eng := range m.engines {
		states = append(states, eng.Snapshot())
	}
	activeCount := 0
	for _, ev := range m.tracker.Snapshot(200) {
		if ev.Status == "ACTIVE" || ev.Status == "FROZEN" {
			activeCount++
		}
	}
	return RuntimeStatus{
		Running:           m.running,
		KillSwitchActive:  m.wfp.Active(),
		TunInterface:      m.tunName,
		PhysicalInterface: m.physicalIF,
		ActiveVPNs:        append([]string(nil), m.activeVPNs...),
		LastError:         m.lastErr,
		FreezeStates:      states,
		ActiveConns:       activeCount,
		ChildEventSeq:     m.childEventSeq,
	}
}

func resolveProtectedItemPaths(item config.AppMatchItem) []string {
	expanded := rules.ExpandWindowsEnv(item.Value)
	switch item.MatchType {
	case config.MatchExactPath:
		if _, err := os.Stat(expanded); err == nil {
			return []string{expanded}
		}
	case config.MatchGlobPath:
		matches, _ := filepath.Glob(expanded)
		var out []string
		for _, m := range matches {
			base := strings.ToLower(filepath.Base(m))
			if !strings.HasPrefix(base, "uninstall") && !strings.HasPrefix(base, "unins") {
				out = append(out, m)
			}
		}
		return out
	case config.MatchFolderRecursive:
		baseDir := strings.TrimSuffix(strings.TrimSuffix(expanded, "**"), `\`)
		var out []string
		_ = filepath.WalkDir(baseDir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			lower := strings.ToLower(d.Name())
			if strings.HasSuffix(lower, ".exe") && !strings.HasPrefix(lower, "uninstall") && !strings.HasPrefix(lower, "unins") {
				out = append(out, path)
			}
			return nil
		})
		return out
	}
	return nil
}

func findInterfaceLUIDByName(name string) uint64 {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, iface := range ifaces {
		if iface.Name == name {
			luid, lerr := winipcfg.LUIDFromIndex(uint32(iface.Index))
			if lerr == nil {
				return uint64(luid)
			}
		}
	}
	return 0
}
