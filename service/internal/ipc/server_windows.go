//go:build windows

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"custom-proxy/service/internal/config"
	"custom-proxy/service/internal/core"
	"custom-proxy/service/internal/discovery"
	"custom-proxy/service/internal/inspector"
	"custom-proxy/service/internal/parser"
	"custom-proxy/service/internal/rules"
	"custom-proxy/service/internal/wfp"

	"github.com/Microsoft/go-winio"
)

const PipeName = `\\.\pipe\custom-proxy`

type Request struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	ID     string `json:"id"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

type ChildProcessEvent struct {
	Seq        uint64    `json:"seq"`
	ID         string    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	RuleID     string    `json:"rule_id"`
	RuleName   string    `json:"rule_name"`
	ParentName string    `json:"parent_name"`
	ChildName  string    `json:"child_name"`
	ChildPath  string    `json:"child_path"`
}

type Server struct {
	mu          sync.Mutex
	pipeName    string
	cfgPath     string
	cfg         config.AppConfig
	manager     *core.Manager
	listener    net.Listener
	cancelFunc  context.CancelFunc
	onShutdown  func()
	childMu       sync.Mutex
	scanMu        sync.Mutex
	netMu         sync.Mutex
	childSeq      uint64
	childEvents   []ChildProcessEvent
	lastPhysIF    string
	lastHasExtVPN bool
	lastNetCheck  time.Time
}

func NewServer(cfgPath string, cfg config.AppConfig, manager *core.Manager) *Server {
	return NewServerWithPipe(PipeName, cfgPath, cfg, manager)
}

func (s *Server) SetOnShutdown(fn func()) {
	s.mu.Lock()
	s.onShutdown = fn
	s.mu.Unlock()
}

func NewServerWithPipe(pipeName, cfgPath string, cfg config.AppConfig, manager *core.Manager) *Server {
	if pipeName == "" {
		pipeName = PipeName
	}
	return &Server{
		pipeName: pipeName,
		cfgPath:  cfgPath,
		cfg:      cfg,
		manager:  manager,
	}
}

func (s *Server) Start(ctx context.Context) error {
	// SDDL: Allow LocalSystem (SY), Built-in Administrators (BA), and Authenticated Users (AU)
	pipeCfg := &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)",
		MessageMode:        false,
		InputBufferSize:    64 * 1024,
		OutputBufferSize:   64 * 1024,
	}
	ln, err := winio.ListenPipe(s.pipeName, pipeCfg)
	if err != nil {
		return fmt.Errorf("listen named pipe %s: %w", s.pipeName, err)
	}
	s.listener = ln
	runCtx, cancel := context.WithCancel(ctx)
	s.cancelFunc = cancel

	go func() {
		<-runCtx.Done()
		_ = ln.Close()
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if runCtx.Err() != nil {
					return
				}
				continue
			}
			go s.handleConn(runCtx, conn)
		}
	}()
	go s.watchChildProcesses(runCtx)
	return nil
}

func (s *Server) Close() error {
	if s.cancelFunc != nil {
		s.cancelFunc()
	}
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(conn)

	for scanner.Scan() {
		var req Request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			_ = enc.Encode(Response{Error: "invalid json request: " + err.Error()})
			continue
		}
		res, err := s.dispatch(ctx, req.Method, req.Params)
		resp := Response{ID: req.ID, Result: res}
		if err != nil {
			resp.Error = err.Error()
		}
		if err := enc.Encode(resp); err != nil {
			return
		}
	}
}

func (s *Server) dispatch(ctx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "get_status":
		s.maybeRefreshNetwork()
		return s.manager.Status(), nil

	case "get_config":
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.cfg.RedactedCopy(), nil

	case "get_ai_packs":
		return rules.LoadBuiltinAIPacks()

	case "save_config":
		var incoming config.AppConfig
		if err := json.Unmarshal(rawParams, &incoming); err != nil {
			return nil, err
		}
		s.mu.Lock()
		merged := incoming
		merged.Outbounds = nil
		for _, o := range incoming.Outbounds {
			merged.UpsertOutbound(o)
		}
		// Preserve existing secrets for untouched "***" placeholders
		for i := range merged.Outbounds {
			if existing, ok := s.cfg.FindOutbound(merged.Outbounds[i].ID); ok {
				if merged.Outbounds[i].Password == "***" {
					merged.Outbounds[i].Password = existing.Password
				}
				if merged.Outbounds[i].Secret == "***" {
					merged.Outbounds[i].Secret = existing.Secret
				}
				if merged.Outbounds[i].RawURI == "***" {
					merged.Outbounds[i].RawURI = existing.RawURI
				}
			}
		}
		if err := merged.Validate(); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if err := config.SaveConfig(s.cfgPath, merged); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		prevCfg := s.cfg
		s.cfg = merged
		wasRunning := s.manager.Status().Running
		s.mu.Unlock()

		if wasRunning {
			if dirtyIDs, hotOK := hotChildRuleUpdates(prevCfg, merged); hotOK {
				rsDir := s.childRuleSetDir()
				childPaths := collectRuleChildPaths(merged, discovery.ResolveChildProcesses(merged))
				for _, ruleID := range dirtyIDs {
					_, _ = rules.WriteChildRuleSetFile(rsDir, ruleID, childPaths[ruleID])
				}
				_ = s.manager.UpdateWFP(merged, childPaths)
			} else {
				if err := s.StartCore(); err != nil {
					return nil, err
				}
				go s.scanAndApplyChildProcesses()
			}
		}
		return s.cfg.RedactedCopy(), nil

	case "start_proxy":
		if err := s.StartCore(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.cfg.Global.ProxyEnabled = true
		_ = config.SaveConfig(s.cfgPath, s.cfg)
		s.mu.Unlock()
		go s.scanAndApplyChildProcesses()
		return s.manager.Status(), nil

	case "stop_proxy":
		s.mu.Lock()
		keepStrict := s.cfg.Global.StrictKillSwitch
		s.cfg.Global.ProxyEnabled = false
		_ = config.SaveConfig(s.cfgPath, s.cfg)
		s.mu.Unlock()
		if err := s.manager.Stop(keepStrict); err != nil {
			return nil, err
		}
		return s.manager.Status(), nil

	case "reset_wfp":
		if err := wfp.ResetAll(); err != nil {
			return nil, err
		}
		return map[string]bool{"reset": true}, nil

	case "shutdown_service":
		_ = s.manager.Stop(false)
		s.mu.Lock()
		fn := s.onShutdown
		s.mu.Unlock()
		if fn != nil {
			go func() {
				time.Sleep(100 * time.Millisecond)
				fn()
			}()
		}
		return map[string]bool{"shutdown": true}, nil

	case "import_proxy":
		var p struct {
			Input       string              `json:"input"`
			Name        string              `json:"name"`
			DefaultType config.OutboundType `json:"default_type"`
			Save        bool                `json:"save"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		prof, err := parser.ParseProxyInput(p.Input, p.DefaultType)
		if err != nil {
			return nil, err
		}
		if p.Name != "" {
			prof.Name = p.Name
		}
		if p.Save {
			s.mu.Lock()
			s.cfg.UpsertOutbound(prof)
			_ = config.SaveConfig(s.cfgPath, s.cfg)
			s.mu.Unlock()
		}
		red := config.AppConfig{Outbounds: []config.OutboundProfile{prof}}.RedactedCopy()
		return red.Outbounds[0], nil

	case "test_draft_proxy":
		var p struct {
			Input       string              `json:"input"`
			DefaultType config.OutboundType `json:"default_type"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		prof, err := parser.ParseProxyInput(p.Input, p.DefaultType)
		if err != nil {
			return nil, err
		}
		return inspector.InspectOutbound(ctx, prof, false), nil

	case "import_subscription":
		var p struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			URL  string `json:"url"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if p.ID == "" {
			p.ID = fmt.Sprintf("sub-%d", len(s.cfg.Subscriptions)+1)
		}
		res, err := inspector.FetchSubscription(ctx, config.Subscription{
			ID:                  p.ID,
			Name:                p.Name,
			URL:                 p.URL,
			UpdateIntervalHours: 12,
		})
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		// Upsert subscription and its outbounds
		updatedSubs := make([]config.Subscription, 0, len(s.cfg.Subscriptions)+1)
		foundSub := false
		for _, sub := range s.cfg.Subscriptions {
			if sub.ID == res.Subscription.ID {
				updatedSubs = append(updatedSubs, res.Subscription)
				foundSub = true
			} else {
				updatedSubs = append(updatedSubs, sub)
			}
		}
		if !foundSub {
			updatedSubs = append(updatedSubs, res.Subscription)
		}
		s.cfg.Subscriptions = updatedSubs
		for _, ob := range res.Outbounds {
			s.cfg.UpsertOutbound(ob)
		}
		_ = config.SaveConfig(s.cfgPath, s.cfg)
		cfgCopy := s.cfg.RedactedCopy()
		s.mu.Unlock()
		return cfgCopy, nil

	case "test_outbound":
		var p struct {
			OutboundID string `json:"outbound_id"`
			SpeedTest  bool   `json:"speed_test"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.mu.Lock()
		prof, ok := s.cfg.FindOutbound(p.OutboundID)
		s.mu.Unlock()
		if !ok {
			return nil, fmt.Errorf("outbound %q not found", p.OutboundID)
		}
		diag := inspector.InspectOutbound(ctx, prof, p.SpeedTest)
		s.mu.Lock()
		prof.Diagnostics = diag
		s.cfg.UpsertOutbound(prof)
		_ = config.SaveConfig(s.cfgPath, s.cfg)
		s.mu.Unlock()
		return diag, nil

	case "list_running_apps":
		return discovery.ListRunningProcesses()

	case "scan_installed_apps":
		return discovery.ScanInstalledApps()

	case "check_running_rule_apps":
		s.mu.Lock()
		cfgCopy := s.cfg
		s.mu.Unlock()
		return discovery.CheckRunningRuleApps(cfgCopy)

	case "get_app_icons":
		var p struct {
			Paths []string `json:"paths"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		resolved := make([]string, 0, len(p.Paths))
		origByResolved := make(map[string][]string, len(p.Paths))
		for _, raw := range p.Paths {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			exp := rules.ExpandWindowsEnv(raw)
			resolved = append(resolved, exp)
			origByResolved[exp] = append(origByResolved[exp], raw)
		}
		icons := discovery.ExtractExeIcons(resolved)
		out := make(map[string]string, len(icons))
		for exp, dataURL := range icons {
			for _, orig := range origByResolved[exp] {
				out[orig] = dataURL
			}
		}
		return out, nil

	case "get_child_events":
		var p struct {
			SinceSeq uint64 `json:"since_seq"`
		}
		if len(rawParams) > 0 {
			_ = json.Unmarshal(rawParams, &p)
		}
		return s.childEventsSince(p.SinceSeq), nil

	case "launch_isolated_browser":
		var opts discovery.BrowserLaunchOptions
		if err := json.Unmarshal(rawParams, &opts); err != nil {
			return nil, err
		}
		exe, err := discovery.LaunchIsolatedBrowser(opts)
		if err != nil {
			return nil, err
		}
		return map[string]string{"exe_path": exe}, nil

	case "get_connections":
		return s.manager.Tracker().Snapshot(200), nil

	default:
		return nil, errors.New("unknown method: " + method)
	}
}

func (s *Server) childRuleSetDir() string {
	return filepath.Join(filepath.Dir(s.cfgPath), "runtime")
}

// StartCore builds runtime resolution context and starts the sing-box + WFP core.
func (s *Server) StartCore() error {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()

	installed, _ := discovery.ScanInstalledApps()
	msixMap := map[string][]string{}
	for _, a := range installed {
		if a.MSIXFamily != "" && a.ExePath != "" {
			msixMap[a.MSIXFamily] = append(msixMap[a.MSIXFamily], a.ExePath)
		}
	}
	childPaths := collectRuleChildPaths(cfg, discovery.ResolveChildProcesses(cfg))
	netSnap := s.refreshNetwork(cfg.Global.TunInterfaceName, true)

	return s.manager.Start(cfg, rules.CompileContext{
		ResolvedMSIXPaths: msixMap,
		ChildProcessPaths: childPaths,
		ChildRuleSetDir:   s.childRuleSetDir(),
		PhysicalInterface: netSnap.PhysicalInterface,
		HasExternalVPN:    len(netSnap.ActiveVPNs) > 0,
	})
}

func (s *Server) refreshNetwork(tunName string, commitBaseline bool) discovery.NetworkSnapshot {
	snap, err := discovery.DetectNetwork(tunName)
	if err != nil {
		return discovery.NetworkSnapshot{}
	}
	s.netMu.Lock()
	s.lastNetCheck = time.Now()
	if commitBaseline {
		s.lastPhysIF = snap.PhysicalInterface
		s.lastHasExtVPN = len(snap.ActiveVPNs) > 0
	}
	s.netMu.Unlock()
	s.manager.SetNetworkSnapshot(snap.PhysicalInterface, snap.ActiveVPNs)
	return snap
}

func (s *Server) maybeRefreshNetwork() {
	s.netMu.Lock()
	due := s.lastNetCheck.IsZero() || time.Since(s.lastNetCheck) >= 3*time.Second
	s.netMu.Unlock()
	if !due {
		return
	}
	s.mu.Lock()
	tunName := s.cfg.Global.TunInterfaceName
	s.mu.Unlock()
	s.refreshNetwork(tunName, false)
}

func (s *Server) watchChildProcesses(ctx context.Context) {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	tickCount := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.scanAndApplyChildProcesses()
			tickCount++
			if tickCount%3 == 0 {
				s.checkNetworkShift()
			}
		}
	}
}

func (s *Server) checkNetworkShift() {
	if !s.manager.Status().Running {
		s.maybeRefreshNetwork()
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()

	snap := s.refreshNetwork(cfg.Global.TunInterfaceName, false)
	hasExt := len(snap.ActiveVPNs) > 0

	s.netMu.Lock()
	prevPhys := s.lastPhysIF
	prevExt := s.lastHasExtVPN
	s.netMu.Unlock()

	extChanged := hasExt != prevExt
	physChanged := (cfg.Global.StrictVPNBypassAI || cfg.Global.StrictVPNBypassAll) &&
		snap.PhysicalInterface != "" &&
		!strings.EqualFold(snap.PhysicalInterface, prevPhys)

	if extChanged || physChanged {
		_ = s.StartCore()
	}
}

func (s *Server) scanAndApplyChildProcesses() {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()

	if !s.manager.Status().Running {
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()

	selfExe, _ := os.Executable()
	found := discovery.DiscoverNewChildProcesses(cfg, selfExe)
	if len(found) == 0 {
		return
	}

	s.mu.Lock()
	if !s.manager.Status().Running {
		s.mu.Unlock()
		return
	}
	dirtyRules := make(map[string]struct{})
	var added []discovery.DiscoveredChild

	for _, ch := range found {
		for i := range s.cfg.Rules {
			r := &s.cfg.Rules[i]
			if r.ID != ch.RuleID || !r.Enabled || !r.Apps.IncludeChildren {
				continue
			}
			ignored := false
			for _, ig := range r.Apps.IgnoredChildren {
				if strings.EqualFold(filepath.Clean(ig), filepath.Clean(ch.ChildPath)) {
					ignored = true
					break
				}
			}
			if ignored {
				continue
			}
			exists := false
			for _, it := range r.Apps.Items {
				if strings.EqualFold(filepath.Clean(rules.ExpandWindowsEnv(it.Value)), filepath.Clean(ch.ChildPath)) {
					exists = true
					break
				}
			}
			if exists {
				continue
			}
			r.Apps.Items = append(r.Apps.Items, config.AppMatchItem{
				MatchType: config.MatchExactPath,
				Value:     ch.ChildPath,
				Label:     ch.ChildName,
				AutoChild: true,
			})
			dirtyRules[r.ID] = struct{}{}
			added = append(added, ch)
			break
		}
	}

	if len(added) == 0 {
		s.mu.Unlock()
		return
	}
	_ = config.SaveConfig(s.cfgPath, s.cfg)
	cfgCopy := s.cfg
	s.mu.Unlock()

	childPaths := collectRuleChildPaths(cfgCopy, discovery.ResolveChildProcesses(cfgCopy))
	rsDir := s.childRuleSetDir()
	for ruleID := range dirtyRules {
		_, _ = rules.WriteChildRuleSetFile(rsDir, ruleID, childPaths[ruleID])
	}
	_ = s.manager.UpdateWFP(cfgCopy, childPaths)

	now := time.Now()
	s.childMu.Lock()
	for _, ch := range added {
		s.childSeq++
		ev := ChildProcessEvent{
			Seq:        s.childSeq,
			ID:         fmt.Sprintf("child-%d", s.childSeq),
			Timestamp:  now,
			RuleID:     ch.RuleID,
			RuleName:   ch.RuleName,
			ParentName: ch.ParentName,
			ChildName:  ch.ChildName,
			ChildPath:  ch.ChildPath,
		}
		s.childEvents = append(s.childEvents, ev)
		if len(s.childEvents) > 50 {
			s.childEvents = s.childEvents[len(s.childEvents)-50:]
		}
	}
	latestSeq := s.childSeq
	s.childMu.Unlock()
	s.manager.SetChildEventSeq(latestSeq)
}

func (s *Server) childEventsSince(sinceSeq uint64) []ChildProcessEvent {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	out := make([]ChildProcessEvent, 0, len(s.childEvents))
	for _, ev := range s.childEvents {
		if ev.Seq > sinceSeq {
			out = append(out, ev)
		}
	}
	return out
}

func hotChildRuleUpdates(prev, next config.AppConfig) ([]string, bool) {
	if !reflect.DeepEqual(prev.Global, next.Global) ||
		!reflect.DeepEqual(prev.Outbounds, next.Outbounds) ||
		!reflect.DeepEqual(prev.Subscriptions, next.Subscriptions) ||
		len(prev.Rules) != len(next.Rules) {
		return nil, false
	}
	var dirtyIDs []string
	for i := range prev.Rules {
		rp := prev.Rules[i]
		rn := next.Rules[i]
		if rp.ID != rn.ID || rp.Source != rn.Source || rp.Name != rn.Name || rp.Enabled != rn.Enabled ||
			!reflect.DeepEqual(rp.Targets, rn.Targets) ||
			!reflect.DeepEqual(rp.Action, rn.Action) ||
			rp.Apps.Mode != rn.Apps.Mode ||
			rp.Apps.IncludeChildren != rn.Apps.IncludeChildren ||
			!reflect.DeepEqual(rp.Apps.PresetIDs, rn.Apps.PresetIDs) {
			return nil, false
		}
		if reflect.DeepEqual(rp.Apps, rn.Apps) {
			continue
		}
		// Only hot-reload when dynamic child rule-set is active and non-auto_child items stayed identical.
		if !rp.Enabled || !rp.Apps.IncludeChildren || rp.Apps.Mode == "" || rp.Apps.Mode == "any" {
			return nil, false
		}
		if !nonAutoChildItemsEqual(rp.Apps.Items, rn.Apps.Items) {
			return nil, false
		}
		dirtyIDs = append(dirtyIDs, rn.ID)
	}
	return dirtyIDs, true
}

func nonAutoChildItemsEqual(a, b []config.AppMatchItem) bool {
	filter := func(items []config.AppMatchItem) []config.AppMatchItem {
		var out []config.AppMatchItem
		for _, it := range items {
			if !it.AutoChild {
				out = append(out, it)
			}
		}
		return out
	}
	return reflect.DeepEqual(filter(a), filter(b))
}

func collectRuleChildPaths(cfg config.AppConfig, liveChildren map[string][]string) map[string][]string {
	out := make(map[string][]string, len(liveChildren))
	for _, r := range cfg.Rules {
		if !r.Enabled || !r.Apps.IncludeChildren {
			continue
		}
		ignoredSet := make(map[string]struct{}, len(r.Apps.IgnoredChildren))
		for _, ig := range r.Apps.IgnoredChildren {
			clean := strings.ToLower(filepath.Clean(rules.ExpandWindowsEnv(ig)))
			if clean != "" {
				ignoredSet[clean] = struct{}{}
			}
		}
		seen := make(map[string]struct{})
		var paths []string
		add := func(p string) {
			if p == "" {
				return
			}
			k := strings.ToLower(filepath.Clean(p))
			if _, ignored := ignoredSet[k]; ignored {
				return
			}
			if _, ok := seen[k]; ok {
				return
			}
			seen[k] = struct{}{}
			paths = append(paths, p)
		}
		for _, it := range r.Apps.Items {
			if it.AutoChild && it.MatchType == config.MatchExactPath {
				add(rules.ExpandWindowsEnv(it.Value))
			}
		}
		for _, p := range liveChildren[r.ID] {
			add(p)
		}
		if len(paths) > 0 {
			out[r.ID] = paths
		}
	}
	return out
}
