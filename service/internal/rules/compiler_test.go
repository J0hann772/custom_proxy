package rules

import (
	"context"
	"os"
	"regexp"
	"testing"

	"custom-proxy/service/internal/config"

	"github.com/sagernet/sing-box/include"
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
)

func TestCompileSingBoxOptionsAndGlob(t *testing.T) {
	rx := regexp.MustCompile(GlobToWindowsRegex(`C:\Users\Test\AppData\Local\AnthropicClaude\app-*\claude.exe`))
	if !rx.MatchString(`C:\Users\Test\AppData\Local\AnthropicClaude\app-0.7.9\claude.exe`) {
		t.Fatal("expected glob regex to match versioned Squirrel folder")
	}
	if rx.MatchString(`C:\Users\Test\AppData\Local\AnthropicClaude\app-0.7.9\sub\claude.exe`) {
		t.Fatal("expected single * not to cross backslash")
	}

	cfg := config.DefaultAppConfig()
	cfg.Outbounds = []config.OutboundProfile{
		{
			ID:       "us-socks",
			Name:     "US SOCKS",
			Type:     config.OutboundSOCKS5,
			Host:     "203.0.113.10",
			Port:     1080,
			Username: "u",
			Password: "p",
		},
		{
			ID:     "nl-vless",
			Name:   "NL VLESS",
			Type:   config.OutboundVLESS,
			Host:   "example.com",
			Port:   443,
			Secret: "11111111-2222-3333-4444-555555555555",
			Params: map[string]string{
				"security": "reality",
				"sni":      "google.com",
				"pbk":      "testkey",
				"sid":      "01",
			},
		},
	}
	// Enable Claude & Cursor cards
	cfg.Rules[0].Enabled = true
	cfg.Rules[0].Action.OutboundID = "nl-vless"
	cfg.Rules[3].Enabled = true
	cfg.Rules[3].Action.OutboundID = "us-socks"

	opts, err := CompileSingBoxOptions(cfg, CompileContext{DisableAutoRoute: true})
	if err != nil {
		t.Fatalf("CompileSingBoxOptions failed: %v", err)
	}
	if len(opts.Outbounds) != 3 { // direct + 2 proxies
		t.Fatalf("expected 3 outbounds, got %d", len(opts.Outbounds))
	}
	if _, err := opts.MarshalJSONContext(include.Context(context.Background())); err != nil {
		t.Fatalf("MarshalJSONContext failed: %v", err)
	}

	// Verify ChildRuleSetDir produces valid local rule-sets and updates cleanly
	rsDir := t.TempDir()
	optsWithRS, err := CompileSingBoxOptions(cfg, CompileContext{
		DisableAutoRoute: true,
		ChildRuleSetDir:  rsDir,
		ChildProcessPaths: map[string][]string{
			"ai-antigravity2": {`C:\Program Files\nodejs\node.exe`},
		},
	})
	if err != nil {
		t.Fatalf("CompileSingBoxOptions with ChildRuleSetDir failed: %v", err)
	}
	if len(optsWithRS.Route.RuleSet) == 0 {
		t.Fatal("expected dynamic LocalRuleSet entries when ChildRuleSetDir is set")
	}
	if _, err := optsWithRS.MarshalJSONContext(include.Context(context.Background())); err != nil {
		t.Fatalf("MarshalJSONContext with ChildRuleSetDir failed: %v", err)
	}
	rsFile := ChildRuleSetPath(rsDir, "ai-antigravity2")
	if _, err := os.Stat(rsFile); err != nil {
		t.Fatalf("expected child rule-set file %s to exist: %v", rsFile, err)
	}
	rsInst, err := rule.NewLocalRuleSet(context.Background(), sblog.NewNOPFactory().Logger(), ChildRuleSetTag("ai-antigravity2"), optsWithRS.Route.RuleSet[0])
	if err != nil {
		t.Fatalf("NewLocalRuleSet failed to load generated file: %v", err)
	}
	defer rsInst.Close()
	if !rsInst.Metadata().ContainsProcessRule {
		t.Fatal("expected generated LocalRuleSet to have ContainsProcessRule=true")
	}
}

func TestCompileVPNBypassModes(t *testing.T) {
	cfg := config.DefaultAppConfig()
	cfg.Outbounds = []config.OutboundProfile{
		{
			ID:   "p1",
			Name: "Shared VLESS",
			Type: config.OutboundVLESS,
			Host: "proxy.example.com",
			Port: 443,
			Secret: "11111111-2222-3333-4444-555555555555",
			Params: map[string]string{
				"security": "tls",
			},
		},
	}
	cfg.Rules[0].Enabled = true // ai_card
	cfg.Rules[0].Action.OutboundID = "p1"
	cfg.Rules = append(cfg.Rules, config.RoutingRule{
		ID:      "custom-1",
		Source:  "custom",
		Name:    "Custom App",
		Enabled: true,
		Apps: config.RuleApps{
			Mode:  "match_list",
			Items: []config.AppMatchItem{{MatchType: config.MatchProcessName, Value: "myapp.exe"}},
		},
		Targets: config.RuleTargets{Any: true},
		Action:  config.RuleAction{Type: config.ActionProxy, OutboundID: "p1"},
	})

	// 1. Only AI strict bypass + External VPN active
	cfg.Global.StrictVPNBypassAI = true
	cfg.Global.StrictVPNBypassAll = false
	optsAI, err := CompileSingBoxOptions(cfg, CompileContext{
		PhysicalInterface: "Ethernet",
		HasExternalVPN:    true,
	})
	if err != nil {
		t.Fatalf("CompileSingBoxOptions AI bypass failed: %v", err)
	}
	tunOpts := optsAI.Inbounds[0].Options.(*option.TunInboundOptions)
	if tunOpts.StrictRoute {
		t.Fatal("expected StrictRoute=false when HasExternalVPN=true to avoid conflicting with external VPN")
	}
	var foundNormal, foundDirectNIC bool
	for _, ob := range optsAI.Outbounds {
		if ob.Tag == "out-p1" {
			foundNormal = true
			if v, ok := ob.Options.(*option.VLESSOutboundOptions); !ok || v.BindInterface != "" {
				t.Fatalf("expected out-p1 to stay unbound for non-AI rule, got %+v", ob.Options)
			}
		}
		if ob.Tag == "out-p1-directnic" {
			foundDirectNIC = true
			v, ok := ob.Options.(*option.VLESSOutboundOptions)
			if !ok || v.BindInterface != "Ethernet" {
				t.Fatalf("expected out-p1-directnic BindInterface=Ethernet, got %+v", ob.Options)
			}
			if v.DomainResolver == nil || v.DomainResolver.Server != "dns-physical" {
				t.Fatalf("expected out-p1-directnic DomainResolver=dns-physical, got %+v", v.DomainResolver)
			}
		}
	}
	if !foundNormal || !foundDirectNIC {
		t.Fatalf("expected both out-p1 (%v) and out-p1-directnic (%v) when sharing outbound", foundNormal, foundDirectNIC)
	}
	if _, err := optsAI.MarshalJSONContext(include.Context(context.Background())); err != nil {
		t.Fatalf("MarshalJSONContext AI bypass failed: %v", err)
	}

	// 2. All proxy rules strict bypass
	cfg.Global.StrictVPNBypassAll = true
	optsAll, err := CompileSingBoxOptions(cfg, CompileContext{
		PhysicalInterface: "Ethernet",
		HasExternalVPN:    true,
	})
	if err != nil {
		t.Fatalf("CompileSingBoxOptions All bypass failed: %v", err)
	}
	for _, ob := range optsAll.Outbounds {
		if ob.Tag == "out-p1-directnic" {
			t.Fatal("did not expect duplicate -directnic outbound when StrictVPNBypassAll=true")
		}
		if ob.Tag == "out-p1" {
			v := ob.Options.(*option.VLESSOutboundOptions)
			if v.BindInterface != "Ethernet" {
				t.Fatalf("expected out-p1 BindInterface=Ethernet, got %q", v.BindInterface)
			}
		}
	}

	// 3. Both off
	cfg.Global.StrictVPNBypassAI = false
	cfg.Global.StrictVPNBypassAll = false
	optsOff, err := CompileSingBoxOptions(cfg, CompileContext{
		PhysicalInterface: "Ethernet",
		HasExternalVPN:    false,
	})
	if err != nil {
		t.Fatalf("CompileSingBoxOptions bypass off failed: %v", err)
	}
	for _, ob := range optsOff.Outbounds {
		if ob.Tag == "out-p1" {
			if v := ob.Options.(*option.VLESSOutboundOptions); v.BindInterface != "" {
				t.Fatalf("expected empty BindInterface when both checkboxes off, got %q", v.BindInterface)
			}
		}
	}
}
