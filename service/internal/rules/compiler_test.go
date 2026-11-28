package rules

import (
	"context"
	"os"
	"regexp"
	"testing"

	"custom-proxy/service/internal/config"

	"github.com/sagernet/sing-box/include"
	sblog "github.com/sagernet/sing-box/log"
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
