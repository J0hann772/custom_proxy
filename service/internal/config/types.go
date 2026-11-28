package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const CurrentSchemaVersion = 1

type GlobalConfig struct {
	AutoStartWindows      bool   `json:"auto_start_windows"`
	AutoReconnectOnBoot   bool   `json:"auto_reconnect_on_boot"`
	ProxyEnabled          bool   `json:"proxy_enabled"`
	StrictKillSwitch      bool   `json:"strict_kill_switch"`
	StrictVPNBypassAI     bool   `json:"strict_vpn_bypass_ai"`
	StrictVPNBypassAll    bool   `json:"strict_vpn_bypass_all"`
	BlockIPv6OnProxy      bool   `json:"block_ipv6_on_proxy"`
	BlockSTUNWebRTC       bool   `json:"block_stun_webrtc"`
	FakeIPEnabled         bool   `json:"fake_ip_enabled"`
	DefaultHoldTimeoutSec int    `json:"default_hold_timeout_sec"`
	MaxHeldConnections    int    `json:"max_held_connections"`
	TunInterfaceName      string `json:"tun_interface_name"`
	TunAddress            string `json:"tun_address"`
	RemoteDNS             string `json:"remote_dns"`
	DirectDNS             string `json:"direct_dns"`
}

func DefaultGlobalConfig() GlobalConfig {
	return GlobalConfig{
		AutoStartWindows:      false,
		AutoReconnectOnBoot:   true,
		ProxyEnabled:          false,
		StrictKillSwitch:      true,
		StrictVPNBypassAI:     true,
		StrictVPNBypassAll:    false,
		BlockIPv6OnProxy:      true,
		BlockSTUNWebRTC:       true,
		FakeIPEnabled:         true,
		DefaultHoldTimeoutSec: 25,
		MaxHeldConnections:    256,
		TunInterfaceName:      "CustomProxy",
		TunAddress:            "172.19.0.1/30",
		RemoteDNS:             "https://1.1.1.1/dns-query",
		DirectDNS:             "local",
	}
}

type Subscription struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	URL                 string    `json:"url"`
	UpdateIntervalHours int       `json:"update_interval_hours"`
	LastUpdated         time.Time `json:"last_updated,omitempty"`
	UploadBytes         int64     `json:"upload_bytes,omitempty"`
	DownloadBytes       int64     `json:"download_bytes,omitempty"`
	TotalBytes          int64     `json:"total_bytes,omitempty"`
	ExpireUnix          int64     `json:"expire_unix,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
}

type OutboundType string

const (
	OutboundSOCKS5      OutboundType = "socks5"
	OutboundHTTP        OutboundType = "http"
	OutboundHTTPS       OutboundType = "https"
	OutboundVLESS       OutboundType = "vless"
	OutboundVMess       OutboundType = "vmess"
	OutboundTrojan      OutboundType = "trojan"
	OutboundShadowsocks OutboundType = "shadowsocks"
	OutboundHysteria2   OutboundType = "hysteria2"
	OutboundTUIC        OutboundType = "tuic"
	OutboundWireGuard   OutboundType = "wireguard"
)

type OutboundDiagnostics struct {
	LastChecked    time.Time `json:"last_checked,omitempty"`
	Reachable      bool      `json:"reachable"`
	AuthOK         bool      `json:"auth_ok"`
	LatencyMs      int64     `json:"latency_ms,omitempty"`
	DownloadMbps   float64   `json:"download_mbps,omitempty"`
	UploadMbps     float64   `json:"upload_mbps,omitempty"`
	ExitIP         string    `json:"exit_ip,omitempty"`
	ExitIPv6       string    `json:"exit_ipv6,omitempty"`
	Country        string    `json:"country,omitempty"`
	CountryCode    string    `json:"country_code,omitempty"`
	City           string    `json:"city,omitempty"`
	ASN            string    `json:"asn,omitempty"`
	ISP            string    `json:"isp,omitempty"`
	ReverseDNS     string    `json:"reverse_dns,omitempty"`
	NetworkKind    string    `json:"network_kind,omitempty"` // residential | mobile | datacenter | unknown
	AIStatus       map[string]string `json:"ai_status,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
}

type OutboundProfile struct {
	ID             string              `json:"id"`
	Name           string              `json:"name"`
	Type           OutboundType        `json:"type"`
	Host           string              `json:"host"`
	Port           uint16              `json:"port"`
	Username       string              `json:"username,omitempty"`
	Password       string              `json:"password,omitempty"`       // decrypted in memory; redacted for IPC
	PasswordDPAPI  string              `json:"password_dpapi,omitempty"` // persisted on disk
	Secret         string              `json:"secret,omitempty"`         // UUID / SS key / Trojan pass / WG private key
	SecretDPAPI    string              `json:"secret_dpapi,omitempty"`
	RawURI         string              `json:"raw_uri,omitempty"`
	RawURIDPAPI    string              `json:"raw_uri_dpapi,omitempty"`
	SubscriptionID string              `json:"subscription_id,omitempty"`
	Params         map[string]string   `json:"params,omitempty"`
	UDPOverTCP     bool                `json:"udp_over_tcp,omitempty"`
	AllowQUIC      bool                `json:"allow_quic,omitempty"`
	Diagnostics    OutboundDiagnostics `json:"diagnostics,omitempty"`
}

type AppMatchType string

const (
	MatchExactPath       AppMatchType = "exact_path"
	MatchGlobPath        AppMatchType = "glob_path"
	MatchFolderRecursive AppMatchType = "folder_recursive"
	MatchProcessName     AppMatchType = "process_name"
	MatchMSIXFamily      AppMatchType = "msix_family"
)

type AppMatchItem struct {
	MatchType AppMatchType `json:"match_type"`
	Value     string       `json:"value"`
	Label     string       `json:"label,omitempty"`
	AutoChild bool         `json:"auto_child,omitempty"`
}

type RuleApps struct {
	Mode            string         `json:"mode"` // any | match_list | preset_group
	IncludeChildren bool           `json:"include_children,omitempty"`
	PresetIDs       []string       `json:"preset_ids,omitempty"`
	Items           []AppMatchItem `json:"items,omitempty"`
	IgnoredChildren []string       `json:"ignored_children,omitempty"`
}

type RuleTargets struct {
	Any            bool     `json:"any,omitempty"`
	AIPack         string   `json:"ai_pack,omitempty"`
	Domains        []string `json:"domains,omitempty"`
	DomainSuffixes []string `json:"domain_suffixes,omitempty"`
	IPCIDRs        []string `json:"ip_cidrs,omitempty"`
	Ports          []uint16 `json:"ports,omitempty"`
}

type ActionType string

const (
	ActionProxy  ActionType = "proxy"
	ActionDirect ActionType = "direct"
	ActionBlock  ActionType = "block"
)

type RuleAction struct {
	Type           ActionType `json:"type"`
	OutboundID     string     `json:"outbound_id,omitempty"`
	FreezeOnDrop   bool       `json:"freeze_on_drop,omitempty"`
	HoldTimeoutSec int        `json:"hold_timeout_sec,omitempty"`
}

type RoutingRule struct {
	ID      string      `json:"id"`
	Source  string      `json:"source"` // ai_card | custom | system
	Name    string      `json:"name"`
	Enabled bool        `json:"enabled"`
	Apps    RuleApps    `json:"apps"`
	Targets RuleTargets `json:"targets"`
	Action  RuleAction  `json:"action"`
}

type AppConfig struct {
	Version       int               `json:"version"`
	Global        GlobalConfig      `json:"global"`
	Subscriptions []Subscription    `json:"subscriptions"`
	Outbounds     []OutboundProfile `json:"outbounds"`
	Rules         []RoutingRule     `json:"rules"`
}

func DefaultAppConfig() AppConfig {
	return AppConfig{
		Version:       CurrentSchemaVersion,
		Global:        DefaultGlobalConfig(),
		Subscriptions: []Subscription{},
		Outbounds:     []OutboundProfile{},
		Rules: []RoutingRule{
			{
				ID:      "ai-antigravity2",
				Source:  "ai_card",
				Name:    "Antigravity 2.0",
				Enabled: false,
				Apps: RuleApps{
					Mode:            "match_list",
					IncludeChildren: true,
					Items: []AppMatchItem{
						{MatchType: MatchGlobPath, Value: `%LOCALAPPDATA%\Programs\antigravity\Antigravity.exe`, Label: "Antigravity.exe"},
						{MatchType: MatchGlobPath, Value: `%LOCALAPPDATA%\Programs\antigravity\resources\bin\language_server.exe`, Label: "language_server.exe"},
						{MatchType: MatchProcessName, Value: "gemini.exe", Label: "gemini.exe"},
					},
				},
				Targets: RuleTargets{Any: true},
				Action:  RuleAction{Type: ActionProxy, FreezeOnDrop: true, HoldTimeoutSec: 25},
			},
			{
				ID:      "ai-claude",
				Source:  "ai_card",
				Name:    "Claude (в браузерах)",
				Enabled: false,
				Apps:    RuleApps{Mode: "any"},
				Targets: RuleTargets{AIPack: "anthropic_claude"},
				Action:  RuleAction{Type: ActionProxy, FreezeOnDrop: true, HoldTimeoutSec: 25},
			},
			{
				ID:      "ai-claude-apps",
				Source:  "ai_card",
				Name:    "Claude (приложения)",
				Enabled: false,
				Apps: RuleApps{
					Mode:            "match_list",
					IncludeChildren: true,
					Items: []AppMatchItem{
						{MatchType: MatchGlobPath, Value: `%LOCALAPPDATA%\AnthropicClaude\app-*\claude.exe`, Label: "Claude Desktop"},
						{MatchType: MatchGlobPath, Value: `%USERPROFILE%\.local\bin\claude.exe`, Label: "Claude Code CLI"},
						{MatchType: MatchProcessName, Value: "claude.exe", Label: "claude.exe"},
					},
				},
				Targets: RuleTargets{Any: true},
				Action:  RuleAction{Type: ActionProxy, FreezeOnDrop: true, HoldTimeoutSec: 25},
			},
			{
				ID:      "ai-chatgpt",
				Source:  "ai_card",
				Name:    "ChatGPT (в браузерах)",
				Enabled: false,
				Apps:    RuleApps{Mode: "any"},
				Targets: RuleTargets{AIPack: "openai_chatgpt"},
				Action:  RuleAction{Type: ActionProxy, FreezeOnDrop: true, HoldTimeoutSec: 25},
			},
			{
				ID:      "ai-gemini",
				Source:  "ai_card",
				Name:    "Google Gemini (в браузерах)",
				Enabled: false,
				Apps:    RuleApps{Mode: "any"},
				Targets: RuleTargets{AIPack: "google_gemini"},
				Action:  RuleAction{Type: ActionProxy, FreezeOnDrop: true, HoldTimeoutSec: 25},
			},
			{
				ID:      "ai-cursor",
				Source:  "ai_card",
				Name:    "Cursor IDE",
				Enabled: false,
				Apps: RuleApps{
					Mode:            "match_list",
					IncludeChildren: true,
					Items: []AppMatchItem{
						{MatchType: MatchGlobPath, Value: `%LOCALAPPDATA%\Programs\cursor\Cursor.exe`, Label: "Cursor IDE"},
					},
				},
				Targets: RuleTargets{Any: true},
				Action:  RuleAction{Type: ActionProxy, FreezeOnDrop: true, HoldTimeoutSec: 25},
			},
			{
				ID:      "default-direct",
				Source:  "system",
				Name:    "Остальной трафик (напрямую)",
				Enabled: true,
				Apps:    RuleApps{Mode: "any"},
				Targets: RuleTargets{Any: true},
				Action:  RuleAction{Type: ActionDirect},
			},
		},
	}
}

func DefaultDataDir() string {
	progData := os.Getenv("ProgramData")
	if progData == "" {
		progData = `C:\ProgramData`
	}
	return filepath.Join(progData, "CustomProxy")
}

// SealSecrets encrypts plaintext credentials via Windows DPAPI and clears plaintext fields prior to disk write.
func (c *AppConfig) SealSecrets() error {
	for i := range c.Outbounds {
		o := &c.Outbounds[i]
		if o.Password != "" && o.Password != "***" {
			enc, err := ProtectString(o.Password)
			if err != nil {
				return fmt.Errorf("protect outbound %s password: %w", o.ID, err)
			}
			o.PasswordDPAPI = enc
		}
		o.Password = ""
		if o.Secret != "" && o.Secret != "***" {
			enc, err := ProtectString(o.Secret)
			if err != nil {
				return fmt.Errorf("protect outbound %s secret: %w", o.ID, err)
			}
			o.SecretDPAPI = enc
		}
		o.Secret = ""
		if o.RawURI != "" && o.RawURI != "***" {
			enc, err := ProtectString(o.RawURI)
			if err != nil {
				return fmt.Errorf("protect outbound %s raw_uri: %w", o.ID, err)
			}
			o.RawURIDPAPI = enc
		}
		o.RawURI = ""
	}
	return nil
}

// UnsealSecrets decrypts DPAPI-protected credentials into memory inside the privileged service.
func (c *AppConfig) UnsealSecrets() error {
	for i := range c.Outbounds {
		o := &c.Outbounds[i]
		if o.PasswordDPAPI != "" {
			plain, err := UnprotectString(o.PasswordDPAPI)
			if err != nil {
				return fmt.Errorf("unprotect outbound %s password: %w", o.ID, err)
			}
			o.Password = plain
		}
		if o.SecretDPAPI != "" {
			plain, err := UnprotectString(o.SecretDPAPI)
			if err != nil {
				return fmt.Errorf("unprotect outbound %s secret: %w", o.ID, err)
			}
			o.Secret = plain
		}
		if o.RawURIDPAPI != "" {
			plain, err := UnprotectString(o.RawURIDPAPI)
			if err != nil {
				return fmt.Errorf("unprotect outbound %s raw_uri: %w", o.ID, err)
			}
			o.RawURI = plain
		}
	}
	return nil
}

// RedactedCopy returns a safe copy for UI/IPC transmission without exposing plaintext secrets or DPAPI blobs.
func (c AppConfig) RedactedCopy() AppConfig {
	out := c
	out.Outbounds = make([]OutboundProfile, len(c.Outbounds))
	for i, o := range c.Outbounds {
		cp := o
		if cp.Password != "" || cp.PasswordDPAPI != "" {
			cp.Password = "***"
		}
		if cp.Secret != "" || cp.SecretDPAPI != "" {
			cp.Secret = "***"
		}
		if cp.RawURI != "" || cp.RawURIDPAPI != "" {
			cp.RawURI = "***"
		}
		cp.PasswordDPAPI = ""
		cp.SecretDPAPI = ""
		cp.RawURIDPAPI = ""
		out.Outbounds[i] = cp
	}
	return out
}

func LoadConfig(path string) (AppConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg := DefaultAppConfig()
			return cfg, nil
		}
		return AppConfig{}, err
	}
	cfg := AppConfig{
		Global: DefaultGlobalConfig(),
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return AppConfig{}, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Version == 0 {
		cfg.Version = CurrentSchemaVersion
	}
	if cfg.Global.DefaultHoldTimeoutSec <= 0 {
		cfg.Global.DefaultHoldTimeoutSec = 25
	}
	if cfg.Global.MaxHeldConnections <= 0 {
		cfg.Global.MaxHeldConnections = 256
	}
	if cfg.Global.TunInterfaceName == "" {
		cfg.Global.TunInterfaceName = "CustomProxy"
	}
	if cfg.Global.TunAddress == "" {
		cfg.Global.TunAddress = "172.19.0.1/30"
	}
	if cfg.Global.RemoteDNS == "" {
		cfg.Global.RemoteDNS = "https://1.1.1.1/dns-query"
	}
	if err := cfg.UnsealSecrets(); err != nil {
		return AppConfig{}, err
	}
	migrateLegacyRules(&cfg)
	return cfg, nil
}

func migrateLegacyRules(cfg *AppConfig) {
	hasAG2 := false
	hasClaudeApps := false
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		switch r.ID {
		case "ai-antigravity2":
			hasAG2 = true
			r.Source = "ai_card"
			if r.Name == "Для Antigravity 2.0" {
				r.Name = "Antigravity 2.0"
			}
		case "ai-claude-apps":
			hasClaudeApps = true
			r.Source = "ai_card"
		case "ai-claude":
			if r.Name == "Claude (Web + API)" {
				r.Name = "Claude (в браузерах)"
			}
		case "ai-chatgpt":
			if r.Name == "ChatGPT (OpenAI)" {
				r.Name = "ChatGPT (в браузерах)"
			}
		case "ai-gemini":
			if r.Name == "Google Gemini & AI Studio" {
				r.Name = "Google Gemini (в браузерах)"
			}
		case "default-direct":
			if r.Name == "Default (Direct)" {
				r.Name = "Остальной трафик (напрямую)"
			}
		}
		// Upgrade manually added single Antigravity.exe rule into explicit Antigravity 2.0 card/rule
		if r.Source == "custom" && (strings.EqualFold(r.Name, "Antigravity.exe") || r.Name == "Для Antigravity 2.0" || r.Name == "Antigravity 2.0") {
			r.ID = "ai-antigravity2"
			r.Source = "ai_card"
			r.Name = "Antigravity 2.0"
			r.Apps.IncludeChildren = true
			ensureItem := func(mt AppMatchType, val, lbl string) {
				for _, it := range r.Apps.Items {
					if strings.EqualFold(it.Value, val) || strings.EqualFold(it.Label, lbl) {
						return
					}
				}
				r.Apps.Items = append(r.Apps.Items, AppMatchItem{MatchType: mt, Value: val, Label: lbl})
			}
			ensureItem(MatchGlobPath, `%LOCALAPPDATA%\Programs\antigravity\resources\bin\language_server.exe`, "language_server.exe")
			ensureItem(MatchProcessName, "gemini.exe", "gemini.exe")
			hasAG2 = true
		}
	}
	defaults := DefaultAppConfig().Rules
	if !hasClaudeApps {
		for _, d := range defaults {
			if d.ID == "ai-claude-apps" {
				// Insert right after ai-claude if found, otherwise near top
				inserted := false
				for idx, r := range cfg.Rules {
					if r.ID == "ai-claude" {
						next := append([]RoutingRule{}, cfg.Rules[:idx+1]...)
						next = append(next, d)
						next = append(next, cfg.Rules[idx+1:]...)
						cfg.Rules = next
						inserted = true
						break
					}
				}
				if !inserted {
					cfg.Rules = append([]RoutingRule{d}, cfg.Rules...)
				}
				break
			}
		}
	}
	if !hasAG2 {
		cfg.Rules = append([]RoutingRule{defaults[0]}, cfg.Rules...)
	}
}

func SaveConfig(path string, cfg AppConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	toSave := cfg
	toSave.Outbounds = append([]OutboundProfile(nil), cfg.Outbounds...)
	if err := toSave.SealSecrets(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(toSave, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c AppConfig) FindOutbound(id string) (OutboundProfile, bool) {
	for _, o := range c.Outbounds {
		if o.ID == id {
			return o, true
		}
	}
	return OutboundProfile{}, false
}

func (c *AppConfig) UpsertOutbound(profile OutboundProfile) {
	for i := range c.Outbounds {
		if c.Outbounds[i].ID == profile.ID {
			if profile.Password == "***" {
				profile.Password = c.Outbounds[i].Password
				profile.PasswordDPAPI = c.Outbounds[i].PasswordDPAPI
			}
			if profile.Secret == "***" {
				profile.Secret = c.Outbounds[i].Secret
				profile.SecretDPAPI = c.Outbounds[i].SecretDPAPI
			}
			if profile.RawURI == "***" {
				profile.RawURI = c.Outbounds[i].RawURI
				profile.RawURIDPAPI = c.Outbounds[i].RawURIDPAPI
			}
			c.Outbounds[i] = profile
			return
		}
	}
	c.Outbounds = append(c.Outbounds, profile)
}

func (c *AppConfig) Validate() error {
	outbounds := make(map[string]struct{}, len(c.Outbounds))
	for _, o := range c.Outbounds {
		if strings.TrimSpace(o.ID) == "" {
			return errors.New("outbound id cannot be empty")
		}
		outbounds[o.ID] = struct{}{}
	}
	for _, r := range c.Rules {
		if r.Enabled && r.Action.Type == ActionProxy && r.Action.OutboundID != "" {
			if _, ok := outbounds[r.Action.OutboundID]; !ok {
				return fmt.Errorf("rule %q references missing outbound %q", r.Name, r.Action.OutboundID)
			}
		}
	}
	return nil
}
