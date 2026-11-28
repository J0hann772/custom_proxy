package rules

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"custom-proxy/service/internal/config"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// CompileContext provides runtime environment resolutions for rule compilation.
type CompileContext struct {
	AIPacks           []AIPack
	ResolvedMSIXPaths map[string][]string // msix_family -> executable paths
	ChildProcessPaths map[string][]string // rule ID -> discovered child exe paths
	BrowserPresets    map[string][]string // preset ID -> process names (e.g. "browsers_all")
	ChildRuleSetDir   string              // optional directory for hot-reloaded child-process LocalRuleSets
	PhysicalInterface string              // active physical NIC name for strict VPN bypass
	HasExternalVPN    bool                // true when another VPN adapter is active concurrently
	DisableAutoRoute  bool                // useful in dry-run / unit tests
}

var safeRuleTagRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// ChildRuleSetTag returns the sing-box RuleSet tag for a rule's dynamically discovered child processes.
func ChildRuleSetTag(ruleID string) string {
	clean := safeRuleTagRe.ReplaceAllString(ruleID, "_")
	if clean == "" {
		clean = "rule"
	}
	return "children-" + clean
}

// ChildRuleSetPath returns the JSON rule-set path for a rule's child processes.
func ChildRuleSetPath(dir, ruleID string) string {
	return filepath.Join(dir, ChildRuleSetTag(ruleID)+".json")
}

// WriteChildRuleSetFile writes a sing-box local rule-set JSON containing exact child executable paths.
// When childPaths is empty, a sentinel impossible path is written so the rule-set remains valid and keeps
// ContainsProcessRule enabled for live zero-downtime updates via fswatch.
func WriteChildRuleSetFile(dir, ruleID string, childPaths []string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	seen := make(map[string]struct{}, len(childPaths))
	list := make([]string, 0, len(childPaths))
	for _, p := range childPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		key := strings.ToLower(p)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		list = append(list, p)
	}
	if len(list) == 0 {
		list = []string{`C:\__customproxy_no_child__`}
	}
	rs := option.PlainRuleSetCompat{
		Version: C.RuleSetVersion3,
		Options: option.PlainRuleSet{
			Rules: []option.HeadlessRule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultHeadlessRule{
						ProcessPath: badoption.Listable[string](list),
					},
				},
			},
		},
	}
	data, err := rs.MarshalJSON()
	if err != nil {
		return "", err
	}
	target := ChildRuleSetPath(dir, ruleID)
	if err := os.WriteFile(target, data, 0o600); err != nil {
		return "", err
	}
	return target, nil
}

func DefaultBrowserPresets() map[string][]string {
	return map[string][]string{
		"browsers_all": {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "arc.exe"},
	}
}

// CompileSingBoxOptions converts AppConfig into sing-box v1.14 option.Options.
func CompileSingBoxOptions(cfg config.AppConfig, cctx CompileContext) (option.Options, error) {
	if len(cctx.AIPacks) == 0 {
		packs, err := LoadBuiltinAIPacks()
		if err != nil {
			return option.Options{}, err
		}
		cctx.AIPacks = packs
	}
	if len(cctx.BrowserPresets) == 0 {
		cctx.BrowserPresets = DefaultBrowserPresets()
	}

	tunPrefix, err := netip.ParsePrefix(cfg.Global.TunAddress)
	if err != nil {
		tunPrefix = netip.MustParsePrefix("172.19.0.1/30")
	}

	inbounds := []option.Inbound{
		{
			Type: C.TypeTun,
			Tag:  "tun-in",
			Options: &option.TunInboundOptions{
				InterfaceName: cfg.Global.TunInterfaceName,
				Address:       badoption.Listable[netip.Prefix]{tunPrefix},
				AutoRoute:     !cctx.DisableAutoRoute,
				StrictRoute:   !cctx.DisableAutoRoute && !cctx.HasExternalVPN,
				Stack:         "gvisor",
			},
		},
	}

	outbounds := []option.Outbound{
		{
			Type:    C.TypeDirect,
			Tag:     "direct",
			Options: &option.DirectOutboundOptions{},
		},
	}
	var endpoints []option.Endpoint

	physicalIF := strings.TrimSpace(cctx.PhysicalInterface)
	anyBypass := (cfg.Global.StrictVPNBypassAI || cfg.Global.StrictVPNBypassAll) && physicalIF != ""

	normalNeeded := map[string]bool{}
	bypassNeeded := map[string]bool{}
	for _, r := range cfg.Rules {
		if !r.Enabled || r.Action.Type != config.ActionProxy || r.Action.OutboundID == "" {
			continue
		}
		if anyBypass && ruleUsesVPNBypass(cfg.Global, r) {
			bypassNeeded[r.Action.OutboundID] = true
		} else {
			normalNeeded[r.Action.OutboundID] = true
		}
	}

	outboundTagMap := map[string]string{}
	bypassOutboundTagMap := map[string]string{}
	firstProxyTag := ""
	firstBypassTag := ""

	addProfileOutbound := func(prof config.OutboundProfile, tag, bindIF string) error {
		if prof.Type == config.OutboundWireGuard {
			ep, epErr := profileToWireGuardEndpoint(prof, tag, bindIF)
			if epErr != nil {
				return fmt.Errorf("wireguard %s: %w", prof.Name, epErr)
			}
			endpoints = append(endpoints, ep)
			return nil
		}
		ob, obErr := profileToOutbound(prof, tag, bindIF)
		if obErr != nil {
			return fmt.Errorf("outbound %s: %w", prof.Name, obErr)
		}
		outbounds = append(outbounds, ob)
		return nil
	}

	for _, prof := range cfg.Outbounds {
		needNorm := normalNeeded[prof.ID]
		needBypass := bypassNeeded[prof.ID]
		if !needNorm && !needBypass {
			continue
		}
		baseTag := "out-" + prof.ID
		if needBypass && !needNorm {
			if err := addProfileOutbound(prof, baseTag, physicalIF); err != nil {
				return option.Options{}, err
			}
			bypassOutboundTagMap[prof.ID] = baseTag
			outboundTagMap[prof.ID] = baseTag
			if firstBypassTag == "" {
				firstBypassTag = baseTag
			}
			if firstProxyTag == "" {
				firstProxyTag = baseTag
			}
			continue
		}
		if needNorm {
			if err := addProfileOutbound(prof, baseTag, ""); err != nil {
				return option.Options{}, err
			}
			outboundTagMap[prof.ID] = baseTag
			if firstProxyTag == "" {
				firstProxyTag = baseTag
			}
		}
		if needBypass {
			bypassTag := baseTag + "-directnic"
			if err := addProfileOutbound(prof, bypassTag, physicalIF); err != nil {
				return option.Options{}, err
			}
			bypassOutboundTagMap[prof.ID] = bypassTag
			if firstBypassTag == "" {
				firstBypassTag = bypassTag
			}
		}
	}

	// DNS setup (sing-box 1.14 new DNS server formats)
	dnsServers := []option.DNSServerOptions{
		{
			Type:    C.DNSTypeLocal,
			Tag:     "dns-direct",
			Options: &option.LocalDNSServerOptions{},
		},
	}
	if anyBypass {
		dnsServers = append(dnsServers, option.DNSServerOptions{
			Type: C.DNSTypeLocal,
			Tag:  "dns-physical",
			Options: &option.LocalDNSServerOptions{
				RawLocalDNSServerOptions: option.RawLocalDNSServerOptions{
					DialerOptions: option.DialerOptions{
						AbstractDialerOptions: option.AbstractDialerOptions{
							BindInterface: physicalIF,
						},
					},
				},
			},
		})
	}

	buildRemoteDNS := func(tag, detour string) option.DNSServerOptions {
		opts := &option.RemoteHTTPSDNSServerOptions{
			RemoteTLSDNSServerOptions: option.RemoteTLSDNSServerOptions{
				RemoteDNSServerOptions: option.RemoteDNSServerOptions{
					DNSServerAddressOptions: option.DNSServerAddressOptions{
						Server:     "1.1.1.1",
						ServerPort: 443,
					},
				},
			},
			Path: "/dns-query",
		}
		if detour != "" {
			opts.Detour = detour
		}
		return option.DNSServerOptions{
			Type:    C.DNSTypeHTTPS,
			Tag:     tag,
			Options: opts,
		}
	}
	dnsServers = append(dnsServers, buildRemoteDNS("dns-remote", firstProxyTag))
	remoteBypassDNSTag := "dns-remote"
	if anyBypass && firstBypassTag != "" && firstBypassTag != firstProxyTag {
		remoteBypassDNSTag = "dns-remote-directnic"
		dnsServers = append(dnsServers, buildRemoteDNS(remoteBypassDNSTag, firstBypassTag))
	}

	if cfg.Global.FakeIPEnabled {
		fakeRange := badoption.Prefix(netip.MustParsePrefix("198.18.0.0/15"))
		dnsServers = append(dnsServers, option.DNSServerOptions{
			Type: C.DNSTypeFakeIP,
			Tag:  "dns-fakeip",
			Options: &option.FakeIPDNSServerOptions{
				Inet4Range: &fakeRange,
			},
		})
	}

	var dnsRules []option.DNSRule
	var routeRules []option.Rule
	var routeRuleSets []option.RuleSet

	// Sniff and hijack DNS first
	routeRules = append(routeRules,
		option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeSniff,
				},
			},
		},
		option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					Protocol: badoption.Listable[string]{"dns"},
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeHijackDNS,
				},
			},
		},
	)

	for _, r := range cfg.Rules {
		if !r.Enabled {
			continue
		}
		// Skip unconfigured AI cards (no outbound selected yet)
		if r.Action.Type == config.ActionProxy && r.Action.OutboundID == "" {
			continue
		}

		childTag := ""
		if cctx.ChildRuleSetDir != "" && r.Apps.IncludeChildren && r.Apps.Mode != "any" && r.Apps.Mode != "" {
			childTag = ChildRuleSetTag(r.ID)
			initialChildren := append([]string(nil), cctx.ChildProcessPaths[r.ID]...)
			for _, it := range r.Apps.Items {
				if it.AutoChild && it.MatchType == config.MatchExactPath && it.Value != "" {
					initialChildren = append(initialChildren, ExpandWindowsEnv(it.Value))
				}
			}
			rsPath, rsErr := WriteChildRuleSetFile(cctx.ChildRuleSetDir, r.ID, initialChildren)
			if rsErr != nil {
				return option.Options{}, fmt.Errorf("write child rule-set for %s: %w", r.Name, rsErr)
			}
			routeRuleSets = append(routeRuleSets, option.RuleSet{
				Type:   C.RuleSetTypeLocal,
				Tag:    badoption.Listable[string]{childTag},
				Format: C.RuleSetFormatSource,
				LocalOptions: option.LocalRuleSet{
					Path: rsPath,
				},
			})
		}

		// Optional STUN / WebRTC leak guard for proxied apps
		if cfg.Global.BlockSTUNWebRTC && r.Action.Type == config.ActionProxy && r.Apps.Mode != "any" {
			stunRaw := option.RawDefaultRule{}
			applyAppMatchers(&stunRaw, r, cctx)
			stunRaw.Protocol = badoption.Listable[string]{"stun"}
			routeRules = append(routeRules, option.Rule{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: stunRaw,
					RuleAction: option.RuleAction{
						Action: C.RuleActionTypeReject,
					},
				},
			})
			if childTag != "" {
				routeRules = append(routeRules, option.Rule{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							RuleSet:  badoption.Listable[string]{childTag},
							Protocol: badoption.Listable[string]{"stun"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeReject,
						},
					},
				})
			}
		}

		raw := option.RawDefaultRule{}
		applyAppMatchers(&raw, r, cctx)
		if err := applyTargetMatchers(&raw, r, cctx); err != nil {
			return option.Options{}, err
		}

		var childRaw option.RawDefaultRule
		if childTag != "" {
			childRaw.RuleSet = badoption.Listable[string]{childTag}
			if err := applyTargetMatchers(&childRaw, r, cctx); err != nil {
				return option.Options{}, err
			}
		}

		// Block IPv6 for proxied traffic when configured
		if cfg.Global.BlockIPv6OnProxy && r.Action.Type == config.ActionProxy {
			ipv6Raw := raw
			ipv6Raw.IPVersion = 6
			routeRules = append(routeRules, option.Rule{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: ipv6Raw,
					RuleAction: option.RuleAction{
						Action: C.RuleActionTypeReject,
					},
				},
			})
			if childTag != "" {
				childIPv6 := childRaw
				childIPv6.IPVersion = 6
				routeRules = append(routeRules, option.Rule{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: childIPv6,
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeReject,
						},
					},
				})
			}
		}

		var action option.RuleAction
		switch r.Action.Type {
		case config.ActionDirect:
			action = option.RuleAction{
				Action: C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{
					Outbound: "direct",
				},
			}
		case config.ActionBlock:
			action = option.RuleAction{
				Action: C.RuleActionTypeReject,
			}
		case config.ActionProxy:
			useBypass := anyBypass && ruleUsesVPNBypass(cfg.Global, r)
			var tag string
			var ok bool
			if useBypass {
				tag, ok = bypassOutboundTagMap[r.Action.OutboundID]
			} else {
				tag, ok = outboundTagMap[r.Action.OutboundID]
			}
			if !ok {
				return option.Options{}, fmt.Errorf("rule %q references unknown outbound %q", r.Name, r.Action.OutboundID)
			}
			action = option.RuleAction{
				Action: C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{
					Outbound: tag,
				},
			}

			// Route DNS for domain-based or app-based proxy rules to FakeIP / Remote DNS
			if len(raw.Domain) > 0 || len(raw.DomainSuffix) > 0 || len(raw.ProcessName) > 0 || len(raw.ProcessPath) > 0 || len(raw.ProcessPathRegex) > 0 || childTag != "" {
				dnsTarget := "dns-remote"
				if useBypass {
					dnsTarget = remoteBypassDNSTag
				}
				if cfg.Global.FakeIPEnabled {
					dnsTarget = "dns-fakeip"
				}
				dnsRules = append(dnsRules, option.DNSRule{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultDNSRule{
						RawDefaultDNSRule: option.RawDefaultDNSRule{
							Domain:           raw.Domain,
							DomainSuffix:     raw.DomainSuffix,
							ProcessName:      raw.ProcessName,
							ProcessPath:      raw.ProcessPath,
							ProcessPathRegex: raw.ProcessPathRegex,
						},
						DNSRuleAction: option.DNSRuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.DNSRouteActionOptions{
								Server: dnsTarget,
							},
						},
					},
				})
				if childTag != "" {
					dnsRules = append(dnsRules, option.DNSRule{
						Type: C.RuleTypeDefault,
						DefaultOptions: option.DefaultDNSRule{
							RawDefaultDNSRule: option.RawDefaultDNSRule{
								Domain:       childRaw.Domain,
								DomainSuffix: childRaw.DomainSuffix,
								RuleSet:      badoption.Listable[string]{childTag},
							},
							DNSRuleAction: option.DNSRuleAction{
								Action: C.RuleActionTypeRoute,
								RouteOptions: option.DNSRouteActionOptions{
									Server: dnsTarget,
								},
							},
						},
					})
				}
			}
		}

		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: raw,
				RuleAction:     action,
			},
		})
		if childTag != "" {
			routeRules = append(routeRules, option.Rule{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: childRaw,
					RuleAction:     action,
				},
			})
		}
	}

	dnsStrategy := option.DomainStrategy(0)
	if cfg.Global.BlockIPv6OnProxy {
		// Prefer IPv4 only when IPv6 blocking on proxy is enabled
		dnsStrategy = option.DomainStrategy(1)
	}

	return option.Options{
		Log: &option.LogOptions{
			Level: "info",
		},
		DNS: &option.DNSOptions{
			RawDNSOptions: option.RawDNSOptions{
				Servers: dnsServers,
				Rules:   dnsRules,
				Final:   "dns-direct",
				DNSClientOptions: option.DNSClientOptions{
					Strategy: dnsStrategy,
				},
			},
		},
		Endpoints: endpoints,
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Route: &option.RouteOptions{
			Rules:               routeRules,
			RuleSet:             routeRuleSets,
			Final:               "direct",
			AutoDetectInterface: !cctx.DisableAutoRoute,
			DefaultDomainResolver: &option.DomainResolveOptions{
				Server: "dns-direct",
			},
		},
	}, nil
}

func applyAppMatchers(raw *option.RawDefaultRule, r config.RoutingRule, cctx CompileContext) {
	switch r.Apps.Mode {
	case "any", "":
		return
	case "preset_group":
		for _, pid := range r.Apps.PresetIDs {
			for _, proc := range cctx.BrowserPresets[pid] {
				raw.ProcessName = append(raw.ProcessName, proc)
			}
		}
	case "match_list", "discovered_or_glob":
		for _, item := range r.Apps.Items {
			if item.AutoChild && !r.Apps.IncludeChildren {
				continue
			}
			expanded := ExpandWindowsEnv(item.Value)
			switch item.MatchType {
			case config.MatchProcessName:
				raw.ProcessName = append(raw.ProcessName, item.Value)
			case config.MatchExactPath:
				raw.ProcessPath = append(raw.ProcessPath, expanded)
			case config.MatchGlobPath:
				if !strings.ContainsAny(expanded, "*?") {
					raw.ProcessPath = append(raw.ProcessPath, expanded)
				} else {
					raw.ProcessPathRegex = append(raw.ProcessPathRegex, GlobToWindowsRegex(expanded))
				}
			case config.MatchFolderRecursive:
				base := strings.TrimSuffix(strings.TrimSuffix(expanded, "**"), `\`)
				raw.ProcessPathRegex = append(raw.ProcessPathRegex, `(?i)^`+regexp.QuoteMeta(base)+`\\.*$`)
			case config.MatchMSIXFamily:
				if paths := cctx.ResolvedMSIXPaths[item.Value]; len(paths) > 0 {
					for _, p := range paths {
						raw.ProcessPath = append(raw.ProcessPath, p)
					}
				} else {
					// Fallback regex matching WindowsApps family prefix
					prefix := strings.Split(item.Value, "_")[0]
					raw.ProcessPathRegex = append(raw.ProcessPathRegex, `(?i)^.*\\WindowsApps\\`+regexp.QuoteMeta(prefix)+`.*$`)
				}
			}
		}
		if r.Apps.IncludeChildren && cctx.ChildRuleSetDir == "" {
			for _, childPath := range cctx.ChildProcessPaths[r.ID] {
				raw.ProcessPath = append(raw.ProcessPath, childPath)
			}
		}
	}
}

func applyTargetMatchers(raw *option.RawDefaultRule, r config.RoutingRule, cctx CompileContext) error {
	if r.Targets.Any {
		return nil
	}
	if r.Targets.AIPack != "" {
		pack, ok := FindAIPack(cctx.AIPacks, r.Targets.AIPack)
		if !ok {
			return fmt.Errorf("unknown ai_pack %q in rule %q", r.Targets.AIPack, r.Name)
		}
		raw.DomainSuffix = append(raw.DomainSuffix, pack.DomainSuffixes...)
		raw.Domain = append(raw.Domain, pack.Domains...)
	}
	if len(r.Targets.Domains) > 0 {
		raw.Domain = append(raw.Domain, r.Targets.Domains...)
	}
	if len(r.Targets.DomainSuffixes) > 0 {
		raw.DomainSuffix = append(raw.DomainSuffix, r.Targets.DomainSuffixes...)
	}
	if len(r.Targets.IPCIDRs) > 0 {
		raw.IPCIDR = append(raw.IPCIDR, r.Targets.IPCIDRs...)
	}
	if len(r.Targets.Ports) > 0 {
		raw.Port = append(raw.Port, r.Targets.Ports...)
	}
	return nil
}

func ruleUsesVPNBypass(g config.GlobalConfig, r config.RoutingRule) bool {
	if r.Action.Type != config.ActionProxy {
		return false
	}
	return g.StrictVPNBypassAll || (g.StrictVPNBypassAI && r.Source == "ai_card")
}

func makeBypassDialerOptions(bindIF string) option.DialerOptions {
	if bindIF == "" {
		return option.DialerOptions{}
	}
	return option.DialerOptions{
		AbstractDialerOptions: option.AbstractDialerOptions{
			BindInterface: bindIF,
			DomainResolver: &option.DomainResolveOptions{
				Server: "dns-physical",
			},
		},
	}
}

func profileToOutbound(p config.OutboundProfile, tag, bindIF string) (option.Outbound, error) {
	if tag == "" {
		tag = "out-" + p.ID
	}
	serverOpts := option.ServerOptions{
		Server:     p.Host,
		ServerPort: p.Port,
	}
	dialerOpts := makeBypassDialerOptions(bindIF)

	switch p.Type {
	case config.OutboundSOCKS5:
		opts := &option.SOCKSOutboundOptions{
			ServerOptions: serverOpts,
			DialerOptions: dialerOpts,
			Version:       "5",
			Username:      p.Username,
			Password:      p.Password,
		}
		if p.UDPOverTCP {
			opts.UDPOverTCP = &option.UDPOverTCPOptions{Enabled: true}
		}
		return option.Outbound{Type: C.TypeSOCKS, Tag: tag, Options: opts}, nil

	case config.OutboundHTTP, config.OutboundHTTPS:
		opts := &option.HTTPOutboundOptions{
			ServerOptions: serverOpts,
			DialerOptions: dialerOpts,
			Username:      p.Username,
			Password:      p.Password,
		}
		if p.Type == config.OutboundHTTPS {
			opts.TLS = &option.OutboundTLSOptions{Enabled: true, ServerName: p.Host}
		}
		return option.Outbound{Type: C.TypeHTTP, Tag: tag, Options: opts}, nil

	case config.OutboundVLESS:
		opts := &option.VLESSOutboundOptions{
			ServerOptions: serverOpts,
			DialerOptions: dialerOpts,
			UUID:          p.Secret,
			Flow:          p.Params["flow"],
		}
		opts.TLS = buildTLSOptions(p)
		opts.Transport = buildTransportOptions(p)
		return option.Outbound{Type: C.TypeVLESS, Tag: tag, Options: opts}, nil

	case config.OutboundTrojan:
		opts := &option.TrojanOutboundOptions{
			ServerOptions: serverOpts,
			DialerOptions: dialerOpts,
			Password:      p.Secret,
		}
		opts.TLS = buildTLSOptions(p)
		opts.Transport = buildTransportOptions(p)
		return option.Outbound{Type: C.TypeTrojan, Tag: tag, Options: opts}, nil

	case config.OutboundShadowsocks:
		method := p.Params["method"]
		if method == "" {
			method = "aes-256-gcm"
		}
		opts := &option.ShadowsocksOutboundOptions{
			ServerOptions: serverOpts,
			DialerOptions: dialerOpts,
			Method:        method,
			Password:      p.Secret,
		}
		return option.Outbound{Type: C.TypeShadowsocks, Tag: tag, Options: opts}, nil

	case config.OutboundHysteria2:
		opts := &option.Hysteria2OutboundOptions{
			ServerOptions: serverOpts,
			DialerOptions: dialerOpts,
			Password:      p.Secret,
		}
		opts.TLS = &option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: firstNonEmpty(p.Params["sni"], p.Host),
			Insecure:   p.Params["insecure"] == "1" || p.Params["insecure"] == "true",
		}
		if obfs := p.Params["obfs"]; obfs != "" {
			opts.Obfs = &option.Hysteria2Obfs{
				Type:     obfs,
				Password: p.Params["obfs-password"],
			}
		}
		return option.Outbound{Type: C.TypeHysteria2, Tag: tag, Options: opts}, nil

	case config.OutboundTUIC:
		opts := &option.TUICOutboundOptions{
			ServerOptions:     serverOpts,
			DialerOptions:     dialerOpts,
			UUID:              firstNonEmpty(p.Secret, p.Username),
			Password:          p.Password,
			CongestionControl: firstNonEmpty(p.Params["congestion_control"], "bbr"),
		}
		opts.TLS = &option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: firstNonEmpty(p.Params["sni"], p.Host),
			Insecure:   p.Params["allow_insecure"] == "1",
		}
		return option.Outbound{Type: C.TypeTUIC, Tag: tag, Options: opts}, nil

	default:
		return option.Outbound{}, fmt.Errorf("unsupported outbound type %q", p.Type)
	}
}

func profileToWireGuardEndpoint(p config.OutboundProfile, tag, bindIF string) (option.Endpoint, error) {
	if tag == "" {
		tag = "out-" + p.ID
	}
	var addrs []netip.Prefix
	for _, raw := range strings.Split(p.Params["address"], ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(raw)
		if err == nil {
			addrs = append(addrs, pfx)
		}
	}
	if len(addrs) == 0 {
		addrs = append(addrs, netip.MustParsePrefix("10.0.0.2/32"))
	}
	var allowed []netip.Prefix
	for _, raw := range strings.Split(p.Params["allowed_ips"], ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			allowed = append(allowed, pfx)
		}
	}
	if len(allowed) == 0 {
		allowed = append(allowed, netip.MustParsePrefix("0.0.0.0/0"))
	}
	mtu := uint32(1420)
	if v, err := strconv.Atoi(p.Params["mtu"]); err == nil && v >= 576 {
		mtu = uint32(v)
	}
	keepalive := uint16(25)
	if v, err := strconv.Atoi(p.Params["keepalive"]); err == nil && v > 0 {
		keepalive = uint16(v)
	}

	return option.Endpoint{
		Type: C.TypeWireGuard,
		Tag:  tag,
		Options: &option.WireGuardEndpointOptions{
			DialerOptions: makeBypassDialerOptions(bindIF),
			MTU:           mtu,
			Address:    addrs,
			PrivateKey: p.Secret,
			Peers: []option.WireGuardPeer{
				{
					Address:                     p.Host,
					Port:                        p.Port,
					PublicKey:                   p.Params["public_key"],
					PreSharedKey:                p.Params["preshared_key"],
					AllowedIPs:                  allowed,
					PersistentKeepaliveInterval: keepalive,
				},
			},
		},
	}, nil
}

func buildTLSOptions(p config.OutboundProfile) *option.OutboundTLSOptions {
	sec := strings.ToLower(p.Params["security"])
	if sec == "" || sec == "none" {
		return nil
	}
	tlsOpts := &option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: firstNonEmpty(p.Params["sni"], p.Params["host"], p.Host),
		Insecure:   p.Params["allowInsecure"] == "1",
	}
	if fp := p.Params["fp"]; fp != "" {
		tlsOpts.UTLS = &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: fp,
		}
	}
	if sec == "reality" {
		tlsOpts.Reality = &option.OutboundRealityOptions{
			Enabled:   true,
			PublicKey: p.Params["pbk"],
			ShortID:   p.Params["sid"],
		}
		if tlsOpts.UTLS == nil {
			tlsOpts.UTLS = &option.OutboundUTLSOptions{
				Enabled:     true,
				Fingerprint: "chrome",
			}
		}
	}
	return tlsOpts
}

func buildTransportOptions(p config.OutboundProfile) *option.V2RayTransportOptions {
	netType := strings.ToLower(p.Params["type"])
	switch netType {
	case "ws":
		headers := badoption.HTTPHeader{}
		if h := p.Params["host"]; h != "" {
			headers["Host"] = badoption.Listable[string]{h}
		}
		return &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeWebsocket,
			WebsocketOptions: option.V2RayWebsocketOptions{
				Path:    firstNonEmpty(p.Params["path"], "/"),
				Headers: headers,
			},
		}
	case "grpc":
		return &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeGRPC,
			GRPCOptions: option.V2RayGRPCOptions{
				ServiceName: p.Params["serviceName"],
			},
		}
	case "httpupgrade":
		return &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeHTTPUpgrade,
			HTTPUpgradeOptions: option.V2RayHTTPUpgradeOptions{
				Host: p.Params["host"],
				Path: firstNonEmpty(p.Params["path"], "/"),
			},
		}
	default:
		return nil
	}
}

func ExpandWindowsEnv(p string) string {
	// Under LocalSystem service, %LOCALAPPDATA%/%USERPROFILE% point to systemprofile;
	// keep a wildcard C:\Users\* so rules match logged-in user profiles automatically.
	localApp := os.Getenv("LOCALAPPDATA")
	userProf := os.Getenv("USERPROFILE")
	isSystemProfile := strings.Contains(strings.ToLower(userProf), `\systemprofile`) ||
		strings.Contains(strings.ToLower(localApp), `\systemprofile`)

	replacer := func(key string) string {
		upper := strings.ToUpper(key)
		if isSystemProfile {
			switch upper {
			case "USERPROFILE":
				return `C:\Users\*`
			case "LOCALAPPDATA":
				return `C:\Users\*\AppData\Local`
			case "APPDATA":
				return `C:\Users\*\AppData\Roaming`
			}
		}
		if v := os.Getenv(key); v != "" {
			return v
		}
		return "%" + key + "%"
	}
	re := regexp.MustCompile(`%([^%]+)%`)
	res := re.ReplaceAllStringFunc(p, func(m string) string {
		key := strings.Trim(m, "%")
		return replacer(key)
	})
	return filepath.Clean(res)
}

func GlobToWindowsRegex(glob string) string {
	var b strings.Builder
	b.WriteString("(?i)^")
	i := 0
	for i < len(glob) {
		if i+1 < len(glob) && glob[i] == '*' && glob[i+1] == '*' {
			b.WriteString(".*")
			i += 2
			continue
		}
		switch glob[i] {
		case '*':
			b.WriteString(`[^\\]*`)
		case '?':
			b.WriteString(`[^\\]`)
		default:
			b.WriteString(regexp.QuoteMeta(string(glob[i])))
		}
		i++
	}
	b.WriteString("$")
	return b.String()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
