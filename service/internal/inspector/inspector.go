//go:build windows

package inspector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"custom-proxy/service/internal/config"
	"custom-proxy/service/internal/parser"
	"custom-proxy/service/internal/rules"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type SubscriptionImportResult struct {
	Subscription config.Subscription      `json:"subscription"`
	Outbounds    []config.OutboundProfile `json:"outbounds"`
}

// FetchSubscription downloads and parses a Happ/v2rayN/Clash/sing-box subscription URL.
func FetchSubscription(ctx context.Context, sub config.Subscription) (SubscriptionImportResult, error) {
	rawURL := strings.TrimSpace(sub.URL)
	lowerURL := strings.ToLower(rawURL)
	if strings.HasPrefix(lowerURL, "happ://add/") {
		rawURL = strings.TrimSpace(rawURL[len("happ://add/"):])
	} else if strings.HasPrefix(lowerURL, "happ://crypt") {
		return SubscriptionImportResult{}, fmt.Errorf("ссылка формата happ://crypt зашифрована для клиента Happ; используйте открытую URL-подписку (https://...) или ссылки серверов (vless://, ss://)")
	} else if strings.HasPrefix(lowerURL, "happ://") || strings.HasPrefix(lowerURL, "sub://") {
		return SubscriptionImportResult{}, fmt.Errorf("неподдерживаемая схема ссылки; вставьте https:// URL подписки или список серверов")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return SubscriptionImportResult{}, err
	}
	req.Header.Set("User-Agent", "CustomProxy/1.0 Happ-Compatible")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return SubscriptionImportResult{}, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return SubscriptionImportResult{}, fmt.Errorf("subscription HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return SubscriptionImportResult{}, err
	}

	profiles, err := parser.ParseSubscriptionPayload(body)
	if err != nil {
		return SubscriptionImportResult{}, err
	}
	meta := parser.ParseSubscriptionHeaders(resp.Header)

	updatedSub := sub
	if meta.Title != "" {
		updatedSub.Name = meta.Title
	}
	if meta.UpdateIntervalHours > 0 {
		updatedSub.UpdateIntervalHours = meta.UpdateIntervalHours
	}
	updatedSub.UploadBytes = meta.UploadBytes
	updatedSub.DownloadBytes = meta.DownloadBytes
	updatedSub.TotalBytes = meta.TotalBytes
	updatedSub.ExpireUnix = meta.ExpireUnix
	updatedSub.LastUpdated = time.Now()
	updatedSub.LastError = ""

	for i := range profiles {
		profiles[i].SubscriptionID = updatedSub.ID
	}

	return SubscriptionImportResult{
		Subscription: updatedSub,
		Outbounds:    profiles,
	}, nil
}

// InspectOutbound tests connectivity, auth, latency, exit IP/ASN/geo, AI readiness, and optional throughput.
func InspectOutbound(ctx context.Context, profile config.OutboundProfile, runSpeedTest bool) config.OutboundDiagnostics {
	diag := config.OutboundDiagnostics{
		LastChecked: time.Now(),
		AIStatus:    map[string]string{},
	}

	client, cleanup, err := buildIsolatedHTTPClient(profile)
	if err != nil {
		diag.LastError = err.Error()
		return diag
	}
	defer cleanup()

	// 1. Latency + Exit IP + Geo/ASN check
	start := time.Now()
	exitInfo, ipErr := fetchExitInfo(ctx, client)
	if ipErr != nil {
		diag.LastError = classifyProxyError(ipErr)
		return diag
	}
	diag.Reachable = true
	diag.AuthOK = true
	diag.LatencyMs = time.Since(start).Milliseconds()
	diag.ExitIP = exitInfo.IP
	diag.Country = exitInfo.Country
	diag.CountryCode = exitInfo.CountryCode
	diag.City = exitInfo.City
	diag.ASN = exitInfo.ASN
	diag.ISP = exitInfo.Org
	diag.ReverseDNS = exitInfo.Reverse
	diag.NetworkKind = classifyNetworkKind(
		exitInfo.Org+" "+exitInfo.ISP+" "+exitInfo.ASN,
		exitInfo.Hosting,
		exitInfo.Mobile,
		exitInfo.Proxy,
		exitInfo.HasMeta,
		exitInfo.Reverse,
	)

	// 2. AI Readiness Probes (check API / region eligibility without false bot-mode flags)
	diag.AIStatus["claude"] = probeClaudeReadiness(ctx, client)
	diag.AIStatus["chatgpt"] = probeAIEndpoint(ctx, client, "https://chatgpt.com/")
	diag.AIStatus["gemini"] = probeAIEndpoint(ctx, client, "https://gemini.google.com/")

	// 3. Optional Throughput Probe
	if runSpeedTest {
		mbps, speedErr := measureDownloadMbps(ctx, client)
		if speedErr == nil {
			diag.DownloadMbps = mbps
		}
	}

	return diag
}

func buildIsolatedHTTPClient(profile config.OutboundProfile) (*http.Client, func(), error) {
	cfg := config.DefaultAppConfig()
	cfg.Outbounds = []config.OutboundProfile{profile}
	cfg.Rules = []config.RoutingRule{
		{
			ID:      "probe-rule",
			Enabled: true,
			Apps:    config.RuleApps{Mode: "any"},
			Targets: config.RuleTargets{Any: true},
			Action:  config.RuleAction{Type: config.ActionProxy, OutboundID: profile.ID},
		},
	}

	opts, err := rules.CompileSingBoxOptions(cfg, rules.CompileContext{DisableAutoRoute: true})
	if err != nil {
		return nil, nil, err
	}
	// Strip TUN inbound so probe runs purely in user-space without touching Wintun or routes
	opts.Inbounds = nil
	opts.Route.AutoDetectInterface = false
	opts.Log = &option.LogOptions{Disabled: true}

	ctx := include.Context(context.Background())
	inst, err := box.New(box.Options{Options: opts, Context: ctx})
	if err != nil {
		return nil, nil, fmt.Errorf("init probe core: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, nil, fmt.Errorf("start probe core: %w", err)
	}

	out, ok := inst.Outbound().Outbound("out-" + profile.ID)
	if !ok {
		_ = inst.Close()
		return nil, nil, fmt.Errorf("outbound %q not found in probe core", profile.ID)
	}

	transport := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return out.DialContext(dctx, network, M.ParseSocksaddr(addr))
		},
		TLSHandshakeTimeout: 8 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
	}
	return client, func() {
		transport.CloseIdleConnections()
		_ = inst.Close()
	}, nil
}

type exitGeoResp struct {
	Status      string `json:"status"`
	IP          string `json:"ip"`
	Query       string `json:"query"`
	Country     string `json:"country"`
	CountryName string `json:"country_name"`
	CountryCode string `json:"countryCode"`
	City        string `json:"city"`
	ASN         string `json:"asn"`
	AS          string `json:"as"`
	Org         string `json:"org"`
	ISP         string `json:"isp"`
	Reverse     string `json:"reverse"`
	Mobile      bool   `json:"mobile"`
	Proxy       bool   `json:"proxy"`
	Hosting     bool   `json:"hosting"`
	HasMeta     bool   `json:"-"`
}

func fetchExitInfo(ctx context.Context, client *http.Client) (exitGeoResp, error) {
	// Primary: ip-api.com returns mobile/proxy/hosting/reverse flags for honest IP classification.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,org,as,mobile,proxy,hosting,reverse,query", nil)
	if err == nil {
		req.Header.Set("User-Agent", "CustomProxy/1.0")
		if resp, rerr := client.Do(req); rerr == nil {
			body, berr := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
			_ = resp.Body.Close()
			if berr == nil {
				var out exitGeoResp
				if jerr := json.Unmarshal(body, &out); jerr == nil && out.Status == "success" {
					out.HasMeta = true
					normalizeExitGeo(&out)
					return out, nil
				}
			}
		}
	}

	// Fallback: ipapi.co
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipapi.co/json/", nil)
	if err != nil {
		return exitGeoResp{}, err
	}
	req2.Header.Set("User-Agent", "CustomProxy/1.0")
	resp2, err := client.Do(req2)
	if err != nil {
		return exitGeoResp{}, err
	}
	defer resp2.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp2.Body, 128<<10))
	if err != nil {
		return exitGeoResp{}, err
	}
	var out exitGeoResp
	if err := json.Unmarshal(body, &out); err != nil {
		return exitGeoResp{}, err
	}
	normalizeExitGeo(&out)
	return out, nil
}

func normalizeExitGeo(out *exitGeoResp) {
	if out.IP == "" && out.Query != "" {
		out.IP = out.Query
	}
	if out.CountryName != "" {
		if out.CountryCode == "" && len(out.Country) == 2 {
			out.CountryCode = out.Country
		}
		out.Country = out.CountryName
	}
	if out.ASN == "" && out.AS != "" {
		out.ASN = out.AS
	}
	if out.Org == "" && out.ISP != "" {
		out.Org = out.ISP
	}
}

func probeClaudeReadiness(ctx context.Context, client *http.Client) string {
	pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	// api.anthropic.com returns 401 (auth required) when geo is allowed, and 403/country-block when geo-blocked.
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, "https://api.anthropic.com/v1/models", nil)
	if err != nil {
		return "error"
	}
	req.Header.Set("User-Agent", "CustomProxy/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "unreachable"
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	bodyLower := strings.ToLower(string(bodyBytes))
	if resp.StatusCode == 401 || resp.StatusCode == 200 || resp.StatusCode == 400 {
		return "ok"
	}
	if resp.StatusCode == 403 || resp.StatusCode == 429 {
		if strings.Contains(bodyLower, "country") || strings.Contains(bodyLower, "region") || strings.Contains(bodyLower, "not allowed") {
			return "geo_blocked"
		}
		if strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare") || resp.Header.Get("Cf-Mitigated") != "" {
			return "cf_challenge"
		}
		return "geo_blocked"
	}
	return fmt.Sprintf("http_%d", resp.StatusCode)
}

func probeAIEndpoint(ctx context.Context, client *http.Client, targetURL string) string {
	pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return "error"
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return "unreachable"
	}
	_ = resp.Body.Close()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 400:
		return "ok"
	case resp.StatusCode == 403 || resp.StatusCode == 429:
		if strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare") || resp.Header.Get("Cf-Mitigated") != "" {
			return "cf_challenge"
		}
		return "geo_blocked"
	default:
		return fmt.Sprintf("http_%d", resp.StatusCode)
	}
}

func measureDownloadMbps(ctx context.Context, client *http.Client) (float64, error) {
	sctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(sctx, http.MethodGet, "https://speed.cloudflare.com/__down?bytes=2000000", nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<20))
	if err != nil && n == 0 {
		return 0, err
	}
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		return 0, nil
	}
	mbps := (float64(n) * 8.0) / (elapsed * 1_000_000.0)
	return float64(int(mbps*10)) / 10.0, nil
}

func classifyProxyError(err error) string {
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "407") || strings.Contains(s, "authentication") || strings.Contains(s, "username/password"):
		return "Auth Failed (неверный логин или пароль)"
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded"):
		return "Timeout (сервер не отвечает)"
	case strings.Contains(s, "refused"):
		return "Connection Refused (порт закрыт)"
	default:
		return err.Error()
	}
}

func classifyNetworkKind(orgAndASN string, hosting, mobile, isProxy, hasMeta bool, reverse string) string {
	if mobile {
		return "mobile"
	}
	if hosting || isProxy {
		return "datacenter"
	}
	lower := strings.ToLower(orgAndASN + " " + reverse)
	dcHints := []string{
		"hetzner", "digitalocean", "ovh", "amazon", "aws", "google cloud",
		"microsoft azure", "vultr", "linode", "akamai connected", "contabo",
		"choopa", "scaleway", "oracle", "datacenter", "hosting", "m247",
		"aeza", "sia good", "vps", "dedicated", "colocation",
	}
	for _, h := range dcHints {
		if strings.Contains(lower, h) {
			return "datacenter"
		}
	}
	if hasMeta {
		return "residential"
	}
	return "unknown"
}
