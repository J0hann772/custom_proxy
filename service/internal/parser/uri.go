package parser

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"custom-proxy/service/internal/config"
	"gopkg.in/yaml.v3"
)

type SubscriptionMeta struct {
	Title               string
	UploadBytes         int64
	DownloadBytes       int64
	TotalBytes          int64
	ExpireUnix          int64
	UpdateIntervalHours int
}

// ParseProxyInput parses a single URI, WireGuard .conf, or host:port[:user:pass] line into an OutboundProfile.
func ParseProxyInput(raw string, defaultType config.OutboundType) (config.OutboundProfile, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return config.OutboundProfile{}, errors.New("empty proxy input")
	}

	if strings.Contains(trimmed, "[Interface]") && strings.Contains(trimmed, "[Peer]") {
		return parseWireGuardConf(trimmed)
	}

	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESS(trimmed)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMess(trimmed)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(trimmed)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocks(trimmed)
	case strings.HasPrefix(lower, "hy2://"), strings.HasPrefix(lower, "hysteria2://"):
		return parseHysteria2(trimmed)
	case strings.HasPrefix(lower, "tuic://"):
		return parseTUIC(trimmed)
	case strings.HasPrefix(lower, "socks5://"), strings.HasPrefix(lower, "socks://"),
		strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return parseStandardProxyURL(trimmed)
	default:
		return parseCompactProxyLine(trimmed, defaultType)
	}
}

// ParseSubscriptionPayload parses Base64 URI lists, plaintext URI lists, Clash YAML, or sing-box JSON.
func ParseSubscriptionPayload(body []byte) ([]config.OutboundProfile, error) {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return nil, errors.New("empty subscription response")
	}

	// 1. Try sing-box JSON
	if strings.HasPrefix(text, "{") {
		if profiles, ok := tryParseSingBoxJSON(body); ok && len(profiles) > 0 {
			return profiles, nil
		}
	}

	// 2. Try Clash YAML
	if strings.Contains(text, "proxies:") {
		if profiles, err := parseClashYAML(body); err == nil && len(profiles) > 0 {
			return profiles, nil
		}
	}

	// 3. Try Base64 decode if not already URI lines
	if !containsURIScheme(text) {
		if decoded, err := decodeBase64Flexible(text); err == nil {
			text = strings.TrimSpace(string(decoded))
			if strings.Contains(text, "proxies:") {
				if profiles, err := parseClashYAML([]byte(text)); err == nil && len(profiles) > 0 {
					return profiles, nil
				}
			}
		}
	}

	var profiles []config.OutboundProfile
	lines := strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' })
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := ParseProxyInput(line, config.OutboundSOCKS5)
		if err == nil {
			profiles = append(profiles, p)
		}
	}
	if len(profiles) == 0 {
		return nil, errors.New("no valid proxy entries found in subscription")
	}
	return profiles, nil
}

// ParseSubscriptionHeaders extracts Happ / v2rayN / Clash compatible metadata headers.
func ParseSubscriptionHeaders(h http.Header) SubscriptionMeta {
	meta := SubscriptionMeta{}
	if title := strings.TrimSpace(h.Get("Profile-Title")); title != "" {
		if strings.HasPrefix(strings.ToLower(title), "base64:") {
			if b, err := decodeBase64Flexible(title[7:]); err == nil {
				title = string(b)
			}
		}
		meta.Title = strings.TrimSpace(title)
	}
	if interval := strings.TrimSpace(h.Get("Profile-Update-Interval")); interval != "" {
		if hrs, err := strconv.Atoi(interval); err == nil && hrs > 0 {
			meta.UpdateIntervalHours = hrs
		}
	}
	if info := h.Get("Subscription-Userinfo"); info != "" {
		for _, part := range strings.Split(info, ";") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			val, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
			if err != nil {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(kv[0])) {
			case "upload":
				meta.UploadBytes = val
			case "download":
				meta.DownloadBytes = val
			case "total":
				meta.TotalBytes = val
			case "expire":
				meta.ExpireUnix = val
			}
		}
	}
	return meta
}

func containsURIScheme(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{"vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://", "tuic://", "socks5://", "http://", "https://"} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return false
}

func parseStandardProxyURL(raw string) (config.OutboundProfile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return config.OutboundProfile{}, fmt.Errorf("parse proxy url: %w", err)
	}
	host := u.Hostname()
	port, err := parsePortOrDefault(u.Port(), defaultPortForScheme(u.Scheme))
	if err != nil {
		return config.OutboundProfile{}, err
	}
	var outType config.OutboundType
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks":
		outType = config.OutboundSOCKS5
	case "http":
		outType = config.OutboundHTTP
	case "https":
		outType = config.OutboundHTTPS
	default:
		return config.OutboundProfile{}, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	name := decodeFragment(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s %s:%d", strings.ToUpper(string(outType)), host, port)
	}
	return config.OutboundProfile{
		ID:       makeProfileID(string(outType), host, port, name),
		Name:     name,
		Type:     outType,
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
		RawURI:   raw,
	}, nil
}

func parseCompactProxyLine(raw string, defaultType config.OutboundType) (config.OutboundProfile, error) {
	if defaultType == "" {
		defaultType = config.OutboundSOCKS5
	}
	// user:pass@host:port
	if strings.Contains(raw, "@") {
		return parseStandardProxyURL(string(defaultType) + "://" + raw)
	}
	parts := strings.Split(raw, ":")
	switch len(parts) {
	case 2:
		port, err := parsePortOrDefault(parts[1], 0)
		if err != nil {
			return config.OutboundProfile{}, err
		}
		return config.OutboundProfile{
			ID:   makeProfileID(string(defaultType), parts[0], port, ""),
			Name: fmt.Sprintf("%s %s:%d", strings.ToUpper(string(defaultType)), parts[0], port),
			Type: defaultType,
			Host: parts[0],
			Port: port,
		}, nil
	case 4:
		port, err := parsePortOrDefault(parts[1], 0)
		if err != nil {
			return config.OutboundProfile{}, err
		}
		return config.OutboundProfile{
			ID:       makeProfileID(string(defaultType), parts[0], port, parts[2]),
			Name:     fmt.Sprintf("%s %s:%d", strings.ToUpper(string(defaultType)), parts[0], port),
			Type:     defaultType,
			Host:     parts[0],
			Port:     port,
			Username: parts[2],
			Password: parts[3],
		}, nil
	default:
		return config.OutboundProfile{}, fmt.Errorf("unrecognized proxy format %q", raw)
	}
}

func parseVLESS(raw string) (config.OutboundProfile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	port, err := parsePortOrDefault(u.Port(), 443)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" {
		return config.OutboundProfile{}, errors.New("vless missing uuid")
	}
	q := u.Query()
	params := map[string]string{}
	for k, v := range q {
		if len(v) > 0 && v[0] != "" {
			params[k] = v[0]
		}
	}
	name := decodeFragment(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("VLESS %s:%d", u.Hostname(), port)
	}
	return config.OutboundProfile{
		ID:     makeProfileID("vless", u.Hostname(), port, name),
		Name:   name,
		Type:   config.OutboundVLESS,
		Host:   u.Hostname(),
		Port:   port,
		Secret: uuid,
		RawURI: raw,
		Params: params,
	}, nil
}

func parseTrojan(raw string) (config.OutboundProfile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	port, err := parsePortOrDefault(u.Port(), 443)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
	}
	params := map[string]string{}
	for k, v := range u.Query() {
		if len(v) > 0 {
			params[k] = v[0]
		}
	}
	name := decodeFragment(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Trojan %s:%d", u.Hostname(), port)
	}
	return config.OutboundProfile{
		ID:     makeProfileID("trojan", u.Hostname(), port, name),
		Name:   name,
		Type:   config.OutboundTrojan,
		Host:   u.Hostname(),
		Port:   port,
		Secret: pass,
		RawURI: raw,
		Params: params,
	}, nil
}

func parseShadowsocks(raw string) (config.OutboundProfile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	name := decodeFragment(u.Fragment)
	var host, method, pass string
	var port uint16

	if u.User != nil && u.Hostname() != "" {
		// SIP002: ss://base64(method:pass)@host:port#name OR ss://method:pass@host:port
		host = u.Hostname()
		port, err = parsePortOrDefault(u.Port(), 8388)
		if err != nil {
			return config.OutboundProfile{}, err
		}
		if p, ok := u.User.Password(); ok {
			method = u.User.Username()
			pass = p
		} else if decoded, decErr := decodeBase64Flexible(u.User.Username()); decErr == nil {
			parts := strings.SplitN(string(decoded), ":", 2)
			if len(parts) == 2 {
				method, pass = parts[0], parts[1]
			}
		}
	} else {
		// Legacy: ss://base64(method:pass@host:port)#name
		body := strings.TrimPrefix(raw, "ss://")
		if idx := strings.IndexByte(body, '#'); idx >= 0 {
			body = body[:idx]
		}
		decoded, decErr := decodeBase64Flexible(body)
		if decErr != nil {
			return config.OutboundProfile{}, fmt.Errorf("decode legacy ss uri: %w", decErr)
		}
		atIdx := strings.LastIndexByte(string(decoded), '@')
		if atIdx < 0 {
			return config.OutboundProfile{}, errors.New("invalid legacy ss payload")
		}
		creds := strings.SplitN(string(decoded[:atIdx]), ":", 2)
		addr := string(decoded[atIdx+1:])
		if len(creds) != 2 {
			return config.OutboundProfile{}, errors.New("invalid ss credentials")
		}
		method, pass = creds[0], creds[1]
		hp, hErr := url.Parse("tcp://" + addr)
		if hErr != nil {
			return config.OutboundProfile{}, hErr
		}
		host = hp.Hostname()
		port, err = parsePortOrDefault(hp.Port(), 8388)
		if err != nil {
			return config.OutboundProfile{}, err
		}
	}
	if method == "" || host == "" {
		return config.OutboundProfile{}, errors.New("incomplete shadowsocks uri")
	}
	if name == "" {
		name = fmt.Sprintf("SS %s:%d", host, port)
	}
	return config.OutboundProfile{
		ID:     makeProfileID("ss", host, port, name),
		Name:   name,
		Type:   config.OutboundShadowsocks,
		Host:   host,
		Port:   port,
		Secret: pass,
		RawURI: raw,
		Params: map[string]string{"method": method},
	}, nil
}

func parseVMess(raw string) (config.OutboundProfile, error) {
	payload := strings.TrimPrefix(raw, "vmess://")
	decoded, err := decodeBase64Flexible(payload)
	if err != nil {
		return config.OutboundProfile{}, fmt.Errorf("decode vmess: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(decoded, &m); err != nil {
		return config.OutboundProfile{}, fmt.Errorf("parse vmess json: %w", err)
	}
	host, _ := m["add"].(string)
	uuid, _ := m["id"].(string)
	name, _ := m["ps"].(string)
	portStr := fmt.Sprint(m["port"])
	port, err := parsePortOrDefault(portStr, 443)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	params := map[string]string{}
	for _, k := range []string{"net", "type", "host", "path", "tls", "sni", "alpn", "fp"} {
		if v, ok := m[k]; ok && fmt.Sprint(v) != "" {
			params[k] = fmt.Sprint(v)
		}
	}
	if name == "" {
		name = fmt.Sprintf("VMess %s:%d", host, port)
	}
	return config.OutboundProfile{
		ID:     makeProfileID("vmess", host, port, name),
		Name:   name,
		Type:   config.OutboundVMess,
		Host:   host,
		Port:   port,
		Secret: uuid,
		RawURI: raw,
		Params: params,
	}, nil
}

func parseHysteria2(raw string) (config.OutboundProfile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	port, err := parsePortOrDefault(u.Port(), 443)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
	}
	params := map[string]string{}
	for k, v := range u.Query() {
		if len(v) > 0 {
			params[k] = v[0]
		}
	}
	name := decodeFragment(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Hysteria2 %s:%d", u.Hostname(), port)
	}
	return config.OutboundProfile{
		ID:        makeProfileID("hy2", u.Hostname(), port, name),
		Name:      name,
		Type:      config.OutboundHysteria2,
		Host:      u.Hostname(),
		Port:      port,
		Secret:    pass,
		RawURI:    raw,
		Params:    params,
		AllowQUIC: true,
	}, nil
}

func parseTUIC(raw string) (config.OutboundProfile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	port, err := parsePortOrDefault(u.Port(), 443)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	uuid := ""
	pass := ""
	if u.User != nil {
		uuid = u.User.Username()
		pass, _ = u.User.Password()
	}
	params := map[string]string{}
	for k, v := range u.Query() {
		if len(v) > 0 {
			params[k] = v[0]
		}
	}
	name := decodeFragment(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("TUIC %s:%d", u.Hostname(), port)
	}
	return config.OutboundProfile{
		ID:        makeProfileID("tuic", u.Hostname(), port, name),
		Name:      name,
		Type:      config.OutboundTUIC,
		Host:      u.Hostname(),
		Port:      port,
		Username:  uuid,
		Password:  pass,
		Secret:    uuid,
		RawURI:    raw,
		Params:    params,
		AllowQUIC: true,
	}, nil
}

func parseWireGuardConf(conf string) (config.OutboundProfile, error) {
	section := ""
	params := map[string]string{}
	var privKey, pubKey, psk, endpoint, addr, allowedIPs string
	for _, rawLine := range strings.Split(conf, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				privKey = v
			case "address":
				addr = v
			case "mtu":
				params["mtu"] = v
			case "dns":
				params["dns"] = v
			}
		case "peer":
			switch k {
			case "publickey":
				pubKey = v
			case "presharedkey":
				psk = v
			case "endpoint":
				endpoint = v
			case "allowedips":
				allowedIPs = v
			case "persistentkeepalive":
				params["keepalive"] = v
			}
		}
	}
	if privKey == "" || pubKey == "" || endpoint == "" {
		return config.OutboundProfile{}, errors.New("incomplete WireGuard configuration")
	}
	u, err := url.Parse("udp://" + endpoint)
	if err != nil {
		return config.OutboundProfile{}, fmt.Errorf("invalid WireGuard endpoint %q: %w", endpoint, err)
	}
	port, err := parsePortOrDefault(u.Port(), 51820)
	if err != nil {
		return config.OutboundProfile{}, err
	}
	params["address"] = addr
	params["public_key"] = pubKey
	if psk != "" {
		params["preshared_key"] = psk
	}
	if allowedIPs != "" {
		params["allowed_ips"] = allowedIPs
	}
	return config.OutboundProfile{
		ID:        makeProfileID("wg", u.Hostname(), port, "WireGuard"),
		Name:      fmt.Sprintf("WireGuard %s:%d", u.Hostname(), port),
		Type:      config.OutboundWireGuard,
		Host:      u.Hostname(),
		Port:      port,
		Secret:    privKey,
		RawURI:    conf,
		Params:    params,
		AllowQUIC: true,
	}, nil
}

func parseClashYAML(body []byte) ([]config.OutboundProfile, error) {
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []config.OutboundProfile
	for _, p := range doc.Proxies {
		name, _ := p["name"].(string)
		typ := strings.ToLower(fmt.Sprint(p["type"]))
		server, _ := p["server"].(string)
		port, err := parsePortOrDefault(fmt.Sprint(p["port"]), 0)
		if err != nil || server == "" {
			continue
		}
		profile := config.OutboundProfile{
			ID:     makeProfileID(typ, server, port, name),
			Name:   name,
			Host:   server,
			Port:   port,
			Params: map[string]string{},
		}
		switch typ {
		case "vless":
			profile.Type = config.OutboundVLESS
			profile.Secret = fmt.Sprint(p["uuid"])
			if sni, ok := p["servername"].(string); ok {
				profile.Params["sni"] = sni
			}
			if netw, ok := p["network"].(string); ok {
				profile.Params["type"] = netw
			}
			if flow, ok := p["flow"].(string); ok {
				profile.Params["flow"] = flow
			}
			if tlsBool, ok := p["tls"].(bool); ok && tlsBool {
				profile.Params["security"] = "tls"
			}
		case "trojan":
			profile.Type = config.OutboundTrojan
			profile.Secret = fmt.Sprint(p["password"])
			if sni, ok := p["sni"].(string); ok {
				profile.Params["sni"] = sni
			}
		case "ss", "shadowsocks":
			profile.Type = config.OutboundShadowsocks
			profile.Secret = fmt.Sprint(p["password"])
			profile.Params["method"] = fmt.Sprint(p["cipher"])
		case "hysteria2", "hy2":
			profile.Type = config.OutboundHysteria2
			profile.Secret = fmt.Sprint(p["password"])
			profile.AllowQUIC = true
		case "socks5":
			profile.Type = config.OutboundSOCKS5
			profile.Username, _ = p["username"].(string)
			profile.Password, _ = p["password"].(string)
		case "http":
			profile.Type = config.OutboundHTTP
			profile.Username, _ = p["username"].(string)
			profile.Password, _ = p["password"].(string)
		default:
			continue
		}
		out = append(out, profile)
	}
	return out, nil
}

func tryParseSingBoxJSON(body []byte) ([]config.OutboundProfile, bool) {
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Outbounds) == 0 {
		return nil, false
	}
	var out []config.OutboundProfile
	for _, ob := range doc.Outbounds {
		typ := strings.ToLower(fmt.Sprint(ob["type"]))
		tag, _ := ob["tag"].(string)
		server, _ := ob["server"].(string)
		port, err := parsePortOrDefault(fmt.Sprint(ob["server_port"]), 0)
		if err != nil || server == "" {
			continue
		}
		profile := config.OutboundProfile{
			ID:     makeProfileID(typ, server, port, tag),
			Name:   tag,
			Host:   server,
			Port:   port,
			Params: map[string]string{},
		}
		switch typ {
		case "vless":
			profile.Type = config.OutboundVLESS
			profile.Secret, _ = ob["uuid"].(string)
		case "trojan":
			profile.Type = config.OutboundTrojan
			profile.Secret, _ = ob["password"].(string)
		case "shadowsocks":
			profile.Type = config.OutboundShadowsocks
			profile.Secret, _ = ob["password"].(string)
			profile.Params["method"], _ = ob["method"].(string)
		case "socks":
			profile.Type = config.OutboundSOCKS5
			profile.Username, _ = ob["username"].(string)
			profile.Password, _ = ob["password"].(string)
		case "http":
			profile.Type = config.OutboundHTTP
			profile.Username, _ = ob["username"].(string)
			profile.Password, _ = ob["password"].(string)
		case "hysteria2":
			profile.Type = config.OutboundHysteria2
			profile.Secret, _ = ob["password"].(string)
			profile.AllowQUIC = true
		default:
			continue
		}
		out = append(out, profile)
	}
	return out, len(out) > 0
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func decodeFragment(frag string) string {
	if frag == "" {
		return ""
	}
	if unesc, err := url.QueryUnescape(frag); err == nil {
		return strings.TrimSpace(unesc)
	}
	return strings.TrimSpace(frag)
}

func parsePortOrDefault(s string, def uint16) (uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "<nil>" {
		if def > 0 {
			return def, nil
		}
		return 0, errors.New("missing port")
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(p), nil
}

func defaultPortForScheme(scheme string) uint16 {
	switch strings.ToLower(scheme) {
	case "http":
		return 8080
	case "https", "vless", "trojan", "hy2", "hysteria2", "tuic":
		return 443
	default:
		return 1080
	}
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

func makeProfileID(typ, host string, port uint16, name string) string {
	base := strings.ToLower(fmt.Sprintf("%s-%s-%d-%s", typ, host, port, name))
	clean := strings.Trim(nonAlnum.ReplaceAllString(base, "-"), "-")
	if len(clean) > 48 {
		clean = clean[:48]
	}
	return clean
}
