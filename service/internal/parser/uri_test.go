package parser

import (
	"encoding/base64"
	"net/http"
	"testing"

	"custom-proxy/service/internal/config"
)

func TestParseProxyFormats(t *testing.T) {
	p1, err := ParseProxyInput("socks5://alice:secret@203.0.113.10:1080#US-Res", config.OutboundSOCKS5)
	if err != nil {
		t.Fatalf("socks5 url failed: %v", err)
	}
	if p1.Type != config.OutboundSOCKS5 || p1.Username != "alice" || p1.Password != "secret" || p1.Port != 1080 || p1.Name != "US-Res" {
		t.Fatalf("unexpected socks5 parsed: %+v", p1)
	}

	p2, err := ParseProxyInput("198.51.100.5:8080:bob:pass123", config.OutboundHTTP)
	if err != nil {
		t.Fatalf("compact auth http failed: %v", err)
	}
	if p2.Type != config.OutboundHTTP || p2.Host != "198.51.100.5" || p2.Port != 8080 || p2.Username != "bob" || p2.Password != "pass123" {
		t.Fatalf("unexpected compact parsed: %+v", p2)
	}

	vless := "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&sni=google.com&fp=chrome&pbk=abc123&sid=01ab&flow=xtls-rprx-vision#NL%20Reality"
	p3, err := ParseProxyInput(vless, config.OutboundVLESS)
	if err != nil {
		t.Fatalf("vless parse failed: %v", err)
	}
	if p3.Type != config.OutboundVLESS || p3.Secret != "11111111-2222-3333-4444-555555555555" || p3.Params["sni"] != "google.com" || p3.Name != "NL Reality" {
		t.Fatalf("unexpected vless parsed: %+v", p3)
	}
}

func TestParseWireGuardConf(t *testing.T) {
	wg := `[Interface]
PrivateKey = PRIVKEY==
Address = 10.7.0.2/24
DNS = 1.1.1.1

[Peer]
PublicKey = PUBKEY==
Endpoint = 198.51.100.20:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25`
	p, err := ParseProxyInput(wg, config.OutboundWireGuard)
	if err != nil {
		t.Fatalf("wg parse failed: %v", err)
	}
	if p.Type != config.OutboundWireGuard || p.Host != "198.51.100.20" || p.Port != 51820 || p.Secret != "PRIVKEY==" || p.Params["public_key"] != "PUBKEY==" {
		t.Fatalf("unexpected wg parsed: %+v", p)
	}
}

func TestParseBase64SubscriptionAndHeaders(t *testing.T) {
	lines := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE-1\nss://YWVzLTI1Ni1nY206cGFzcw==@fi.example.com:8388#FI-1\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(lines))
	profiles, err := ParseSubscriptionPayload([]byte(encoded))
	if err != nil {
		t.Fatalf("subscription parse failed: %v", err)
	}
	if len(profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(profiles))
	}

	h := http.Header{}
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Happ Test Sub")))
	h.Set("Subscription-Userinfo", "upload=100; download=900; total=10000; expire=1800000000")
	h.Set("Profile-Update-Interval", "12")
	meta := ParseSubscriptionHeaders(h)
	if meta.Title != "Happ Test Sub" || meta.DownloadBytes != 900 || meta.TotalBytes != 10000 || meta.UpdateIntervalHours != 12 {
		t.Fatalf("unexpected subscription meta: %+v", meta)
	}
}
