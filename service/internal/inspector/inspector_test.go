//go:build windows

package inspector

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"custom-proxy/service/internal/config"
)

func TestFetchSubscriptionLocalServer(t *testing.T) {
	nodes := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE-Node\nsocks5://user:pass@198.51.100.10:1080#US-Socks\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Profile-Title", "Test Happ Sub")
		w.Header().Set("Subscription-Userinfo", "upload=1024; download=2048; total=1048576; expire=1800000000")
		w.Header().Set("Profile-Update-Interval", "6")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(nodes))))
	}))
	defer srv.Close()

	res, err := FetchSubscription(context.Background(), config.Subscription{
		ID:  "sub-1",
		URL: srv.URL,
	})
	if err != nil {
		t.Fatalf("FetchSubscription failed: %v", err)
	}
	if res.Subscription.Name != "Test Happ Sub" || res.Subscription.TotalBytes != 1048576 || len(res.Outbounds) != 2 {
		t.Fatalf("unexpected subscription result: %+v", res)
	}
	if res.Outbounds[0].SubscriptionID != "sub-1" {
		t.Fatalf("expected SubscriptionID sub-1, got %q", res.Outbounds[0].SubscriptionID)
	}
}

func TestClassifyNetworkKind(t *testing.T) {
	if got := classifyNetworkKind("AS24940 Hetzner Online GmbH", false, false, false, true, ""); got != "datacenter" {
		t.Fatalf("expected datacenter, got %s", got)
	}
	if got := classifyNetworkKind("AS12345 SIA GOOD", false, false, false, true, ""); got != "datacenter" {
		t.Fatalf("expected datacenter for proxy host, got %s", got)
	}
	if got := classifyNetworkKind("AS7922 Comcast Cable Communications", true, false, false, true, ""); got != "datacenter" {
		t.Fatalf("expected datacenter when hosting=true, got %s", got)
	}
	if got := classifyNetworkKind("AS31615 T-Mobile", false, true, false, true, ""); got != "mobile" {
		t.Fatalf("expected mobile, got %s", got)
	}
	if got := classifyNetworkKind("AS7922 Comcast Cable Communications", false, false, false, true, "c-73-1-2-3.hsd1.ca.comcast.net"); got != "residential" {
		t.Fatalf("expected residential, got %s", got)
	}
	if got := classifyNetworkKind("Some Unknown ISP", false, false, false, false, ""); got != "unknown" {
		t.Fatalf("expected unknown without hosting metadata, got %s", got)
	}
}
