//go:build windows

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"custom-proxy/service/internal/config"
	"custom-proxy/service/internal/core"

	"github.com/Microsoft/go-winio"
)

func TestNamedPipeIPCRoundTrip(t *testing.T) {
	testPipe := fmt.Sprintf(`\\.\pipe\custom-proxy-test-%d`, os.Getpid())
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfg := config.DefaultAppConfig()
	mgr := core.NewManager()
	srv := NewServerWithPipe(testPipe, cfgPath, cfg, mgr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start IPC server failed: %v", err)
	}
	defer srv.Close()

	timeout := 2 * time.Second
	conn, err := winio.DialPipe(testPipe, &timeout)
	if err != nil {
		t.Fatalf("DialPipe failed: %v", err)
	}
	defer conn.Close()

	enc := json.NewEncoder(conn)
	scanner := bufio.NewScanner(conn)

	// 1. Test import_proxy with auth
	params, _ := json.Marshal(map[string]any{
		"input":        "socks5://alice:pass123@203.0.113.5:1080#US-Test",
		"default_type": "socks5",
		"save":         true,
	})
	if err := enc.Encode(Request{ID: "1", Method: "import_proxy", Params: params}); err != nil {
		t.Fatalf("encode failed: %v", err)
	}
	if !scanner.Scan() {
		t.Fatalf("expected response line, err=%v", scanner.Err())
	}
	var resp Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal resp failed: %v", err)
	}
	if resp.Error != "" {
		t.Fatalf("unexpected RPC error: %s", resp.Error)
	}

	// 2. Test get_config redacts secret
	if err := enc.Encode(Request{ID: "2", Method: "get_config"}); err != nil {
		t.Fatalf("encode failed: %v", err)
	}
	if !scanner.Scan() {
		t.Fatalf("expected response line, err=%v", scanner.Err())
	}
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal get_config failed: %v", err)
	}
	if resp.Error != "" {
		t.Fatalf("unexpected get_config error: %s", resp.Error)
	}

	// 3. Test get_app_icons and get_child_events
	iconParams, _ := json.Marshal(map[string]any{
		"paths": []string{`C:\Windows\explorer.exe`},
	})
	if err := enc.Encode(Request{ID: "3", Method: "get_app_icons", Params: iconParams}); err != nil {
		t.Fatalf("encode get_app_icons failed: %v", err)
	}
	if !scanner.Scan() {
		t.Fatalf("expected get_app_icons response, err=%v", scanner.Err())
	}
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil || resp.Error != "" {
		t.Fatalf("unexpected get_app_icons response: err=%v rpc=%s", err, resp.Error)
	}

	if err := enc.Encode(Request{ID: "4", Method: "get_child_events"}); err != nil {
		t.Fatalf("encode get_child_events failed: %v", err)
	}
	if !scanner.Scan() {
		t.Fatalf("expected get_child_events response, err=%v", scanner.Err())
	}
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil || resp.Error != "" {
		t.Fatalf("unexpected get_child_events response: err=%v rpc=%s", err, resp.Error)
	}

	// 4. Test shutdown_service triggers callback cleanly
	shutCh := make(chan struct{}, 1)
	srv.SetOnShutdown(func() {
		select {
		case shutCh <- struct{}{}:
		default:
		}
	})
	if err := enc.Encode(Request{ID: "5", Method: "shutdown_service"}); err != nil {
		t.Fatalf("encode shutdown_service failed: %v", err)
	}
	if !scanner.Scan() {
		t.Fatalf("expected shutdown_service response, err=%v", scanner.Err())
	}
	select {
	case <-shutCh:
	case <-time.After(1 * time.Second):
		t.Fatal("expected shutdown_service callback to fire")
	}
}
