//go:build windows

package config

import (
	"path/filepath"
	"testing"
)

func TestDPAPIRoundTrip(t *testing.T) {
	secret := "s3cr3t-p@ssword-with-unicode-пароль!"
	enc, err := ProtectString(secret)
	if err != nil {
		t.Fatalf("ProtectString failed: %v", err)
	}
	if enc == "" || enc == secret {
		t.Fatalf("expected non-empty encrypted blob, got %q", enc)
	}
	dec, err := UnprotectString(enc)
	if err != nil {
		t.Fatalf("UnprotectString failed: %v", err)
	}
	if dec != secret {
		t.Fatalf("expected %q, got %q", secret, dec)
	}
}

func TestConfigSaveLoadRedaction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg := DefaultAppConfig()
	cfg.Outbounds = append(cfg.Outbounds, OutboundProfile{
		ID:       "test-socks",
		Name:     "Test Auth SOCKS5",
		Type:     OutboundSOCKS5,
		Host:     "198.51.100.1",
		Port:     1080,
		Username: "alice",
		Password: "top-secret-password",
	})

	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if len(loaded.Outbounds) != 1 || loaded.Outbounds[0].Password != "top-secret-password" {
		t.Fatalf("expected decrypted password after LoadConfig, got %+v", loaded.Outbounds)
	}

	redacted := loaded.RedactedCopy()
	if redacted.Outbounds[0].Password != "***" || redacted.Outbounds[0].PasswordDPAPI != "" {
		t.Fatalf("expected redacted copy without secrets, got %+v", redacted.Outbounds[0])
	}
}
