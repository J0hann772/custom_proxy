//go:build windows

package discovery

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"custom-proxy/service/internal/config"
)

type BrowserLaunchOptions struct {
	ProfileID       string `json:"profile_id"`
	BrowserExe      string `json:"browser_exe,omitempty"`
	Language        string `json:"language,omitempty"`
	StartURL        string `json:"start_url,omitempty"`
	DisableWebRTCIP bool   `json:"disable_webrtc_ip"`
}

// LaunchIsolatedBrowser starts a dedicated browser profile without modifying Windows time, date, or locale.
func LaunchIsolatedBrowser(opts BrowserLaunchOptions) (string, error) {
	exe := opts.BrowserExe
	if exe == "" {
		exe = findDefaultChromiumBrowser()
	}
	if exe == "" {
		return "", errors.New("no supported Chromium/Firefox browser found on this system")
	}
	if opts.ProfileID == "" {
		opts.ProfileID = "ai-isolated"
	}
	lang := opts.Language
	if lang == "" {
		lang = "en-US"
	}

	profileDir := filepath.Join(config.DefaultDataDir(), "browser-profiles", opts.ProfileID)
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		return "", err
	}

	lower := strings.ToLower(filepath.Base(exe))
	var args []string
	if strings.Contains(lower, "firefox") {
		args = []string{"-no-remote", "-profile", profileDir}
		if opts.StartURL != "" {
			args = append(args, opts.StartURL)
		}
	} else {
		args = []string{
			"--user-data-dir=" + profileDir,
			"--lang=" + lang,
			"--no-first-run",
			"--no-default-browser-check",
		}
		if opts.DisableWebRTCIP {
			args = append(args, "--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
		}
		if opts.StartURL != "" {
			args = append(args, opts.StartURL)
		}
	}

	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		return "", err
	}
	return exe, nil
}

func findDefaultChromiumBrowser() string {
	apps, err := ScanInstalledApps()
	if err != nil {
		return ""
	}
	for _, preferred := range []string{"chrome", "brave", "msedge", "firefox"} {
		for _, a := range apps {
			if a.ID == preferred && a.ExePath != "" {
				return a.ExePath
			}
		}
	}
	return ""
}
