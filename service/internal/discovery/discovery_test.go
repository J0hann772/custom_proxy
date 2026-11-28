//go:build windows

package discovery

import (
	"os"
	"strings"
	"testing"

	"custom-proxy/service/internal/config"
)

func TestSuggestPathPattern(t *testing.T) {
	got := SuggestPathPattern(`C:\Users\Evgeniy\AppData\Local\AnthropicClaude\app-0.7.9\claude.exe`)
	want := `C:\Users\Evgeniy\AppData\Local\AnthropicClaude\app-*\claude.exe`
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
	if p := SuggestPathPattern(`C:\Program Files\Mozilla Firefox\firefox.exe`); p != "" {
		t.Fatalf("expected empty suggestion for non-versioned path, got %q", p)
	}
}

func TestListRunningAndScanInstalled(t *testing.T) {
	running, err := ListRunningProcesses()
	if err != nil {
		t.Fatalf("ListRunningProcesses failed: %v", err)
	}
	if len(running) == 0 {
		t.Fatal("expected at least one running process on Windows")
	}

	apps, err := ScanInstalledApps()
	if err != nil {
		t.Fatalf("ScanInstalledApps failed: %v", err)
	}
	if len(apps) < 10 {
		t.Fatalf("expected full catalog with found/not_found statuses, got %d", len(apps))
	}
	for _, a := range apps {
		if len(a.CheckedPaths) == 0 && a.Source != "registry" {
			t.Fatalf("expected checked_paths to be populated for %s", a.ID)
		}
		if a.ID == "antigravity" && a.Found {
			if a.Note == "" || len(a.ExtraExePaths) == 0 {
				t.Fatalf("expected Antigravity 2.0 note and language_server.exe in ExtraExePaths, got %+v", a)
			}
		}
	}

	// Verify matchesRuleItems handles Squirrel glob cleanly
	items := []config.AppMatchItem{
		{MatchType: config.MatchGlobPath, Value: `C:\Users\*\AppData\Local\AnthropicClaude\app-*\claude.exe`},
	}
	if !matchesRuleItems(`C:\Users\Test\AppData\Local\AnthropicClaude\app-1.2.3\claude.exe`, items) {
		t.Fatal("expected matchesRuleItems to match Squirrel glob path")
	}
}

func TestExtractExeIconsAndNoiseFilter(t *testing.T) {
	icons := ExtractExeIcons([]string{`C:\Windows\explorer.exe`, `C:\nonexistent\missing.exe`})
	dataURL, ok := icons[`C:\Windows\explorer.exe`]
	if !ok || !strings.HasPrefix(dataURL, "data:image/png;base64,") {
		t.Fatalf("expected PNG data URL for explorer.exe, got ok=%v len=%d", ok, len(dataURL))
	}
	if _, exists := icons[`C:\nonexistent\missing.exe`]; exists {
		t.Fatal("expected missing.exe not to produce an icon")
	}

	selfExe, _ := os.Executable()
	if !IsNoiseChildProcess(selfExe, selfExe) {
		t.Fatal("expected self executable to be treated as noise child")
	}
	if !IsNoiseChildProcess(`C:\Windows\System32\conhost.exe`, selfExe) {
		t.Fatal("expected conhost.exe to be filtered as noise")
	}
	if IsNoiseChildProcess(`C:\Program Files\nodejs\node.exe`, selfExe) {
		t.Fatal("expected node.exe not to be filtered as noise")
	}

	if !isGUIExecutable(`C:\Windows\explorer.exe`) {
		t.Fatal("expected explorer.exe to be detected as GUI executable")
	}
	if isGUIExecutable(`C:\Windows\System32\cmd.exe`) {
		t.Fatal("expected cmd.exe to be detected as console executable")
	}
}
