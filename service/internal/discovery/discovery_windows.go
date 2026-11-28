//go:build windows

package discovery

import (
	"debug/pe"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unsafe"

	"custom-proxy/service/assets"
	"custom-proxy/service/internal/config"
	"custom-proxy/service/internal/rules"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type RunningApp struct {
	Name             string   `json:"name"`
	ExePath          string   `json:"exe_path"`
	SuggestedPattern string   `json:"suggested_pattern,omitempty"`
	ProcessCount     int      `json:"process_count"`
	PIDs             []uint32 `json:"pids"`
}

type DiscoveredApp struct {
	ID                     string                `json:"id"`
	Name                   string                `json:"name"`
	Category               string                `json:"category"` // ai_client | ide | cli | browser
	Note                   string                `json:"note,omitempty"`
	Found                  bool                  `json:"found"`
	Source                 string                `json:"source"` // standard | squirrel | msix | registry | path | not_found
	ExePath                string                `json:"exe_path"`
	ExtraExePaths          []string              `json:"extra_exe_paths,omitempty"`
	CheckedPaths           []string              `json:"checked_paths,omitempty"`
	MSIXFamily             string                `json:"msix_family,omitempty"`
	RecommendedMatchType   config.AppMatchType   `json:"recommended_match_type"`
	RecommendedValue       string                `json:"recommended_value"`
	ExtraItems             []config.AppMatchItem `json:"extra_items,omitempty"`
	IncludeChildrenDefault bool                  `json:"include_children_default"`
}

type catalogApp struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	Category               string   `json:"category"`
	Note                   string   `json:"note"`
	IncludeChildrenDefault bool     `json:"include_children_default"`
	StandardPaths          []string `json:"standard_paths"`
	ExtraPaths             []string `json:"extra_paths"`
	ExtraProcessNames      []string `json:"extra_process_names"`
	MSIXPrefixes           []string `json:"msix_prefixes"`
	RegistryAppNames       []string `json:"registry_app_names"`
	PathBinaries           []string `json:"path_binaries"`
	RecommendedPattern     string   `json:"recommended_pattern"`
}

type catalogFile struct {
	Version int          `json:"version"`
	Apps    []catalogApp `json:"apps"`
}

type procNode struct {
	pid       uint32
	parentPID uint32
	name      string
	exePath   string
}

func snapshotProcesses() ([]procNode, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, err
	}

	var nodes []procNode
	for {
		name := windows.UTF16ToString(pe.ExeFile[:])
		exePath := queryProcessPath(pe.ProcessID)
		nodes = append(nodes, procNode{
			pid:       pe.ProcessID,
			parentPID: pe.ParentProcessID,
			name:      name,
			exePath:   exePath,
		})
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return nodes, nil
}

func queryProcessPath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// ListRunningProcesses returns unique running user applications grouped by executable path.
func ListRunningProcesses() ([]RunningApp, error) {
	nodes, err := snapshotProcesses()
	if err != nil {
		return nil, err
	}

	grouped := map[string]*RunningApp{}
	for _, n := range nodes {
		if n.exePath == "" {
			continue
		}
		key := strings.ToLower(n.exePath)
		app, exists := grouped[key]
		if !exists {
			app = &RunningApp{
				Name:             filepath.Base(n.exePath),
				ExePath:          n.exePath,
				SuggestedPattern: SuggestPathPattern(n.exePath),
			}
			grouped[key] = app
		}
		app.ProcessCount++
		app.PIDs = append(app.PIDs, n.pid)
	}

	out := make([]RunningApp, 0, len(grouped))
	for _, app := range grouped {
		out = append(out, *app)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

var squirrelVersionDirRe = regexp.MustCompile(`(?i)\\app-\d+(?:\.\d+)+\\`)

// SuggestPathPattern converts versioned Squirrel/Electron paths into update-resilient patterns.
func SuggestPathPattern(exePath string) string {
	if exePath == "" {
		return ""
	}
	if squirrelVersionDirRe.MatchString(exePath) {
		return squirrelVersionDirRe.ReplaceAllString(exePath, `\app-*\`)
	}
	return ""
}

// userProfileRoots returns real Windows user profile directories so discovery works even under LocalSystem service.
func userProfileRoots() []string {
	seen := map[string]struct{}{}
	var roots []string
	add := func(dir string) {
		if dir == "" {
			return
		}
		clean := filepath.Clean(dir)
		lower := strings.ToLower(clean)
		if strings.Contains(lower, `\systemprofile`) {
			return
		}
		if _, ok := seen[lower]; ok {
			return
		}
		if info, err := os.Stat(clean); err == nil && info.IsDir() {
			seen[lower] = struct{}{}
			roots = append(roots, clean)
		}
	}

	if cur := os.Getenv("USERPROFILE"); cur != "" {
		add(cur)
	}

	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	usersDir := filepath.Join(sysDrive+`\`, "Users")
	if entries, err := os.ReadDir(usersDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			lowerName := strings.ToLower(e.Name())
			if lowerName == "public" || lowerName == "default" || lowerName == "default user" || lowerName == "all users" {
				continue
			}
			add(filepath.Join(usersDir, e.Name()))
		}
	}
	return roots
}

func expandPatternForUsers(pat string, userRoots []string) []string {
	needsUser := strings.Contains(strings.ToUpper(pat), "%LOCALAPPDATA%") ||
		strings.Contains(strings.ToUpper(pat), "%APPDATA%") ||
		strings.Contains(strings.ToUpper(pat), "%USERPROFILE%")
	if !needsUser || len(userRoots) == 0 {
		return []string{rules.ExpandWindowsEnv(pat)}
	}
	var out []string
	for _, root := range userRoots {
		p := pat
		p = replaceEnvInsensitive(p, "%USERPROFILE%", root)
		p = replaceEnvInsensitive(p, "%LOCALAPPDATA%", filepath.Join(root, "AppData", "Local"))
		p = replaceEnvInsensitive(p, "%APPDATA%", filepath.Join(root, "AppData", "Roaming"))
		out = append(out, rules.ExpandWindowsEnv(p))
	}
	return out
}

func replaceEnvInsensitive(s, envVar, val string) string {
	re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(envVar))
	return re.ReplaceAllString(s, val)
}

func isValidExecutable(p string) bool {
	if p == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(p))
	if strings.HasPrefix(base, "uninstall") || strings.HasPrefix(base, "unins") {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// ScanInstalledApps searches standard paths across user profiles, Squirrel folders, Registry, PATH, and WindowsApps MSIX packages.
// Returns all known catalog apps with Found status so the UI can clearly show what was found and what was not.
func ScanInstalledApps() ([]DiscoveredApp, error) {
	var cat catalogFile
	if err := json.Unmarshal(assets.AppCatalogJSON, &cat); err != nil {
		return nil, err
	}

	userRoots := userProfileRoots()
	msixPkgs := scanWindowsAppsPackages()
	var results []DiscoveredApp

	for _, app := range cat.Apps {
		var checked []string
		var item *DiscoveredApp

		// 1. Standard paths & Squirrel glob patterns across all user profiles
		for _, pat := range app.StandardPaths {
			checked = append(checked, pat)
			for _, expanded := range expandPatternForUsers(pat, userRoots) {
				var matches []string
				if strings.ContainsAny(expanded, "*?") {
					matches, _ = filepath.Glob(expanded)
				} else if isValidExecutable(expanded) {
					matches = []string{expanded}
				}
				var valid []string
				for _, m := range matches {
					if isValidExecutable(m) {
						valid = append(valid, m)
					}
				}
				if len(valid) > 0 {
					sort.Strings(valid)
					latest := valid[len(valid)-1]
					source := "standard"
					matchType := config.MatchExactPath
					recVal := latest
					if strings.ContainsAny(pat, "*?") {
						source = "squirrel"
						matchType = config.MatchGlobPath
						recVal = SuggestPathPattern(latest)
						if recVal == "" {
							recVal = latest
						}
					}
					item = &DiscoveredApp{
						ID:                     app.ID,
						Name:                   app.Name,
						Category:               app.Category,
						Found:                  true,
						Source:                 source,
						ExePath:                latest,
						CheckedPaths:           checked,
						RecommendedMatchType:   matchType,
						RecommendedValue:       recVal,
						IncludeChildrenDefault: app.IncludeChildrenDefault,
					}
					break
				}
			}
			if item != nil {
				break
			}
		}

		// 2. MSIX / WindowsApps
		if item == nil {
			for _, prefix := range app.MSIXPrefixes {
				checked = append(checked, `WindowsApps\`+prefix+"*")
				for _, pkg := range msixPkgs {
					if strings.HasPrefix(strings.ToLower(pkg.folderName), strings.ToLower(prefix)) {
						exe := findMainExeInDir(pkg.fullPath)
						if isValidExecutable(exe) {
							item = &DiscoveredApp{
								ID:                     app.ID,
								Name:                   app.Name,
								Category:               app.Category,
								Found:                  true,
								Source:                 "msix",
								ExePath:                exe,
								CheckedPaths:           checked,
								MSIXFamily:             pkg.familyName,
								RecommendedMatchType:   config.MatchMSIXFamily,
								RecommendedValue:       pkg.familyName,
								IncludeChildrenDefault: app.IncludeChildrenDefault,
							}
							break
						}
					}
				}
				if item != nil {
					break
				}
			}
		}

		// 3. Windows Registry App Paths fallback
		if item == nil {
			for _, regExe := range app.RegistryAppNames {
				if resolved := lookupRegistryAppPath(regExe); isValidExecutable(resolved) {
					item = &DiscoveredApp{
						ID:                     app.ID,
						Name:                   app.Name,
						Category:               app.Category,
						Found:                  true,
						Source:                 "registry",
						ExePath:                resolved,
						CheckedPaths:           checked,
						RecommendedMatchType:   config.MatchExactPath,
						RecommendedValue:       resolved,
						IncludeChildrenDefault: app.IncludeChildrenDefault,
					}
					break
				}
			}
		}

		// 4. PATH / CLI lookup fallback
		if item == nil {
			for _, bin := range app.PathBinaries {
				checked = append(checked, "PATH:"+bin)
				if lp, err := exec.LookPath(bin); err == nil && isValidExecutable(lp) {
					item = &DiscoveredApp{
						ID:                     app.ID,
						Name:                   app.Name,
						Category:               app.Category,
						Found:                  true,
						Source:                 "path",
						ExePath:                lp,
						CheckedPaths:           checked,
						RecommendedMatchType:   config.MatchExactPath,
						RecommendedValue:       lp,
						IncludeChildrenDefault: app.IncludeChildrenDefault,
					}
					break
				}
			}
		}

		if item == nil {
			item = &DiscoveredApp{
				ID:                     app.ID,
				Name:                   app.Name,
				Category:               app.Category,
				Note:                   app.Note,
				Found:                  false,
				Source:                 "not_found",
				CheckedPaths:           checked,
				IncludeChildrenDefault: app.IncludeChildrenDefault,
			}
		} else {
			item.Note = app.Note
			for _, extraPat := range app.ExtraPaths {
				for _, expanded := range expandPatternForUsers(extraPat, userRoots) {
					if isValidExecutable(expanded) {
						item.ExtraExePaths = append(item.ExtraExePaths, expanded)
						item.ExtraItems = append(item.ExtraItems, config.AppMatchItem{
							MatchType: config.MatchExactPath,
							Value:     expanded,
							Label:     filepath.Base(expanded),
						})
						break
					}
				}
			}
			for _, procName := range app.ExtraProcessNames {
				item.ExtraExePaths = append(item.ExtraExePaths, procName)
				item.ExtraItems = append(item.ExtraItems, config.AppMatchItem{
					MatchType: config.MatchProcessName,
					Value:     procName,
					Label:     procName,
				})
			}
		}
		results = append(results, *item)
	}

	// Sort: Found first, then alphabetical
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Found != results[j].Found {
			return results[i].Found
		}
		return strings.ToLower(results[i].Name) < strings.ToLower(results[j].Name)
	})
	return results, nil
}

// ResolveChildProcesses builds child executable paths per rule ID when IncludeChildren is enabled.
func ResolveChildProcesses(cfg config.AppConfig) map[string][]string {
	selfExe, _ := os.Executable()
	res := map[string][]string{}
	nodes, err := snapshotProcesses()
	if err != nil {
		return res
	}

	childrenByParent := make(map[uint32][]procNode)
	for _, n := range nodes {
		childrenByParent[n.parentPID] = append(childrenByParent[n.parentPID], n)
	}

	for _, r := range cfg.Rules {
		if !r.Enabled || !r.Apps.IncludeChildren {
			continue
		}
		walked := walkRuleChildren(nodes, childrenByParent, r, selfExe)
		for _, ch := range walked {
			res[r.ID] = append(res[r.ID], ch.ChildPath)
		}
	}
	return res
}

type DiscoveredChild struct {
	RuleID     string `json:"rule_id"`
	RuleName   string `json:"rule_name"`
	ParentName string `json:"parent_name"`
	ChildName  string `json:"child_name"`
	ChildPath  string `json:"child_path"`
}

var noiseChildBinaries = map[string]struct{}{
	"conhost.exe":            {},
	"openconsole.exe":        {},
	"explorer.exe":           {},
	"werfault.exe":           {},
	"wermgr.exe":             {},
	"dllhost.exe":            {},
	"runtimebroker.exe":      {},
	"taskhostw.exe":          {},
	"searchhost.exe":         {},
	"smartscreen.exe":        {},
	"sihost.exe":             {},
	"ctfmon.exe":             {},
	"backgroundtaskhost.exe": {},
}

// IsNoiseChildProcess returns true for the proxy executable itself and OS shell/console host helpers.
func IsNoiseChildProcess(exePath, selfExe string) bool {
	if exePath == "" {
		return true
	}
	clean := strings.ToLower(filepath.Clean(exePath))
	if selfExe != "" && clean == strings.ToLower(filepath.Clean(selfExe)) {
		return true
	}
	base := strings.ToLower(filepath.Base(clean))
	if strings.HasPrefix(base, "uninstall") || strings.HasPrefix(base, "unins") {
		return true
	}
	_, isNoise := noiseChildBinaries[base]
	return isNoise
}

// DiscoverNewChildProcesses finds running child processes of enabled rules with IncludeChildren
// that are not yet covered by the rule's items or ignored list.
func DiscoverNewChildProcesses(cfg config.AppConfig, selfExe string) []DiscoveredChild {
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	nodes, err := snapshotProcesses()
	if err != nil {
		return nil
	}

	childrenByParent := make(map[uint32][]procNode)
	for _, n := range nodes {
		childrenByParent[n.parentPID] = append(childrenByParent[n.parentPID], n)
	}

	var discovered []DiscoveredChild
	for _, r := range cfg.Rules {
		if !r.Enabled || !r.Apps.IncludeChildren || r.Apps.Mode == "any" || r.Apps.Mode == "" {
			continue
		}
		for _, ch := range walkRuleChildren(nodes, childrenByParent, r, selfExe) {
			if matchesRuleItems(ch.ChildPath, r.Apps.Items) {
				continue
			}
			discovered = append(discovered, ch)
		}
	}
	return discovered
}

func walkRuleChildren(nodes []procNode, childrenByParent map[uint32][]procNode, r config.RoutingRule, selfExe string) []DiscoveredChild {
	seedItems := make([]config.AppMatchItem, 0, len(r.Apps.Items))
	for _, it := range r.Apps.Items {
		if !it.AutoChild {
			seedItems = append(seedItems, it)
		}
	}
	if len(seedItems) == 0 {
		seedItems = r.Apps.Items
	}

	ignored := make(map[string]struct{}, len(r.Apps.IgnoredChildren))
	for _, p := range r.Apps.IgnoredChildren {
		if p != "" {
			ignored[strings.ToLower(filepath.Clean(p))] = struct{}{}
		}
	}

	nodeByPID := make(map[uint32]procNode, len(nodes))
	var seedPIDs []uint32
	for _, n := range nodes {
		nodeByPID[n.pid] = n
		if n.exePath == "" {
			continue
		}
		if matchesRuleItems(n.exePath, seedItems) {
			seedPIDs = append(seedPIDs, n.pid)
		}
	}
	if len(seedPIDs) == 0 {
		return nil
	}

	visited := map[uint32]bool{}
	queue := append([]uint32(nil), seedPIDs...)
	seenPaths := map[string]struct{}{}
	var out []DiscoveredChild

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true
		parentNode := nodeByPID[cur]

		for _, ch := range childrenByParent[cur] {
			queue = append(queue, ch.pid)
			if ch.exePath == "" || IsNoiseChildProcess(ch.exePath, selfExe) {
				continue
			}
			cleanLower := strings.ToLower(filepath.Clean(ch.exePath))
			if _, skip := ignored[cleanLower]; skip {
				continue
			}
			if _, dup := seenPaths[cleanLower]; dup {
				continue
			}
			seenPaths[cleanLower] = struct{}{}
			parentName := parentNode.name
			if parentName == "" {
				parentName = r.Name
			}
			out = append(out, DiscoveredChild{
				RuleID:     r.ID,
				RuleName:   r.Name,
				ParentName: parentName,
				ChildName:  filepath.Base(ch.exePath),
				ChildPath:  ch.exePath,
			})
		}
	}
	return out
}

type RunningRuleApp struct {
	RuleID       string   `json:"rule_id"`
	RuleName     string   `json:"rule_name"`
	AppName      string   `json:"app_name"`
	ExePath      string   `json:"exe_path"`
	ProcessCount int      `json:"process_count"`
	PIDs         []uint32 `json:"pids"`
	KillPIDs     []uint32 `json:"kill_pids"`
	IsGUI        bool     `json:"is_gui"`
}

// CheckRunningRuleApps returns currently running apps that match enabled proxy match_list rules,
// along with their PIDs and child PIDs so the UI can prompt the user to restart them cleanly.
func CheckRunningRuleApps(cfg config.AppConfig) ([]RunningRuleApp, error) {
	selfExe, _ := os.Executable()
	nodes, err := snapshotProcesses()
	if err != nil {
		return nil, err
	}

	childrenByParent := make(map[uint32][]procNode)
	for _, n := range nodes {
		childrenByParent[n.parentPID] = append(childrenByParent[n.parentPID], n)
	}

	var results []RunningRuleApp
	seenExe := make(map[string]struct{})

	for _, r := range cfg.Rules {
		if !r.Enabled || r.Action.Type != config.ActionProxy || r.Action.OutboundID == "" {
			continue
		}
		if r.Apps.Mode != "match_list" && r.Apps.Mode != "discovered_or_glob" {
			continue
		}

		primaryItems := make([]config.AppMatchItem, 0, len(r.Apps.Items))
		for _, it := range r.Apps.Items {
			if !it.AutoChild {
				primaryItems = append(primaryItems, it)
			}
		}
		if len(primaryItems) == 0 {
			primaryItems = r.Apps.Items
		}

		byExe := make(map[string]*RunningRuleApp)
		var order []string
		for _, n := range nodes {
			if n.exePath == "" || IsNoiseChildProcess(n.exePath, selfExe) {
				continue
			}
			if !matchesRuleItems(n.exePath, primaryItems) {
				continue
			}
			key := strings.ToLower(filepath.Clean(n.exePath))
			entry, exists := byExe[key]
			if !exists {
				entry = &RunningRuleApp{
					RuleID:   r.ID,
					RuleName: r.Name,
					AppName:  filepath.Base(n.exePath),
					ExePath:  n.exePath,
					IsGUI:    isGUIExecutable(n.exePath),
				}
				byExe[key] = entry
				order = append(order, key)
			}
			entry.ProcessCount++
			entry.PIDs = append(entry.PIDs, n.pid)
			entry.KillPIDs = append(entry.KillPIDs, n.pid)
		}

		for _, key := range order {
			if _, already := seenExe[key]; already {
				continue
			}
			seenExe[key] = struct{}{}
			entry := byExe[key]

			if r.Apps.IncludeChildren {
				visited := make(map[uint32]bool)
				killSet := make(map[uint32]struct{}, len(entry.KillPIDs))
				for _, pid := range entry.KillPIDs {
					killSet[pid] = struct{}{}
				}
				queue := append([]uint32(nil), entry.PIDs...)
				for len(queue) > 0 {
					cur := queue[0]
					queue = queue[1:]
					if visited[cur] {
						continue
					}
					visited[cur] = true
					for _, ch := range childrenByParent[cur] {
						queue = append(queue, ch.pid)
						if ch.exePath == "" || IsNoiseChildProcess(ch.exePath, selfExe) {
							continue
						}
						if _, dup := killSet[ch.pid]; !dup {
							killSet[ch.pid] = struct{}{}
							entry.KillPIDs = append(entry.KillPIDs, ch.pid)
						}
					}
				}
			}
			results = append(results, *entry)
		}
	}
	return results, nil
}

func isGUIExecutable(exePath string) bool {
	f, err := pe.Open(exePath)
	if err != nil {
		return false
	}
	defer f.Close()
	const imageSubsystemWindowsGUI = 2
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		return oh.Subsystem == imageSubsystemWindowsGUI
	case *pe.OptionalHeader32:
		return oh.Subsystem == imageSubsystemWindowsGUI
	default:
		return false
	}
}

func matchesRuleItems(exePath string, items []config.AppMatchItem) bool {
	lowerPath := strings.ToLower(exePath)
	baseName := strings.ToLower(filepath.Base(exePath))
	for _, item := range items {
		expanded := strings.ToLower(rules.ExpandWindowsEnv(item.Value))
		switch item.MatchType {
		case config.MatchExactPath:
			if lowerPath == expanded {
				return true
			}
		case config.MatchProcessName:
			if baseName == strings.ToLower(item.Value) {
				return true
			}
		case config.MatchGlobPath:
			rx := regexp.MustCompile(rules.GlobToWindowsRegex(rules.ExpandWindowsEnv(item.Value)))
			if rx.MatchString(exePath) {
				return true
			}
		case config.MatchFolderRecursive:
			prefix := strings.TrimSuffix(strings.TrimSuffix(expanded, "**"), `\`) + `\`
			if strings.HasPrefix(lowerPath, prefix) {
				return true
			}
		case config.MatchMSIXFamily:
			familyPrefix := strings.ToLower(strings.Split(item.Value, "_")[0])
			if strings.Contains(lowerPath, `\windowsapps\`+familyPrefix) {
				return true
			}
		}
	}
	return false
}

type msixPackage struct {
	folderName string
	familyName string
	fullPath   string
}

func scanWindowsAppsPackages() []msixPackage {
	progFiles := os.Getenv("ProgramFiles")
	if progFiles == "" {
		progFiles = `C:\Program Files`
	}
	appsDir := filepath.Join(progFiles, "WindowsApps")
	entries, err := os.ReadDir(appsDir)
	if err != nil {
		return nil
	}
	var out []msixPackage
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		parts := strings.Split(name, "_")
		family := name
		if len(parts) >= 5 {
			family = parts[0] + "_" + parts[len(parts)-1]
		}
		out = append(out, msixPackage{
			folderName: name,
			familyName: family,
			fullPath:   filepath.Join(appsDir, name),
		})
	}
	return out
}

func findMainExeInDir(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".exe") {
			return filepath.Join(dir, e.Name())
		}
	}
	return ""
}

func lookupRegistryAppPath(exeName string) string {
	subkey := `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\` + exeName
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		k, err := registry.OpenKey(root, subkey, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		val, _, err := k.GetStringValue("")
		_ = k.Close()
		if err == nil && val != "" {
			clean := strings.Trim(val, `" `)
			if isValidExecutable(clean) {
				return clean
			}
		}
	}
	return ""
}
