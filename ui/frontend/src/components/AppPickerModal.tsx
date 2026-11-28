import { useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  CheckCircle2,
  FolderOpen,
  Layers,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
  X,
  XCircle
} from "lucide-react";
import { api } from "../api";
import type {
  AppMatchItem,
  AppMatchType,
  DiscoveredApp,
  OutboundProfile,
  RoutingRule,
  RunningApp
} from "../types";
import { AppIcon } from "./ServiceIcon";

export interface AppPickGroup {
  ruleName?: string;
  items: AppMatchItem[];
  includeChildren: boolean;
}

export interface AppPickSubmission {
  groups: AppPickGroup[];
  targetRuleId: string; // "__new__" or existing rule id
  actionType: "proxy" | "direct" | "block";
  outboundId: string;
}

interface Props {
  open: boolean;
  rules: RoutingRule[];
  outbounds: OutboundProfile[];
  initialTargetRuleId?: string;
  onClose: () => void;
  onSubmit: (submission: AppPickSubmission) => Promise<void> | void;
}

type DiscoverCategoryFilter = "all" | "found" | "ai_client" | "ide" | "cli" | "browser";

const sourceLabel: Record<string, string> = {
  standard: "Стандартный путь",
  squirrel: "Версионная папка",
  msix: "Microsoft Store",
  registry: "Реестр Windows",
  path: "PATH",
  not_found: "Не найдено"
};

const matchTypeShortLabel: Record<AppMatchType, string> = {
  exact_path: "Точный путь",
  glob_path: "Шаблон",
  folder_recursive: "Папка",
  process_name: "Имя процесса",
  msix_family: "MSIX"
};

const matchTypeHelp: Record<AppMatchType, { placeholder: string; hint: string }> = {
  exact_path: {
    placeholder: "C:\\Program Files\\MyApp\\app.exe",
    hint: "Сработает только для указанного .exe по точному пути. Поддерживаются переменные %LOCALAPPDATA%, %USERPROFILE%, %ProgramFiles%."
  },
  glob_path: {
    placeholder: "%LOCALAPPDATA%\\AnthropicClaude\\app-*\\claude.exe",
    hint: "Используйте * для одной папки (удобно при автообновлениях) или ** для вложенных папок."
  },
  folder_recursive: {
    placeholder: "C:\\Tools\\MyApp\\**",
    hint: "Перенаправит все исполняемые файлы внутри указанной папки и её подпапок."
  },
  process_name: {
    placeholder: "claude.exe",
    hint: "Сопоставляет любой запущенный процесс с таким именем файла независимо от папки."
  },
  msix_family: {
    placeholder: "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0",
    hint: "Семейство пакетов Microsoft Store (WindowsApps)."
  }
};

function normalizeVal(v: string): string {
  return v.trim().toLowerCase().replace(/\\+$/, "");
}

function splitPathDisplay(fullPath: string): { primary: string; dir: string } {
  const clean = fullPath.trim();
  if (!clean) return { primary: "—", dir: "" };
  const parts = clean.split("\\");
  if (parts.length <= 1) return { primary: clean, dir: "" };
  const last = parts[parts.length - 1];
  const prev = parts[parts.length - 2];
  if (parts.length >= 3 && (last === "**" || prev.includes("*"))) {
    return {
      primary: `${prev}\\${last}`,
      dir: parts.slice(0, -2).join("\\")
    };
  }
  return {
    primary: last,
    dir: parts.slice(0, -1).join("\\")
  };
}

function isWindowsSystemExe(exePath: string): boolean {
  return /^[a-z]:\\windows\\/i.test(exePath.trim());
}

function deriveRuleNameFromPath(p: string): string {
  const clean = p.trim().replace(/\\+$/, "");
  if (!clean) return "";
  const parts = clean.split("\\").filter(Boolean);
  const last = parts[parts.length - 1] || "";
  if (last === "**" || last === "*") {
    return parts[parts.length - 2] || "Папка";
  }
  return last.replace(/\.exe$/i, "") || last;
}

export function AppPickerModal({
  open,
  rules,
  outbounds,
  initialTargetRuleId,
  onClose,
  onSubmit
}: Props) {
  const [tab, setTab] = useState<"discover" | "running" | "file">("discover");
  const [discoverQuery, setDiscoverQuery] = useState("");
  const [discoverFilter, setDiscoverFilter] = useState<DiscoverCategoryFilter>("all");
  const [runningQuery, setRunningQuery] = useState("");
  const [hideSystem, setHideSystem] = useState(true);

  const [includeChildren, setIncludeChildren] = useState(true);
  const [running, setRunning] = useState<RunningApp[]>([]);
  const [discovered, setDiscovered] = useState<DiscoveredApp[]>([]);
  const [loadingRunning, setLoadingRunning] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [iconsByPath, setIconsByPath] = useState<Record<string, string>>({});
  const iconsRef = useRef<Record<string, string>>({});

  const [selectedDiscoverIds, setSelectedDiscoverIds] = useState<string[]>([]);
  const [selectedRunningPaths, setSelectedRunningPaths] = useState<string[]>([]);

  // Manual tab state
  const [manualPath, setManualPath] = useState("");
  const [matchType, setMatchType] = useState<AppMatchType>("exact_path");
  const [suggestedPattern, setSuggestedPattern] = useState("");
  const [manualQueue, setManualQueue] = useState<AppMatchItem[]>([]);

  // Footer target / routing options
  const [targetRuleId, setTargetRuleId] = useState<string>("__new__");
  const [outboundChoice, setOutboundChoice] = useState<string>("");
  const [customRuleName, setCustomRuleName] = useState("");
  const [combineIntoOneRule, setCombineIntoOneRule] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const editableRules = useMemo(
    () => rules.filter((r) => r.source !== "system" && r.apps.mode === "match_list"),
    [rules]
  );

  // Initialize modal state whenever opened
  useEffect(() => {
    if (!open) return;
    setSelectedDiscoverIds([]);
    setSelectedRunningPaths([]);
    setManualPath("");
    setSuggestedPattern("");
    setManualQueue([]);
    setCustomRuleName("");
    setCombineIntoOneRule(false);
    setTargetRuleId(initialTargetRuleId || "__new__");
    setOutboundChoice(outbounds[0]?.id ?? "");
    setIncludeChildren(true);
    void loadRunning();
    void loadDiscovered();
    setTimeout(() => searchInputRef.current?.focus(), 40);
  }, [open, initialTargetRuleId]);

  async function fetchMissingIcons(paths: string[]) {
    const missing = Array.from(
      new Set(
        paths
          .map((p) => p.trim())
          .filter((p) => p !== "" && !(p in iconsRef.current))
      )
    );
    if (missing.length === 0) return;
    try {
      const fetched = await api.getAppIcons(missing);
      const next = { ...iconsRef.current };
      for (const p of missing) {
        next[p] = fetched[p] || "";
      }
      iconsRef.current = next;
      setIconsByPath(next);
    } catch {
      // ignore icon fetch failure
    }
  }

  async function loadRunning() {
    setLoadingRunning(true);
    try {
      const list = await api.listRunningApps();
      setRunning(list);
      void fetchMissingIcons(list.map((a) => a.exe_path));
    } catch {
      setRunning([]);
    } finally {
      setLoadingRunning(false);
    }
  }

  async function loadDiscovered() {
    setScanning(true);
    try {
      const list = await api.scanInstalledApps();
      setDiscovered(list);
      void fetchMissingIcons(list.filter((d) => d.found && d.exe_path).map((d) => d.exe_path));
    } catch {
      setDiscovered([]);
    } finally {
      setScanning(false);
    }
  }

  // Lookup existing rule name by value / exe / process name
  const existingRuleByValue = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of rules) {
      if (r.apps.mode !== "match_list" || !r.apps.items) continue;
      for (const it of r.apps.items) {
        const key = normalizeVal(it.value);
        if (key && !map.has(key)) {
          map.set(key, r.name);
        }
        const base = it.value.split("\\").pop()?.toLowerCase();
        if (base && it.match_type === "process_name" && !map.has(base)) {
          map.set(base, r.name);
        }
      }
    }
    return map;
  }, [rules]);

  function findRuleForDiscovered(d: DiscoveredApp): string | undefined {
    const candidates = [
      d.recommended_value,
      d.exe_path,
      d.msix_family || "",
      ...(d.extra_items || []).map((i) => i.value)
    ];
    for (const c of candidates) {
      const hit = existingRuleByValue.get(normalizeVal(c));
      if (hit) return hit;
    }
    return undefined;
  }

  function findRuleForRunning(app: RunningApp): string | undefined {
    const candidates = [app.exe_path, app.suggested_pattern || "", app.name];
    for (const c of candidates) {
      const hit = existingRuleByValue.get(normalizeVal(c));
      if (hit) return hit;
    }
    return undefined;
  }

  const foundCount = useMemo(
    () => discovered.filter((d) => d.found).length,
    [discovered]
  );

  const filteredDiscovered = useMemo(() => {
    const q = discoverQuery.trim().toLowerCase();
    return discovered.filter((d) => {
      if (discoverFilter === "found" && !d.found) return false;
      if (
        discoverFilter !== "all" &&
        discoverFilter !== "found" &&
        d.category !== discoverFilter
      ) {
        return false;
      }
      if (!q) return true;
      return (
        d.name.toLowerCase().includes(q) ||
        d.exe_path.toLowerCase().includes(q) ||
        d.category.toLowerCase().includes(q) ||
        (d.note && d.note.toLowerCase().includes(q)) ||
        (d.extra_exe_paths || []).some((p) => p.toLowerCase().includes(q))
      );
    });
  }, [discovered, discoverQuery, discoverFilter]);

  const systemHiddenCount = useMemo(() => {
    if (!hideSystem) return 0;
    const q = runningQuery.trim().toLowerCase();
    return running.filter((r) => {
      if (!isWindowsSystemExe(r.exe_path)) return false;
      if (!q) return true;
      return r.name.toLowerCase().includes(q) || r.exe_path.toLowerCase().includes(q);
    }).length;
  }, [running, hideSystem, runningQuery]);

  const filteredRunning = useMemo(() => {
    const q = runningQuery.trim().toLowerCase();
    return running.filter((r) => {
      if (hideSystem && isWindowsSystemExe(r.exe_path)) return false;
      if (!q) return true;
      return r.name.toLowerCase().includes(q) || r.exe_path.toLowerCase().includes(q);
    });
  }, [running, runningQuery, hideSystem]);

  function discoveredToItems(d: DiscoveredApp): AppMatchItem[] {
    const primary: AppMatchItem = {
      match_type: d.recommended_match_type,
      value: d.recommended_value || d.exe_path,
      label: d.exe_path.split("\\").pop() || d.name
    };
    return [primary, ...(d.extra_items || [])];
  }

  function runningToItem(app: RunningApp): AppMatchItem {
    const usePattern = Boolean(app.suggested_pattern);
    return {
      match_type: usePattern ? "glob_path" : "exact_path",
      value: usePattern ? app.suggested_pattern! : app.exe_path,
      label: app.name
    };
  }

  function detectManualSuggestions(raw: string, curType: AppMatchType) {
    const versionMatch = raw.match(/\\app-\d+(?:\.\d+)+\\/i);
    if (versionMatch) {
      setSuggestedPattern(raw.replace(/\\app-\d+(?:\.\d+)+\\/i, "\\app-*\\"));
    } else {
      setSuggestedPattern("");
    }
    if (curType === "exact_path" && raw.includes("**")) {
      setMatchType("folder_recursive");
    }
  }

  async function handleBrowseExe() {
    const p = await api.pickExeFile();
    if (!p) return;
    setManualPath(p);
    setMatchType("exact_path");
    detectManualSuggestions(p, "exact_path");
    if (!customRuleName.trim()) {
      setCustomRuleName(deriveRuleNameFromPath(p));
    }
  }

  async function handleBrowseDir() {
    const d = await api.pickDir();
    if (!d) return;
    const cleanDir = d.replace(/\\+$/, "");
    const nextVal = `${cleanDir}\\**`;
    setManualPath(nextVal);
    setMatchType("folder_recursive");
    setSuggestedPattern("");
    if (!customRuleName.trim()) {
      setCustomRuleName(deriveRuleNameFromPath(nextVal));
    }
  }

  function addCurrentManualToQueue() {
    const val = manualPath.trim();
    if (!val) return;
    const label = deriveRuleNameFromPath(val) || val;
    setManualQueue((prev) => {
      if (prev.some((it) => normalizeVal(it.value) === normalizeVal(val) && it.match_type === matchType)) {
        return prev;
      }
      return [...prev, { match_type: matchType, value: val, label }];
    });
    if (!customRuleName.trim()) {
      setCustomRuleName(label);
    }
    setManualPath("");
    setSuggestedPattern("");
  }

  function resolveOutboundAction(): { actionType: "proxy" | "direct" | "block"; outboundId: string } {
    if (outboundChoice === "__direct__") {
      return { actionType: "direct", outboundId: "" };
    }
    if (outboundChoice === "__block__") {
      return { actionType: "block", outboundId: "" };
    }
    return { actionType: "proxy", outboundId: outboundChoice };
  }

  async function submitGroups(groups: AppPickGroup[]) {
    if (groups.length === 0 || submitting) return;
    setSubmitting(true);
    try {
      const { actionType, outboundId } = resolveOutboundAction();
      await onSubmit({
        groups,
        targetRuleId,
        actionType,
        outboundId
      });
      onClose();
    } finally {
      setSubmitting(false);
    }
  }

  async function handleQuickAddDiscovered(d: DiscoveredApp) {
    if (!d.found) return;
    await submitGroups([
      {
        ruleName: d.name,
        items: discoveredToItems(d),
        includeChildren
      }
    ]);
  }

  async function handleQuickAddRunning(app: RunningApp) {
    await submitGroups([
      {
        ruleName: app.name.replace(/\.exe$/i, "") || app.name,
        items: [runningToItem(app)],
        includeChildren
      }
    ]);
  }

  async function handleConfirmSelection() {
    if (tab === "discover") {
      const chosen = discovered.filter((d) => d.found && selectedDiscoverIds.includes(d.id));
      if (chosen.length === 0) return;
      if (targetRuleId !== "__new__" || combineIntoOneRule || chosen.length === 1) {
        const items = chosen.flatMap(discoveredToItems);
        const ruleName =
          customRuleName.trim() ||
          (chosen.length === 1 ? chosen[0].name : `${chosen[0].name} + ещё ${chosen.length - 1}`);
        await submitGroups([{ ruleName, items, includeChildren }]);
      } else {
        await submitGroups(
          chosen.map((d) => ({
            ruleName: d.name,
            items: discoveredToItems(d),
            includeChildren
          }))
        );
      }
      return;
    }

    if (tab === "running") {
      const chosen = running.filter((r) => selectedRunningPaths.includes(r.exe_path));
      if (chosen.length === 0) return;
      if (targetRuleId !== "__new__" || combineIntoOneRule || chosen.length === 1) {
        const items = chosen.map(runningToItem);
        const firstName = chosen[0].name.replace(/\.exe$/i, "") || chosen[0].name;
        const ruleName =
          customRuleName.trim() ||
          (chosen.length === 1 ? firstName : `${firstName} + ещё ${chosen.length - 1}`);
        await submitGroups([{ ruleName, items, includeChildren }]);
      } else {
        await submitGroups(
          chosen.map((app) => ({
            ruleName: app.name.replace(/\.exe$/i, "") || app.name,
            items: [runningToItem(app)],
            includeChildren
          }))
        );
      }
      return;
    }

    // Tab "file"
    const items = [...manualQueue];
    const trimmed = manualPath.trim();
    if (trimmed) {
      const dup = items.some(
        (it) => normalizeVal(it.value) === normalizeVal(trimmed) && it.match_type === matchType
      );
      if (!dup) {
        items.push({
          match_type: matchType,
          value: trimmed,
          label: deriveRuleNameFromPath(trimmed) || trimmed
        });
      }
    }
    if (items.length === 0) return;
    const ruleName =
      customRuleName.trim() || items[0].label || deriveRuleNameFromPath(items[0].value) || "Приложение";
    await submitGroups([{ ruleName, items, includeChildren }]);
  }

  function toggleDiscoverSelect(id: string) {
    setSelectedDiscoverIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  }

  function toggleRunningSelect(exePath: string) {
    setSelectedRunningPaths((prev) =>
      prev.includes(exePath) ? prev.filter((x) => x !== exePath) : [...prev, exePath]
    );
  }

  const selectionCount =
    tab === "discover"
      ? selectedDiscoverIds.length
      : tab === "running"
      ? selectedRunningPaths.length
      : manualQueue.length + (manualPath.trim() ? 1 : 0);

  const canSubmit = selectionCount > 0 && !submitting;
  const showRuleNameInput =
    targetRuleId === "__new__" &&
    (tab === "file" || selectionCount <= 1 || combineIntoOneRule);

  const manualHasWildcardMismatch =
    matchType === "exact_path" && /[*?]/.test(manualPath);

  if (!open) return null;

  return (
    <div className="modal-backdrop">
      <div className="modal modal-picker">
        <div className="modal-header">
          <span>Добавить приложение в правило</span>
          <button className="btn sm" onClick={onClose} title="Закрыть">
            <X size={14} strokeWidth={1.6} />
          </button>
        </div>

        <div className="modal-body modal-body-flex">
          <div className="tabs">
            <button
              className={`tab ${tab === "discover" ? "active" : ""}`}
              onClick={() => {
                setTab("discover");
                setTimeout(() => searchInputRef.current?.focus(), 20);
              }}
            >
              <Search size={14} strokeWidth={1.6} /> Автопоиск ({foundCount})
            </button>
            <button
              className={`tab ${tab === "running" ? "active" : ""}`}
              onClick={() => {
                setTab("running");
                setTimeout(() => searchInputRef.current?.focus(), 20);
              }}
            >
              <Layers size={14} strokeWidth={1.6} /> Запущенные ({filteredRunning.length})
            </button>
            <button
              className={`tab ${tab === "file" ? "active" : ""}`}
              onClick={() => setTab("file")}
            >
              <FolderOpen size={14} strokeWidth={1.6} /> Указать файл / путь
            </button>
          </div>

          <label className="row muted" style={{ cursor: "pointer", userSelect: "none" }}>
            <input
              type="checkbox"
              checked={includeChildren}
              onChange={(e) => setIncludeChildren(e.target.checked)}
            />
            <span>
              Включать дочерние процессы (IDE, агенты, CLI — подхватываются автоматически в фоне)
            </span>
          </label>

          {tab === "discover" && (
            <>
              <div className="row">
                <div className="search-box">
                  <Search size={14} strokeWidth={1.6} className="search-box-icon" />
                  <input
                    ref={searchInputRef}
                    className="input"
                    placeholder="Поиск по названию, категории или .exe..."
                    value={discoverQuery}
                    onChange={(e) => setDiscoverQuery(e.target.value)}
                  />
                  {discoverQuery && (
                    <button
                      className="search-clear-btn"
                      onClick={() => setDiscoverQuery("")}
                      title="Очистить поиск"
                    >
                      <X size={12} strokeWidth={1.8} />
                    </button>
                  )}
                </div>
                <button className="btn" onClick={loadDiscovered} disabled={scanning}>
                  <RefreshCw size={13} strokeWidth={1.6} className={scanning ? "spin" : ""} />{" "}
                  {scanning ? "Сканирование..." : "Сканировать"}
                </button>
              </div>

              <div className="chip-bar">
                {(
                  [
                    ["all", `Все (${discovered.length})`],
                    ["found", `Найдено (${foundCount})`],
                    ["ai_client", "ИИ-клиенты"],
                    ["ide", "IDE"],
                    ["cli", "CLI"],
                    ["browser", "Браузеры"]
                  ] as [DiscoverCategoryFilter, string][]
                ).map(([key, label]) => (
                  <button
                    key={key}
                    className={`chip ${discoverFilter === key ? "active" : ""}`}
                    onClick={() => setDiscoverFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="picker-table-wrap">
                <table className="picker-table">
                  <colgroup>
                    <col style={{ width: 34 }} />
                    <col style={{ width: "33%" }} />
                    <col style={{ width: 132 }} />
                    <col />
                    <col style={{ width: 48 }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th></th>
                      <th>Приложение</th>
                      <th>Статус / Тип</th>
                      <th>Путь / Маска</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDiscovered.map((d) => {
                      const selected = selectedDiscoverIds.includes(d.id);
                      const inRule = findRuleForDiscovered(d);
                      const targetPath = d.found
                        ? d.recommended_value || d.exe_path
                        : d.checked_paths?.[0] || "";
                      const { primary, dir } = splitPathDisplay(targetPath);
                      const fullTooltip = d.found
                        ? [d.recommended_value || d.exe_path, d.exe_path, ...(d.extra_exe_paths || [])]
                            .filter(Boolean)
                            .join("\n")
                        : `Проверено:\n${(d.checked_paths || []).join("\n")}`;

                      return (
                        <tr
                          key={d.id}
                          className={`picker-row ${selected ? "selected" : ""} ${!d.found ? "disabled" : ""}`}
                          onClick={() => d.found && toggleDiscoverSelect(d.id)}
                          onDoubleClick={() => d.found && void handleQuickAddDiscovered(d)}
                        >
                          <td onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              disabled={!d.found}
                              checked={selected}
                              onChange={() => toggleDiscoverSelect(d.id)}
                            />
                          </td>
                          <td>
                            <div className="app-cell">
                              <AppIcon
                                hint={`${d.id} ${d.name}`}
                                iconUrl={d.found ? iconsByPath[d.exe_path] : undefined}
                                category={d.category}
                                size={18}
                              />
                              <div className="app-cell-body">
                                <div className="app-title-row">
                                  <span>{d.name}</span>
                                  {inRule && (
                                    <span className="badge blue" title={`Уже используется в правиле «${inRule}»`}>
                                      В правилах
                                    </span>
                                  )}
                                </div>
                                {d.note && (
                                  <div className="muted" style={{ fontSize: 11, lineHeight: 1.3 }}>
                                    {d.note}
                                  </div>
                                )}
                                <div className="muted" style={{ fontSize: 10.5 }}>
                                  {sourceLabel[d.source] || d.source}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td>
                            <div style={{ display: "flex", flexDirection: "column", gap: 4, alignItems: "flex-start" }}>
                              {d.found ? (
                                <span className="badge green">
                                  <CheckCircle2 size={11} strokeWidth={1.6} /> Найдено
                                </span>
                              ) : (
                                <span className="badge" title={fullTooltip}>
                                  <XCircle size={11} strokeWidth={1.6} /> Не найдено
                                </span>
                              )}
                              {d.found && (
                                <span className="badge">
                                  {matchTypeShortLabel[d.recommended_match_type] || d.recommended_match_type}
                                </span>
                              )}
                            </div>
                          </td>
                          <td title={fullTooltip}>
                            <div className="path-stack">
                              <span className="path-file">{primary}</span>
                              {dir && <span className="path-dir">{dir}</span>}
                              {d.found && d.extra_exe_paths && d.extra_exe_paths.length > 0 && (
                                <span className="path-extra">
                                  + {d.extra_exe_paths.map((p) => p.split("\\").pop()).join(", ")}
                                </span>
                              )}
                            </div>
                          </td>
                          <td onClick={(e) => e.stopPropagation()} style={{ textAlign: "right" }}>
                            {d.found && (
                              <button
                                className={`btn sm ${selected ? "primary" : ""}`}
                                title="Добавить сразу"
                                disabled={submitting}
                                onClick={() => void handleQuickAddDiscovered(d)}
                              >
                                <Plus size={13} strokeWidth={1.6} />
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                    {filteredDiscovered.length === 0 && (
                      <tr>
                        <td colSpan={5} className="muted" style={{ textAlign: "center", padding: 24 }}>
                          {scanning
                            ? "Сканирование установленных приложений..."
                            : "Ничего не найдено по выбранным фильтрам"}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {tab === "running" && (
            <>
              <div className="row" style={{ flexWrap: "wrap" }}>
                <div className="search-box">
                  <Search size={14} strokeWidth={1.6} className="search-box-icon" />
                  <input
                    ref={searchInputRef}
                    className="input"
                    placeholder="Поиск по имени процесса или пути .exe..."
                    value={runningQuery}
                    onChange={(e) => setRunningQuery(e.target.value)}
                  />
                  {runningQuery && (
                    <button
                      className="search-clear-btn"
                      onClick={() => setRunningQuery("")}
                      title="Очистить поиск"
                    >
                      <X size={12} strokeWidth={1.8} />
                    </button>
                  )}
                </div>
                <label
                  className="row muted"
                  style={{ cursor: "pointer", userSelect: "none", whiteSpace: "nowrap" }}
                  title="Скрывать фоновые процессы из папки C:\Windows"
                >
                  <input
                    type="checkbox"
                    checked={hideSystem}
                    onChange={(e) => setHideSystem(e.target.checked)}
                  />
                  <span>Скрыть системные</span>
                </label>
                <button
                  className="btn"
                  onClick={loadRunning}
                  disabled={loadingRunning}
                  title="Обновить список процессов"
                >
                  <RefreshCw size={14} strokeWidth={1.6} className={loadingRunning ? "spin" : ""} />
                </button>
              </div>

              <div className="picker-table-wrap">
                <table className="picker-table">
                  <colgroup>
                    <col style={{ width: 34 }} />
                    <col style={{ width: "36%" }} />
                    <col />
                    <col style={{ width: 48 }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th></th>
                      <th>Процесс</th>
                      <th>Путь</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredRunning.map((app) => {
                      const selected = selectedRunningPaths.includes(app.exe_path);
                      const inRule = findRuleForRunning(app);
                      const targetPath = app.suggested_pattern || app.exe_path;
                      const { primary, dir } = splitPathDisplay(targetPath);

                      return (
                        <tr
                          key={app.exe_path}
                          className={`picker-row ${selected ? "selected" : ""}`}
                          onClick={() => toggleRunningSelect(app.exe_path)}
                          onDoubleClick={() => void handleQuickAddRunning(app)}
                        >
                          <td onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              checked={selected}
                              onChange={() => toggleRunningSelect(app.exe_path)}
                            />
                          </td>
                          <td>
                            <div className="app-cell">
                              <AppIcon
                                hint={app.name}
                                iconUrl={iconsByPath[app.exe_path]}
                                preferExeIcon
                                size={18}
                              />
                              <div className="app-cell-body">
                                <div className="app-title-row">
                                  <span>{app.name}</span>
                                  {app.process_count > 1 && (
                                    <span className="badge">{app.process_count} проц.</span>
                                  )}
                                  {app.suggested_pattern && (
                                    <span
                                      className="badge green"
                                      title={`Обнаружена версионная папка — сохранится как шаблон:\n${app.suggested_pattern}`}
                                    >
                                      Шаблон app-*
                                    </span>
                                  )}
                                  {inRule && (
                                    <span className="badge blue" title={`Уже используется в правиле «${inRule}»`}>
                                      В правилах
                                    </span>
                                  )}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td title={app.exe_path}>
                            <div className="path-stack">
                              <span className="path-file">{primary}</span>
                              {dir && <span className="path-dir">{dir}</span>}
                            </div>
                          </td>
                          <td onClick={(e) => e.stopPropagation()} style={{ textAlign: "right" }}>
                            <button
                              className={`btn sm ${selected ? "primary" : ""}`}
                              title="Добавить сразу"
                              disabled={submitting}
                              onClick={() => void handleQuickAddRunning(app)}
                            >
                              <Plus size={13} strokeWidth={1.6} />
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                    {filteredRunning.length === 0 && (
                      <tr>
                        <td colSpan={4} className="muted" style={{ textAlign: "center", padding: 24 }}>
                          {loadingRunning ? (
                            "Загрузка списка процессов..."
                          ) : systemHiddenCount > 0 ? (
                            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 8 }}>
                              <span>Подходящие пользовательские процессы не найдены</span>
                              <button className="btn sm" onClick={() => setHideSystem(false)}>
                                Показать системные процессы Windows ({systemHiddenCount})
                              </button>
                            </div>
                          ) : (
                            "Процессы не найдены"
                          )}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {tab === "file" && (
            <div style={{ flex: 1, minHeight: 0, overflowY: "auto", display: "flex", flexDirection: "column", gap: 12, paddingRight: 2 }}>
              <div className="row" style={{ flexWrap: "wrap" }}>
                <button className="btn" onClick={handleBrowseExe}>
                  <FolderOpen size={14} strokeWidth={1.6} /> Выбрать .exe
                </button>
                <button className="btn" onClick={handleBrowseDir}>
                  <FolderOpen size={14} strokeWidth={1.6} /> Выбрать папку
                </button>
              </div>

              <div className="row" style={{ alignItems: "flex-start", gap: 12 }}>
                <div style={{ width: 250 }}>
                  <div className="muted" style={{ marginBottom: 4 }}>Тип сопоставления</div>
                  <select
                    className="select"
                    value={matchType}
                    onChange={(e) => setMatchType(e.target.value as AppMatchType)}
                  >
                    <option value="exact_path">Точный путь (.exe)</option>
                    <option value="glob_path">Шаблон с маской (* / **)</option>
                    <option value="folder_recursive">Вся папка рекурсивно</option>
                    <option value="process_name">Только имя процесса</option>
                  </select>
                </div>

                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="muted" style={{ marginBottom: 4 }}>Путь или маска</div>
                  <div className="row">
                    <input
                      className="input mono"
                      placeholder={matchTypeHelp[matchType].placeholder}
                      value={manualPath}
                      onChange={(e) => {
                        const val = e.target.value;
                        setManualPath(val);
                        detectManualSuggestions(val, matchType);
                      }}
                    />
                    <button
                      className="btn"
                      disabled={!manualPath.trim()}
                      onClick={addCurrentManualToQueue}
                      title="Добавить путь в список (можно добавить несколько путей в одно правило)"
                    >
                      <Plus size={14} strokeWidth={1.6} /> В список
                    </button>
                  </div>
                </div>
              </div>

              <div className="muted" style={{ fontSize: 11.5 }}>
                {matchTypeHelp[matchType].hint}
              </div>

              {suggestedPattern && (
                <div className="banner">
                  <span>
                    <Sparkles size={13} strokeWidth={1.6} style={{ verticalAlign: "-2px", marginRight: 6 }} />
                    Обнаружена версионная папка. Рекомендуем шаблон:{" "}
                    <span className="mono">{suggestedPattern}</span>
                  </span>
                  <button
                    className="btn sm"
                    onClick={() => {
                      setManualPath(suggestedPattern);
                      setMatchType("glob_path");
                      setSuggestedPattern("");
                    }}
                  >
                    Применить
                  </button>
                </div>
              )}

              {manualHasWildcardMismatch && !suggestedPattern && (
                <div className="banner warn">
                  <span>
                    В пути присутствуют символы маски (* или ?). Переключить тип на «Шаблон с маской»?
                  </span>
                  <button
                    className="btn sm"
                    onClick={() => setMatchType("glob_path")}
                  >
                    Переключить
                  </button>
                </div>
              )}

              {manualQueue.length > 0 && (
                <div className="card" style={{ padding: 10 }}>
                  <div className="muted" style={{ fontWeight: 500 }}>
                    Добавляемые пути в правиле ({manualQueue.length}):
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {manualQueue.map((it, idx) => (
                      <div
                        key={`${it.match_type}-${it.value}-${idx}`}
                        className="row"
                        style={{ justifyContent: "space-between", background: "var(--bg)", padding: "6px 8px", borderRadius: 6, border: "1px solid var(--border)" }}
                      >
                        <div className="row" style={{ minWidth: 0, flex: 1 }}>
                          <span className="badge">{matchTypeShortLabel[it.match_type]}</span>
                          <span className="mono" style={{ fontSize: 12, overflow: "hidden", textOverflow: "ellipsis" }}>
                            {it.value}
                          </span>
                        </div>
                        <button
                          className="btn sm danger"
                          onClick={() =>
                            setManualQueue((prev) => prev.filter((_, i) => i !== idx))
                          }
                        >
                          <Trash2 size={12} strokeWidth={1.6} />
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="modal-footer">
          <div className="modal-footer-row">
            <div className="row" style={{ flexWrap: "wrap", flex: 1, minWidth: 0 }}>
              <select
                className="select"
                style={{ width: 220 }}
                value={targetRuleId}
                onChange={(e) => setTargetRuleId(e.target.value)}
                title="Куда добавить выбранные приложения"
              >
                <option value="__new__">+ Создать новое правило</option>
                {editableRules.map((r) => (
                  <option key={r.id} value={r.id}>
                    В правило: {r.name}
                  </option>
                ))}
              </select>

              {targetRuleId === "__new__" && (
                <select
                  className="select"
                  style={{ width: 210 }}
                  value={outboundChoice}
                  onChange={(e) => setOutboundChoice(e.target.value)}
                  title="Через что направлять трафик"
                >
                  <option value="">— выбрать прокси позже —</option>
                  {outbounds.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name} ({o.type.toUpperCase()})
                    </option>
                  ))}
                  <option value="__direct__">Напрямую (Direct)</option>
                  <option value="__block__">Блокировать (Block)</option>
                </select>
              )}

              {showRuleNameInput && (
                <input
                  className="input"
                  style={{ width: 200 }}
                  placeholder="Название правила (необязат.)"
                  value={customRuleName}
                  onChange={(e) => setCustomRuleName(e.target.value)}
                />
              )}

              {targetRuleId === "__new__" && tab !== "file" && selectionCount > 1 && (
                <label className="row muted" style={{ cursor: "pointer", whiteSpace: "nowrap" }}>
                  <input
                    type="checkbox"
                    checked={combineIntoOneRule}
                    onChange={(e) => setCombineIntoOneRule(e.target.checked)}
                  />
                  <span>Одним правилом</span>
                </label>
              )}
            </div>

            <div className="row" style={{ flexShrink: 0 }}>
              <button className="btn" onClick={onClose}>
                Отмена
              </button>
              <button
                className="btn primary"
                disabled={!canSubmit}
                onClick={() => void handleConfirmSelection()}
              >
                <Check size={14} strokeWidth={1.8} />{" "}
                {selectionCount > 0 ? `Добавить (${selectionCount})` : "Добавить"}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
