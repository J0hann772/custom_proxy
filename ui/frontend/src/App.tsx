import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  GitBranch,
  Globe,
  ListOrdered,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  RefreshCw,
  RotateCcw,
  Settings,
  Shield,
  Snowflake,
  Square,
  X
} from "lucide-react";
import { api } from "./api";
import brandLogo from "./assets/logo.svg";
import { MonitorView } from "./components/MonitorView";
import { ProxiesView } from "./components/ProxiesView";
import { RulesView } from "./components/RulesView";
import { AppIcon, ServiceIcon } from "./components/ServiceIcon";
import type { AppConfig, ChildProcessEvent, RunningRuleApp, RuntimeStatus } from "./types";

type NavKey = "ai" | "rules" | "proxies" | "monitor" | "settings";

const packDisplayLabel: Record<string, string> = {
  anthropic_claude: "Сайты Claude в браузерах (claude.ai, anthropic.com)",
  openai_chatgpt: "Сайты ChatGPT в браузерах (chatgpt.com, openai.com)",
  google_gemini: "Сайты Gemini в браузерах (gemini.google.com, aistudio.google.com)",
  cursor_ai: "Домены Cursor (cursor.sh, cursor.com)"
};

export function App() {
  const [nav, setNav] = useState<NavKey>("ai");
  const [collapsed, setCollapsed] = useState<boolean>(
    () => localStorage.getItem("sidebar_collapsed") === "1"
  );
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [status, setStatus] = useState<RuntimeStatus | null>(null);
  const [winAutostart, setWinAutostart] = useState<boolean>(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [toasts, setToasts] = useState<ChildProcessEvent[]>([]);
  const [focusRuleId, setFocusRuleId] = useState<string | null>(null);
  const lastChildSeqRef = useRef<number | null>(null);

  const [restartPromptApps, setRestartPromptApps] = useState<RunningRuleApp[]>([]);
  const [restartIcons, setRestartIcons] = useState<Record<string, string>>({});
  const [restartingPath, setRestartingPath] = useState<string | null>(null);
  const [restartedPaths, setRestartedPaths] = useState<string[]>([]);
  const [restartError, setRestartError] = useState("");
  const dismissedRestartPathsRef = useRef<Set<string>>(new Set());
  const startupCheckedRef = useRef(false);

  async function checkRunningTargetApps(forceAll = false) {
    try {
      const list = await api.checkRunningRuleApps();
      const pending = forceAll
        ? list
        : list.filter((a) => !dismissedRestartPathsRef.current.has(a.exe_path.toLowerCase()));
      if (pending.length === 0) return;

      setRestartError("");
      setRestartedPaths([]);
      setRestartPromptApps(pending);
      try {
        const icons = await api.getAppIcons(pending.map((a) => a.exe_path));
        setRestartIcons(icons);
      } catch {
        // ignore icon failure
      }
    } catch {
      // ignore if service offline
    }
  }

  function closeRestartModal() {
    for (const a of restartPromptApps) {
      dismissedRestartPathsRef.current.add(a.exe_path.toLowerCase());
    }
    setRestartPromptApps([]);
    setRestartError("");
  }

  async function handleRestartSingleApp(app: RunningRuleApp) {
    setRestartError("");
    setRestartingPath(app.exe_path);
    try {
      await api.restartApp(app.exe_path, app.kill_pids);
      dismissedRestartPathsRef.current.add(app.exe_path.toLowerCase());
      setRestartedPaths((prev) => {
        const next = prev.includes(app.exe_path) ? prev : [...prev, app.exe_path];
        const guiApps = restartPromptApps.filter((a) => a.is_gui);
        if (guiApps.length > 0 && guiApps.every((a) => next.includes(a.exe_path))) {
          setTimeout(() => {
            setRestartPromptApps([]);
          }, 700);
        }
        return next;
      });
    } catch (e) {
      setRestartError(String(e));
    } finally {
      setRestartingPath(null);
    }
  }

  async function handleRestartAllApps() {
    const targets = restartPromptApps.filter(
      (a) => a.is_gui && !restartedPaths.includes(a.exe_path)
    );
    for (const app of targets) {
      await handleRestartSingleApp(app);
    }
  }

  function dismissToast(id: string) {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }

  function pushChildEvents(events: ChildProcessEvent[]) {
    if (events.length === 0) return;
    setToasts((prev) => {
      const existing = new Set(prev.map((t) => t.id));
      const added = events.filter((ev) => !existing.has(ev.id));
      if (added.length === 0) return prev;
      return [...prev, ...added].slice(-4);
    });
    for (const ev of events) {
      setTimeout(() => {
        dismissToast(ev.id);
      }, 9000);
    }
  }

  async function loadAll() {
    try {
      const [cfg, st, auto] = await Promise.all([
        api.getConfig(),
        api.getStatus(),
        api.getWindowsAutostart()
      ]);
      setConfig(cfg);
      setStatus(st);
      setWinAutostart(auto);
      if (lastChildSeqRef.current === null) {
        lastChildSeqRef.current = st.child_event_seq ?? 0;
      }
      setError("");
      if (!startupCheckedRef.current) {
        startupCheckedRef.current = true;
        void checkRunningTargetApps(false);
      }
    } catch (e) {
      setError(String(e));
    }
  }

  useEffect(() => {
    loadAll();
    const timer = setInterval(async () => {
      try {
        const st = await api.getStatus();
        setStatus(st);
        const nextSeq = st.child_event_seq ?? 0;
        if (lastChildSeqRef.current === null) {
          lastChildSeqRef.current = nextSeq;
        } else if (nextSeq > lastChildSeqRef.current) {
          const prevSeq = lastChildSeqRef.current;
          lastChildSeqRef.current = nextSeq;
          const [events, freshCfg] = await Promise.all([
            api.getChildEvents(prevSeq),
            api.getConfig()
          ]);
          setConfig(freshCfg);
          pushChildEvents(events);
        }
      } catch {
        // ignore polling error when service stops
      }
    }, 2000);
    return () => clearInterval(timer);
  }, []);

  function toggleSidebar() {
    setCollapsed((prev) => {
      const next = !prev;
      localStorage.setItem("sidebar_collapsed", next ? "1" : "0");
      return next;
    });
  }

  async function saveConfig(next: AppConfig) {
    const saved = await api.saveConfig(next);
    setConfig(saved);
  }

  async function toggleRuntime() {
    setBusy(true);
    setError("");
    try {
      if (status?.running) {
        setStatus(await api.stopProxy());
      } else {
        setStatus(await api.startProxy());
        void checkRunningTargetApps(false);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  const frozenTotal =
    status?.freeze_states?.reduce((acc, s) => acc + (s.held_count || 0), 0) ?? 0;
  const anyReconnecting =
    status?.freeze_states?.some(
      (s) => s.state === "RECONNECTING" || s.state === "FROZEN_HOLD"
    ) ?? false;

  const statusDot = !status?.running
    ? "gray"
    : anyReconnecting
    ? "amber"
    : "green";

  const aiCards = config?.rules.filter((r) => r.source === "ai_card") ?? [];

  return (
    <div className={`layout ${collapsed ? "collapsed" : ""}`}>
      <aside className={`sidebar ${collapsed ? "collapsed" : ""}`}>
        <div className="brand-row">
          {!collapsed && (
            <div className="brand">
              <img src={brandLogo} alt="CustomProxy" className="brand-logo" />
              <span>CustomProxy</span>
            </div>
          )}
          <button
            className="icon-btn"
            onClick={toggleSidebar}
            title={collapsed ? "Развернуть меню" : "Свернуть меню до иконок"}
          >
            {collapsed ? (
              <PanelLeftOpen size={16} strokeWidth={1.6} />
            ) : (
              <PanelLeftClose size={16} strokeWidth={1.6} />
            )}
          </button>
        </div>

        <nav className="nav">
          <button
            className={`nav-item ${nav === "ai" ? "active" : ""}`}
            onClick={() => setNav("ai")}
            title="AI-сервисы"
          >
            <Globe size={16} strokeWidth={1.6} />
            {!collapsed && <span>AI-сервисы</span>}
          </button>
          <button
            className={`nav-item ${nav === "rules" ? "active" : ""}`}
            onClick={() => setNav("rules")}
            title="Правила маршрутизации"
          >
            <ListOrdered size={16} strokeWidth={1.6} />
            {!collapsed && <span>Правила</span>}
          </button>
          <button
            className={`nav-item ${nav === "proxies" ? "active" : ""}`}
            onClick={() => setNav("proxies")}
            title="Прокси и VPN"
          >
            <Shield size={16} strokeWidth={1.6} />
            {!collapsed && <span>Прокси и VPN</span>}
          </button>
          <button
            className={`nav-item ${nav === "monitor" ? "active" : ""}`}
            onClick={() => setNav("monitor")}
            title="Журнал соединений"
          >
            <Activity size={16} strokeWidth={1.6} />
            {!collapsed && <span>Журнал</span>}
          </button>
          <button
            className={`nav-item ${nav === "settings" ? "active" : ""}`}
            onClick={() => setNav("settings")}
            title="Настройки"
          >
            <Settings size={16} strokeWidth={1.6} />
            {!collapsed && <span>Настройки</span>}
          </button>
        </nav>

        <div className="status-panel">
          {collapsed ? (
            <>
              <span
                className={`dot ${statusDot}`}
                title={
                  !status?.running
                    ? "Остановлен"
                    : anyReconnecting
                    ? "Переподключение (заморозка)"
                    : "Защита активна"
                }
              />
              <button
                className={`btn sm ${status?.running ? "" : "primary"}`}
                disabled={busy || !config}
                onClick={toggleRuntime}
                title={status?.running ? "Остановить" : "Включить"}
              >
                {status?.running ? (
                  <Square size={13} strokeWidth={1.6} />
                ) : (
                  <Play size={13} strokeWidth={1.6} />
                )}
              </button>
            </>
          ) : (
            <>
              <div className="status-row">
                <span className="row">
                  <span className={`dot ${statusDot}`} />
                  <span>
                    {!status?.running
                      ? "Остановлен"
                      : anyReconnecting
                      ? "Заморозка"
                      : "Защита активна"}
                  </span>
                </span>
                {frozenTotal > 0 && (
                  <span className="badge amber mono">{frozenTotal}</span>
                )}
              </div>
              <div
                className="status-row muted"
                title="Блокировка утечек (WFP Kill-Switch): физически запрещает защищённым приложениям и ИИ-доменам выходить в сеть напрямую с вашего реального IP, если прокси отключился или моргнул."
              >
                <span>Защита от утечек (WFP)</span>
                <span className={`badge ${status?.kill_switch_active ? "green" : ""}`}>
                  {status?.kill_switch_active ? "Активна" : "Выкл"}
                </span>
              </div>
              <div className="muted" style={{ fontSize: 11, lineHeight: 1.35 }}>
                {status?.kill_switch_active
                  ? "Прямой выход мимо прокси заблокирован"
                  : "Kill-Switch не активен (включится со стартом)"}
              </div>
              <button
                className={`btn ${status?.running ? "" : "primary"}`}
                disabled={busy || !config}
                onClick={toggleRuntime}
              >
                {status?.running ? (
                  <>
                    <Square size={13} strokeWidth={1.6} /> Остановить
                  </>
                ) : (
                  <>
                    <Play size={13} strokeWidth={1.6} /> Включить
                  </>
                )}
              </button>
            </>
          )}
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="topbar-title">
            {nav === "ai" && "AI-сервисы"}
            {nav === "rules" && "Правила маршрутизации"}
            {nav === "proxies" && "Прокси, VPN и подписки"}
            {nav === "monitor" && "Журнал соединений"}
            {nav === "settings" && "Настройки и защита от утечек"}
          </div>
          <div className="row">
            {anyReconnecting && (
              <span className="badge amber">
                <Snowflake size={12} strokeWidth={1.6} /> Переподключение · Удержано: {frozenTotal}
              </span>
            )}
          </div>
        </header>

        <div className="content">
          {error && (
            <div className={`banner ${error.includes("SERVICE_OFFLINE") ? "warn" : "err"}`}>
              <span>
                {error.includes("SERVICE_OFFLINE")
                  ? "Фоновая служба CustomProxySvc не запущена (требуется для Wintun и WFP Kill-Switch)."
                  : error}
              </span>
              <div className="row">
                {error.includes("SERVICE_OFFLINE") && (
                  <button
                    className="btn primary sm"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await api.ensureServiceRunning();
                        await loadAll();
                      } catch (e) {
                        setError(String(e));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    {busy ? "Запуск..." : "Запустить службу (UAC)"}
                  </button>
                )}
                <button className="btn sm" onClick={loadAll}>Повторить</button>
              </div>
            </div>
          )}

          {status?.active_vpns && status.active_vpns.length > 0 && (
            <div className="banner" style={{ borderColor: "var(--accent)", background: "rgba(59, 130, 246, 0.08)" }}>
              <span>
                <strong>Сторонний VPN активен:</strong> {status.active_vpns.join(", ")}.{" "}
                CustomProxy работает параллельно и не отключает его.{" "}
                {config?.global.strict_vpn_bypass_all
                  ? `Все включённые прокси-правила идут напрямую через адаптер «${status.physical_interface || "LAN/Wi-Fi"}» в наш прокси без VPN.`
                  : config?.global.strict_vpn_bypass_ai
                  ? `Включённые ИИ-сервисы идут напрямую через адаптер «${status.physical_interface || "LAN/Wi-Fi"}» в наш прокси без VPN.`
                  : "Защита от влияния VPN выключена в настройках."}
              </span>
            </div>
          )}

          {config && nav === "ai" && (
            <div className="card-grid">
              {aiCards.map((card) => {
                const outbound = config.outbounds.find((o) => o.id === card.action.outbound_id);
                const subtitle = card.targets.ai_pack
                  ? packDisplayLabel[card.targets.ai_pack] || card.targets.ai_pack
                  : `Приложения: ${
                      card.apps.items?.map((i) => i.label || i.value.split("\\").pop()).join(", ") ||
                      "выбранный .exe"
                    }`;
                return (
                  <div className="card" key={card.id}>
                    <div className="card-header">
                      <span className="card-title row">
                        <ServiceIcon rule={card} size={16} />
                        <span>{card.name}</span>
                      </span>
                      <input
                        type="checkbox"
                        checked={card.enabled}
                        onChange={() => {
                          const rules = config.rules.map((r) =>
                            r.id === card.id ? { ...r, enabled: !r.enabled } : r
                          );
                          void saveConfig({ ...config, rules });
                        }}
                      />
                    </div>
                    <div className="muted">{subtitle}</div>
                    <select
                      className="select"
                      value={card.action.outbound_id || ""}
                      onChange={(e) => {
                        const outId = e.target.value;
                        const rules = config.rules.map((r) =>
                          r.id === card.id
                            ? {
                                ...r,
                                enabled: outId !== "" ? true : r.enabled,
                                action: { ...r.action, type: "proxy" as const, outbound_id: outId }
                              }
                            : r
                        );
                        void saveConfig({ ...config, rules });
                      }}
                    >
                      <option value="">Выберите прокси / VPN...</option>
                      {config.outbounds.map((o) => (
                        <option key={o.id} value={o.id}>
                          {o.name} ({o.type.toUpperCase()})
                        </option>
                      ))}
                    </select>
                    <div className="muted mono">
                      {outbound?.diagnostics?.exit_ip
                        ? `Выход: ${outbound.diagnostics.exit_ip} (${outbound.diagnostics.country_code || "?"})`
                        : outbound
                        ? "Сервер не проверялся"
                        : "Сервер не выбран"}
                    </div>
                    {(card.id === "ai-antigravity2" || card.name.toLowerCase().includes("antigravity")) && (
                      <div
                        style={{
                          borderTop: "1px solid var(--border)",
                          paddingTop: 8,
                          display: "flex",
                          flexDirection: "column",
                          gap: 6
                        }}
                      >
                        <div className="muted" style={{ fontSize: 11.5 }}>
                          Используйте патчер, если есть проблемы со входом или с отправкой запросов:
                        </div>
                        <div>
                          <button
                            className="btn sm"
                            onClick={() =>
                              void api.openURL("https://sourceforge.net/projects/open-antigravity-patcher/")
                            }
                          >
                            <ExternalLink size={12} strokeWidth={1.6} /> Open Antigravity Patcher
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {config && nav === "rules" && (
            <RulesView
              config={config}
              onConfigChange={saveConfig}
              focusRuleId={focusRuleId}
              onFocusRuleHandled={() => setFocusRuleId(null)}
            />
          )}

          {config && nav === "proxies" && (
            <ProxiesView config={config} onConfigChange={saveConfig} />
          )}

          {nav === "monitor" && (
            <MonitorView
              outbounds={config?.outbounds ?? []}
              rules={config?.rules ?? []}
            />
          )}

          {config && nav === "settings" && (
            <div className="card" style={{ maxWidth: 640 }}>
              <div className="card-title">Запуск и восстановление состояния</div>

              <label className="row" style={{ justifyContent: "space-between", cursor: "pointer" }}>
                <div>
                  <div>Автозапуск вместе с Windows</div>
                  <div className="muted">Запускает CustomProxy при входе в систему (свёрнутым)</div>
                </div>
                <input
                  type="checkbox"
                  checked={winAutostart || config.global.auto_start_windows}
                  onChange={async (e) => {
                    const next = e.target.checked;
                    try {
                      await api.setWindowsAutostart(next);
                      setWinAutostart(next);
                      await saveConfig({
                        ...config,
                        global: { ...config.global, auto_start_windows: next }
                      });
                    } catch (err) {
                      setError(String(err));
                    }
                  }}
                />
              </label>

              <label className="row" style={{ justifyContent: "space-between", cursor: "pointer" }}>
                <div>
                  <div>Сохранять включённое состояние</div>
                  <div className="muted">
                    Автоматически включает прокси и активные правила после перезагрузки Windows
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.global.auto_reconnect_on_boot}
                  onChange={(e) =>
                    void saveConfig({
                      ...config,
                      global: { ...config.global, auto_reconnect_on_boot: e.target.checked }
                    })
                  }
                />
              </label>

              <div className="card-title" style={{ marginTop: 8 }}>Параметры безопасности и заморозки</div>

              <label className="row" style={{ justifyContent: "space-between" }}>
                <span>Strict Kill-Switch (WFP блокировка прямого трафика)</span>
                <input
                  type="checkbox"
                  checked={config.global.strict_kill_switch}
                  onChange={(e) =>
                    void saveConfig({
                      ...config,
                      global: { ...config.global, strict_kill_switch: e.target.checked }
                    })
                  }
                />
              </label>

              <div className="card-title" style={{ marginTop: 8 }}>Защита от влияния стороннего VPN</div>

              <label className="row" style={{ justifyContent: "space-between", cursor: "pointer" }}>
                <div>
                  <div>Только ИИ-сервисы строго через наш прокси (без VPN)</div>
                  <div className="muted">
                    Если ИИ-сервис включён, его трафик и DNS идут напрямую через физический адаптер в наш прокси. Сторонний VPN при этом не отключается.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.global.strict_vpn_bypass_ai}
                  onChange={(e) =>
                    void saveConfig({
                      ...config,
                      global: { ...config.global, strict_vpn_bypass_ai: e.target.checked }
                    })
                  }
                />
              </label>

              <label className="row" style={{ justifyContent: "space-between", cursor: "pointer" }}>
                <div>
                  <div>Все включённые приложения и правила строго через наш прокси (без VPN)</div>
                  <div className="muted">
                    Весь трафик любых включённых правил с действием «Через прокси» (ИИ-сервисы и приложения) идёт строго через наш прокси в обход стороннего VPN.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.global.strict_vpn_bypass_all}
                  onChange={(e) =>
                    void saveConfig({
                      ...config,
                      global: { ...config.global, strict_vpn_bypass_all: e.target.checked }
                    })
                  }
                />
              </label>

              <div className="muted mono" style={{ fontSize: 11.5 }}>
                Физический адаптер: {status?.physical_interface || "не определён"} · Сторонние VPN:{" "}
                {status?.active_vpns && status.active_vpns.length > 0
                  ? status.active_vpns.join(", ")
                  : "не обнаружены"}
              </div>

              <label className="row" style={{ justifyContent: "space-between" }}>
                <span>Блокировать IPv6 на проксируемых маршрутах</span>
                <input
                  type="checkbox"
                  checked={config.global.block_ipv6_on_proxy}
                  onChange={(e) =>
                    void saveConfig({
                      ...config,
                      global: { ...config.global, block_ipv6_on_proxy: e.target.checked }
                    })
                  }
                />
              </label>

              <label className="row" style={{ justifyContent: "space-between" }}>
                <span>Блокировать STUN / WebRTC утечки (UDP 3478/19302)</span>
                <input
                  type="checkbox"
                  checked={config.global.block_stun_webrtc}
                  onChange={(e) =>
                    void saveConfig({
                      ...config,
                      global: { ...config.global, block_stun_webrtc: e.target.checked }
                    })
                  }
                />
              </label>

              <label className="row" style={{ justifyContent: "space-between" }}>
                <span>FakeIP DNS (198.18.0.0/15)</span>
                <input
                  type="checkbox"
                  checked={config.global.fake_ip_enabled}
                  onChange={(e) =>
                    void saveConfig({
                      ...config,
                      global: { ...config.global, fake_ip_enabled: e.target.checked }
                    })
                  }
                />
              </label>

              <div className="row" style={{ justifyContent: "space-between" }}>
                <span>Таймаут заморозки при моргании (сек)</span>
                <input
                  type="number"
                  min={5}
                  max={60}
                  className="input mono"
                  style={{ width: 90 }}
                  value={config.global.default_hold_timeout_sec}
                  onChange={(e) =>
                    void saveConfig({
                      ...config,
                      global: {
                        ...config.global,
                        default_hold_timeout_sec: Number(e.target.value) || 25
                      }
                    })
                  }
                />
              </div>

              <div className="row" style={{ marginTop: 8 }}>
                <button
                  className="btn danger"
                  onClick={() => api.resetWFP().then(loadAll)}
                >
                  <RotateCcw size={13} strokeWidth={1.6} /> Аварийный сброс WFP фильтров
                </button>
              </div>
            </div>
          )}
        </div>
      </main>

      {restartPromptApps.length > 0 && (
        <div className="modal-backdrop">
          <div className="modal" style={{ width: 640 }}>
            <div className="modal-header">
              <span className="row">
                <AlertTriangle size={15} strokeWidth={1.7} color="var(--amber)" />
                <span>Перезапустите уже запущенные приложения</span>
              </span>
              <button
                className="btn sm"
                onClick={closeRestartModal}
                disabled={Boolean(restartingPath)}
                title="Закрыть"
              >
                <X size={14} strokeWidth={1.6} />
              </button>
            </div>
            <div className="modal-body">
              <div className="muted">
                Эти приложения уже были запущены до открытия CustomProxy или старта прокси. Чтобы
                они не использовали старые прямые соединения и работали корректно, перезапустите их:
              </div>

              {restartError && (
                <div className="banner err">
                  <span>{restartError}</span>
                </div>
              )}

              <div className="table-wrap">
                <table className="table-compact">
                  <thead>
                    <tr>
                      <th>Приложение</th>
                      <th>Правило</th>
                      <th style={{ width: 150 }}></th>
                    </tr>
                  </thead>
                  <tbody>
                    {restartPromptApps.map((app) => {
                      const isDone = restartedPaths.includes(app.exe_path);
                      const isWorking = restartingPath === app.exe_path;
                      return (
                        <tr key={`${app.rule_id}-${app.exe_path}`}>
                          <td style={{ whiteSpace: "normal" }}>
                            <div className="row" style={{ gap: 8 }}>
                              <AppIcon
                                hint={`${app.rule_name} ${app.app_name}`}
                                iconUrl={restartIcons[app.exe_path]}
                                preferExeIcon
                                size={18}
                              />
                              <div style={{ minWidth: 0 }}>
                                <div style={{ fontWeight: 500 }}>
                                  {app.app_name}{" "}
                                  {app.process_count > 1 && (
                                    <span className="muted" style={{ fontWeight: 400 }}>
                                      ({app.process_count} проц.)
                                    </span>
                                  )}
                                </div>
                                <div
                                  className="muted mono"
                                  style={{
                                    fontSize: 11,
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    maxWidth: 280
                                  }}
                                  title={app.exe_path}
                                >
                                  {app.exe_path}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td className="muted">{app.rule_name}</td>
                          <td style={{ textAlign: "right" }}>
                            {isDone ? (
                              <span className="badge green">
                                <CheckCircle2 size={12} strokeWidth={1.6} /> Перезапущено
                              </span>
                            ) : app.is_gui ? (
                              <button
                                className="btn sm primary"
                                disabled={Boolean(restartingPath)}
                                onClick={() => void handleRestartSingleApp(app)}
                              >
                                <RefreshCw
                                  size={12}
                                  strokeWidth={1.6}
                                  className={isWorking ? "spin" : ""}
                                />{" "}
                                {isWorking ? "Перезапуск..." : "Перезапустить"}
                              </button>
                            ) : (
                              <span
                                className="badge amber"
                                title="Консольное приложение — перезапустите его вручную в терминале"
                              >
                                Перезапустите вручную
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
            {restartPromptApps.filter((a) => a.is_gui && !restartedPaths.includes(a.exe_path)).length > 1 && (
              <div className="modal-footer">
                <div className="modal-footer-row" style={{ justifyContent: "flex-end" }}>
                  <button
                    className="btn primary"
                    disabled={Boolean(restartingPath)}
                    onClick={() => void handleRestartAllApps()}
                  >
                    <RefreshCw size={13} strokeWidth={1.6} className={restartingPath ? "spin" : ""} />{" "}
                    Перезапустить все
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {toasts.length > 0 && (
        <div className="toast-stack" role="status" aria-live="polite">
          {toasts.map((ev) => (
            <div className="toast" key={ev.id}>
              <GitBranch size={16} strokeWidth={1.7} color="var(--accent)" style={{ marginTop: 2, flexShrink: 0 }} />
              <div className="toast-body">
                <div className="toast-title">
                  Найден и добавлен дочерний процесс
                </div>
                <div className="toast-desc">
                  <span className="mono">{ev.child_name}</span> → правило «{ev.rule_name}»
                  {ev.parent_name ? ` (запущен из ${ev.parent_name})` : ""}
                </div>
                <div className="muted mono" style={{ fontSize: 10.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={ev.child_path}>
                  {ev.child_path}
                </div>
                <div className="row" style={{ marginTop: 4 }}>
                  <button
                    className="btn sm"
                    onClick={() => {
                      setNav("rules");
                      setFocusRuleId(ev.rule_id);
                      dismissToast(ev.id);
                    }}
                  >
                    Открыть правило
                  </button>
                </div>
              </div>
              <button
                className="icon-btn"
                style={{ width: 24, height: 24 }}
                title="Скрыть"
                onClick={() => dismissToast(ev.id)}
              >
                <X size={13} strokeWidth={1.7} />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
export default App;
