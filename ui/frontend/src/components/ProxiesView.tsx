import { useState } from "react";
import { Activity, Check, CheckCircle2, Copy, ExternalLink, Eye, EyeOff, HelpCircle, Link2, Lock, Pencil, Plus, RefreshCw, ShieldCheck, Trash2, X } from "lucide-react";
import { api } from "../api";
import guideStep1 from "../assets/guide/step1-ipv4.png";
import guideStep2 from "../assets/guide/step2-url.png";
import guideStep3 from "../assets/guide/step3-paste.png";
import type { AppConfig, OutboundDiagnostics, OutboundProfile } from "../types";

interface Props {
  config: AppConfig;
  onConfigChange: (cfg: AppConfig) => Promise<void>;
}

function formatBytes(bytes?: number) {
  if (!bytes) return "0 B";
  const gb = bytes / (1024 * 1024 * 1024);
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  return `${(bytes / (1024 * 1024)).toFixed(0)} MB`;
}

function formatAIStatus(code: string): { label: string; cls: string; tip: string } {
  switch (code) {
    case "ok":
      return { label: "Доступен", cls: "green", tip: "IP не заблокирован сервисом" };
    case "cf_challenge":
      return {
        label: "Cloudflare (ок в браузере)",
        cls: "amber",
        tip: "Cloudflare просит браузерную проверку — сам IP не в геоблоке"
      };
    case "geo_blocked":
      return { label: "Гео-блок", cls: "red", tip: "Сервис отклоняет запросы с этого IP по региону" };
    case "unreachable":
      return { label: "Недоступен", cls: "red", tip: "Не удалось подключиться к серверу ИИ" };
    default:
      return { label: code, cls: "", tip: "" };
  }
}

function formatNetworkKind(kind?: string): { label: string; cls: string } {
  switch (kind) {
    case "residential":
      return { label: "Домашний (ISP)", cls: "green" };
    case "mobile":
      return { label: "Мобильный (LTE/5G)", cls: "green" };
    case "datacenter":
      return { label: "Хостинг / Прокси", cls: "amber" };
    default:
      return { label: "Тип сети не определён", cls: "" };
  }
}

export function ProxiesView({ config, onConfigChange }: Props) {
  const [inputMode, setInputMode] = useState<"fields" | "uri">("fields");

  // Proxifier-style structured fields
  const [address, setAddress] = useState("");
  const [port, setPort] = useState("1080");
  const [protocol, setProtocol] = useState("socks5");
  const [label, setLabel] = useState("");
  const [authEnabled, setAuthEnabled] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [draftCheck, setDraftCheck] = useState<OutboundDiagnostics | null>(null);
  const [checkingDraft, setCheckingDraft] = useState(false);

  // URI / WireGuard / raw string mode
  const [proxyInput, setProxyInput] = useState("");
  const [uriName, setUriName] = useState("");
  const [defaultType, setDefaultType] = useState("socks5");

  // Subscriptions & rename
  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [editingOutboundId, setEditingOutboundId] = useState<string | null>(null);
  const [editingOutboundName, setEditingOutboundName] = useState("");
  const [errMsg, setErrMsg] = useState("");
  const [copiedCoupon, setCopiedCoupon] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);

  function buildStructuredURI() {
    const host = address.trim();
    const p = port.trim();
    if (!host || !p) {
      throw new Error("Укажите адрес и порт прокси-сервера");
    }
    if (authEnabled) {
      const u = encodeURIComponent(username.trim());
      const pw = encodeURIComponent(password);
      return `${protocol}://${u}:${pw}@${host}:${p}`;
    }
    return `${protocol}://${host}:${p}`;
  }

  async function handleAddStructured() {
    setErrMsg("");
    try {
      const uri = buildStructuredURI();
      await api.importProxy(uri, protocol, true, label.trim());
      setAddress("");
      setLabel("");
      setUsername("");
      setPassword("");
      setShowPassword(false);
      setDraftCheck(null);
      const updated = await api.getConfig();
      await onConfigChange(updated);
    } catch (e) {
      setErrMsg(String(e));
    }
  }

  async function handleCheckStructured() {
    setErrMsg("");
    setDraftCheck(null);
    setCheckingDraft(true);
    try {
      const uri = buildStructuredURI();
      const diag = await api.testDraftProxy(uri, protocol);
      setDraftCheck(diag);
    } catch (e) {
      setErrMsg(String(e));
    } finally {
      setCheckingDraft(false);
    }
  }

  async function handleImportSingle() {
    if (!proxyInput.trim()) return;
    setErrMsg("");
    try {
      await api.importProxy(proxyInput.trim(), defaultType, true, uriName.trim());
      setProxyInput("");
      setUriName("");
      const updated = await api.getConfig();
      await onConfigChange(updated);
    } catch (e) {
      setErrMsg(String(e));
    }
  }

  async function handleRenameOutbound(id: string) {
    const nextName = editingOutboundName.trim();
    setEditingOutboundId(null);
    if (!nextName) return;
    const current = config.outbounds.find((o) => o.id === id);
    if (!current || current.name === nextName) return;
    await onConfigChange({
      ...config,
      outbounds: config.outbounds.map((o) =>
        o.id === id ? { ...o, name: nextName } : o
      )
    });
  }

  async function handleImportSubscription() {
    if (!subUrl.trim()) return;
    setErrMsg("");
    setBusyId("sub-import");
    try {
      const updated = await api.importSubscription(subName.trim(), subUrl.trim());
      setSubName("");
      setSubUrl("");
      await onConfigChange(updated);
    } catch (e) {
      setErrMsg(String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function handleTest(id: string, speed: boolean) {
    setBusyId(id);
    setErrMsg("");
    try {
      await api.testOutbound(id, speed);
      const updated = await api.getConfig();
      await onConfigChange(updated);
    } catch (e) {
      setErrMsg(String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(id: string) {
    const next: AppConfig = {
      ...config,
      outbounds: config.outbounds.filter((o) => o.id !== id)
    };
    await onConfigChange(next);
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {errMsg && (
        <div className="banner err">
          <span>{errMsg}</span>
          <button className="btn sm" onClick={() => setErrMsg("")}>Скрыть</button>
        </div>
      )}

      <div className="card-grid">
        <div className="card">
          <div className="card-header">
            <span className="card-title">Добавить прокси или VPN</span>
            <Lock size={14} strokeWidth={1.6} className="muted" />
          </div>

          <div className="tabs">
            <button
              className={`tab ${inputMode === "fields" ? "active" : ""}`}
              onClick={() => setInputMode("fields")}
            >
              Поля
            </button>
            <button
              className={`tab ${inputMode === "uri" ? "active" : ""}`}
              onClick={() => setInputMode("uri")}
            >
              Строкой / URI / WG
            </button>
          </div>

          {inputMode === "fields" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div className="row">
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="muted" style={{ marginBottom: 4 }}>Адрес</div>
                  <input
                    className="input mono"
                    placeholder="203.0.113.10 или proxy.example.com"
                    value={address}
                    onChange={(e) => setAddress(e.target.value)}
                  />
                </div>
                <div style={{ width: 96 }}>
                  <div className="muted" style={{ marginBottom: 4 }}>Порт</div>
                  <input
                    className="input mono"
                    placeholder="1080"
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </div>
              </div>

              <div className="row">
                <div style={{ width: 130 }}>
                  <div className="muted" style={{ marginBottom: 4 }}>Протокол</div>
                  <select
                    className="select"
                    value={protocol}
                    onChange={(e) => {
                      const next = e.target.value;
                      setProtocol(next);
                      if (port === "1080" && next === "http") setPort("8080");
                      if (port === "8080" && next === "socks5") setPort("1080");
                      if (next === "https" && (port === "1080" || port === "8080")) setPort("443");
                    }}
                  >
                    <option value="socks5">SOCKS5</option>
                    <option value="http">HTTP</option>
                    <option value="https">HTTPS</option>
                  </select>
                </div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="muted" style={{ marginBottom: 4 }}>Название</div>
                  <input
                    className="input"
                    placeholder="Необязательно (напр. US)"
                    value={label}
                    onChange={(e) => setLabel(e.target.value)}
                  />
                </div>
              </div>

              <label className="row" style={{ cursor: "pointer", userSelect: "none" }}>
                <input
                  type="checkbox"
                  checked={authEnabled}
                  onChange={(e) => setAuthEnabled(e.target.checked)}
                />
                <span>Авторизация (логин и пароль)</span>
              </label>

              {authEnabled && (
                <div className="row">
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="muted" style={{ marginBottom: 4 }}>Логин (Username)</div>
                    <input
                      className="input mono"
                      placeholder="username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                  </div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="muted" style={{ marginBottom: 4 }}>Пароль (Password)</div>
                    <div className="password-field">
                      <input
                        type={showPassword ? "text" : "password"}
                        className="input mono"
                        placeholder="••••••••"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                      />
                      <button
                        type="button"
                        className="password-toggle-btn"
                        onClick={() => setShowPassword((prev) => !prev)}
                        title={showPassword ? "Скрыть пароль" : "Показать пароль"}
                        aria-label={showPassword ? "Скрыть пароль" : "Показать пароль"}
                      >
                        {showPassword ? (
                          <EyeOff size={14} strokeWidth={1.6} />
                        ) : (
                          <Eye size={14} strokeWidth={1.6} />
                        )}
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {draftCheck && (
                <div className={`banner ${draftCheck.reachable ? "" : "err"}`}>
                  {draftCheck.reachable ? (
                    <span className="row">
                      <CheckCircle2 size={14} strokeWidth={1.6} color="var(--green)" />
                      <span className="mono">
                        OK · {draftCheck.latency_ms} ms · {draftCheck.exit_ip}{" "}
                        {draftCheck.country_code ? `[${draftCheck.country_code}]` : ""}
                      </span>
                    </span>
                  ) : (
                    <span>{draftCheck.last_error || "Проверка не пройдена"}</span>
                  )}
                </div>
              )}

              <div className="row" style={{ justifyContent: "flex-end" }}>
                <button
                  className="btn"
                  disabled={checkingDraft || !address.trim()}
                  onClick={handleCheckStructured}
                >
                  <ShieldCheck size={14} strokeWidth={1.6} />{" "}
                  {checkingDraft ? "Проверка..." : "Проверить"}
                </button>
                <button
                  className="btn primary"
                  disabled={!address.trim()}
                  onClick={handleAddStructured}
                >
                  <Plus size={14} strokeWidth={1.6} /> Добавить
                </button>
              </div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div className="muted">
                Поддержка: <span className="mono">socks5://user:pass@host:port</span>,{" "}
                <span className="mono">host:port:user:pass</span>, <span className="mono">vless://</span>,{" "}
                <span className="mono">ss://</span>, <span className="mono">trojan://</span>,{" "}
                <span className="mono">hy2://</span> или WireGuard <span className="mono">.conf</span>
              </div>
              <textarea
                className="textarea mono"
                rows={4}
                placeholder="Вставьте ссылку прокси/VPN или конфиг WireGuard..."
                value={proxyInput}
                onChange={(e) => setProxyInput(e.target.value)}
              />
              <input
                className="input"
                placeholder="Название (необязательно, напр. NL)"
                value={uriName}
                onChange={(e) => setUriName(e.target.value)}
              />
              <div className="row">
                <select
                  className="select"
                  style={{ width: 150 }}
                  value={defaultType}
                  onChange={(e) => setDefaultType(e.target.value)}
                >
                  <option value="socks5">SOCKS5</option>
                  <option value="http">HTTP</option>
                  <option value="https">HTTPS</option>
                </select>
                <button className="btn primary" disabled={!proxyInput.trim()} onClick={handleImportSingle}>
                  <Plus size={14} strokeWidth={1.6} /> Добавить
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Подписка по ссылке</span>
            <Link2 size={14} strokeWidth={1.6} className="muted" />
          </div>
          <div className="muted">
            Импорт серверов, лимита трафика и срока действия по URL подписки (Base64 / Clash / sing-box)
          </div>
          <input
            className="input"
            placeholder="Название (необязательно)"
            value={subName}
            onChange={(e) => setSubName(e.target.value)}
          />
          <input
            className="input mono"
            placeholder="https://example.com/sub/..."
            value={subUrl}
            onChange={(e) => setSubUrl(e.target.value)}
          />
          <div className="row">
            <button
              className="btn primary"
              disabled={busyId === "sub-import"}
              onClick={handleImportSubscription}
            >
              <RefreshCw size={14} strokeWidth={1.6} />{" "}
              {busyId === "sub-import" ? "Загрузка..." : "Загрузить подписку"}
            </button>
          </div>
        </div>
      </div>

      <div className="banner">
        <span>
          <strong>Магазин приватных прокси:</strong> необходим именно <strong>IPv4 Прокси</strong> (IPv6 не подходит для нейросетей).
        </span>
        <div className="row" style={{ flexWrap: "wrap", flexShrink: 0 }}>
          <button
            className="btn sm"
            title="Скопировать партнёрский купон"
            onClick={() => {
              void navigator.clipboard.writeText("HJw6qvddTU");
              setCopiedCoupon(true);
              setTimeout(() => setCopiedCoupon(false), 1800);
            }}
          >
            {copiedCoupon ? (
              <>
                <Check size={12} strokeWidth={1.6} color="var(--green)" /> Скопировано
              </>
            ) : (
              <>
                <Copy size={12} strokeWidth={1.6} /> Купон: <span className="mono">HJw6qvddTU</span>
              </>
            )}
          </button>
          <button
            className="btn sm"
            onClick={() => void api.openURL("https://px6.net/?r=1098949")}
          >
            <ExternalLink size={12} strokeWidth={1.6} /> PX6.net
          </button>
          <button
            className="btn sm"
            title="Зеркало с купоном"
            onClick={() => void api.openURL("https://px6.net/c/1098949")}
          >
            <ExternalLink size={12} strokeWidth={1.6} /> PX6 (/c/)
          </button>
          <button
            className="btn sm"
            onClick={() => setGuideOpen(true)}
          >
            <HelpCircle size={12} strokeWidth={1.6} /> Инструкция
          </button>
        </div>
      </div>

      {config.subscriptions.length > 0 && (
        <div className="card">
          <div className="card-title">Подключённые подписки</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Профиль</th>
                  <th>Трафик</th>
                  <th>Истекает</th>
                  <th>Обновлено</th>
                </tr>
              </thead>
              <tbody>
                {config.subscriptions.map((s) => (
                  <tr key={s.id}>
                    <td style={{ fontWeight: 500 }}>{s.name || s.id}</td>
                    <td className="mono">
                      {formatBytes((s.upload_bytes || 0) + (s.download_bytes || 0))} /{" "}
                      {s.total_bytes ? formatBytes(s.total_bytes) : "∞"}
                    </td>
                    <td className="mono">
                      {s.expire_unix
                        ? new Date(s.expire_unix * 1000).toLocaleDateString()
                        : "—"}
                    </td>
                    <td className="muted">
                      {s.last_updated ? new Date(s.last_updated).toLocaleString() : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Сервер</th>
              <th>Протокол</th>
              <th>Выходной IP / Гео</th>
              <th>Пинг / Скорость</th>
              <th>Совместимость ИИ</th>
              <th>Проверка</th>
            </tr>
          </thead>
          <tbody>
            {config.outbounds.map((o: OutboundProfile) => {
              const d = o.diagnostics;
              const isBusy = busyId === o.id;
              return (
                <tr key={o.id}>
                  <td>
                    {editingOutboundId === o.id ? (
                      <div className="row" style={{ gap: 4, marginBottom: 2 }}>
                        <input
                          className="input"
                          style={{ padding: "3px 7px", fontSize: 12.5 }}
                          autoFocus
                          value={editingOutboundName}
                          onChange={(e) => setEditingOutboundName(e.target.value)}
                          onBlur={() => void handleRenameOutbound(o.id)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              void handleRenameOutbound(o.id);
                            } else if (e.key === "Escape") {
                              setEditingOutboundId(null);
                            }
                          }}
                        />
                      </div>
                    ) : (
                      <div className="row" style={{ fontWeight: 500, gap: 6 }}>
                        <span>{o.name}</span>
                        <button
                          type="button"
                          className="icon-btn"
                          style={{ width: 22, height: 22 }}
                          title="Переименовать прокси"
                          onClick={() => {
                            setEditingOutboundId(o.id);
                            setEditingOutboundName(o.name);
                          }}
                        >
                          <Pencil size={11} strokeWidth={1.6} />
                        </button>
                      </div>
                    )}
                    <div className="mono muted">
                      {o.host}:{o.port} {o.username ? `(${o.username})` : ""}
                    </div>
                  </td>
                  <td>
                    <span className="badge">{o.type.toUpperCase()}</span>
                  </td>
                  <td>
                    {d?.exit_ip ? (
                      <div>
                        <div className="mono">
                          {d.exit_ip} {d.country_code ? `[${d.country_code}]` : ""}
                        </div>
                        <div className="muted">
                          {d.country}
                          {d.city ? ` · ${d.city}` : ""}
                        </div>
                        <div className="row" style={{ flexWrap: "wrap", gap: 4, marginTop: 3 }}>
                          {d.network_kind && (
                            <span
                              className={`badge ${formatNetworkKind(d.network_kind).cls}`}
                              title={d.reverse_dns ? `PTR: ${d.reverse_dns}` : undefined}
                            >
                              {formatNetworkKind(d.network_kind).label}
                            </span>
                          )}
                          {d.isp && (
                            <span className="muted" style={{ fontSize: 11 }} title={`ASN: ${d.asn || "—"}`}>
                              Провайдер: {d.isp}
                            </span>
                          )}
                        </div>
                      </div>
                    ) : d?.last_error ? (
                      <span className="badge red">{d.last_error}</span>
                    ) : (
                      <span className="muted">Не проверялся</span>
                    )}
                  </td>
                  <td className="mono">
                    {d?.reachable ? (
                      <div>
                        <span>{d.latency_ms} мс</span>
                        {d.download_mbps ? (
                          <div className="muted">{d.download_mbps} Мбит/с</div>
                        ) : null}
                      </div>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>
                    {d?.ai_status ? (
                      <div className="row" style={{ flexWrap: "wrap", gap: 4 }}>
                        {Object.entries(d.ai_status).map(([k, v]) => {
                          const info = formatAIStatus(v);
                          return (
                            <span key={k} className={`badge ${info.cls}`} title={info.tip}>
                              {k}: {info.label}
                            </span>
                          );
                        })}
                      </div>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td>
                    <div className="row">
                      <button
                        className="btn sm"
                        disabled={isBusy}
                        title="Проверить IP, пинг и доступность ИИ"
                        onClick={() => handleTest(o.id, false)}
                      >
                        <ShieldCheck size={13} strokeWidth={1.6} />{" "}
                        {isBusy ? "..." : "Тест"}
                      </button>
                      <button
                        className="btn sm"
                        disabled={isBusy}
                        title="Тест скорости (Mbps)"
                        onClick={() => handleTest(o.id, true)}
                      >
                        <Activity size={13} strokeWidth={1.6} />
                      </button>
                      <button
                        className="btn sm danger"
                        onClick={() => handleDelete(o.id)}
                      >
                        <Trash2 size={13} strokeWidth={1.6} />
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
            {config.outbounds.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  Добавьте публичный/защищённый прокси или ссылку подписки выше
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {guideOpen && (
        <div className="modal-backdrop">
          <div className="modal" style={{ width: 760 }}>
            <div className="modal-header">
              <span>Инструкция: как купить и добавить IPv4 прокси</span>
              <button className="btn sm" onClick={() => setGuideOpen(false)}>
                <X size={14} strokeWidth={1.6} />
              </button>
            </div>
            <div className="modal-body" style={{ gap: 16 }}>
              <div>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                  1. Выберите «IPv4 Прокси» в магазине
                </div>
                <div className="muted" style={{ marginBottom: 8 }}>
                  Для работы нейросетей нужен именно <strong>IPv4 Прокси</strong> (подходит страна, где доступны Claude/ChatGPT/Gemini, например Нидерланды, Германия, США, Финляндия). При оплате можно указать купон <span className="mono">HJw6qvddTU</span>.
                </div>
                <img
                  src={guideStep1}
                  alt="Выбор IPv4 Прокси"
                  style={{ width: "100%", borderRadius: 6, border: "1px solid var(--border)" }}
                />
              </div>

              <div>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                  2. Скопируйте строку «Url» у купленного прокси
                </div>
                <div className="muted" style={{ marginBottom: 8 }}>
                  В личном кабинете напротив строки <strong>Url</strong> нажмите иконку копирования (формат вида <span className="mono">socks5://user:pass@ip:port</span> или <span className="mono">http://...</span>).
                </div>
                <img
                  src={guideStep2}
                  alt="Копирование Url прокси"
                  style={{ width: "100%", borderRadius: 6, border: "1px solid var(--border)" }}
                />
              </div>

              <div>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                  3. Вставьте скопированный Url в приложение
                </div>
                <div className="muted" style={{ marginBottom: 8 }}>
                  Откройте вкладку <strong>«Прокси и VPN»</strong> → переключитесь на <strong>«Строкой / URI / WG»</strong>, вставьте скопированный Url и нажмите <strong>«+ Добавить»</strong>. Затем нажмите <strong>«Тест»</strong> для проверки, выберите этот сервер во вкладке <strong>«AI-сервисы»</strong> и нажмите <strong>«Включить»</strong>.
                </div>
                <img
                  src={guideStep3}
                  alt="Вставка Url в CustomProxy"
                  style={{ maxWidth: 460, width: "100%", borderRadius: 6, border: "1px solid var(--border)" }}
                />
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
