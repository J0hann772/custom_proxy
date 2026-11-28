import { useEffect, useMemo, useState } from "react";
import { Pause, Play, RefreshCw, Trash2 } from "lucide-react";
import { api } from "../api";
import type { ConnectionEvent, OutboundProfile, RoutingRule } from "../types";

interface Props {
  outbounds?: OutboundProfile[];
  rules?: RoutingRule[];
}

function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function sanitizeTag(ruleId: string): string {
  return ruleId.replace(/[^a-zA-Z0-9_-]+/g, "_") || "rule";
}

function shortenLabel(text: string, maxLen = 28): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 1)}…`;
}

export function MonitorView({ outbounds = [], rules = [] }: Props) {
  const [events, setEvents] = useState<ConnectionEvent[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [processFilter, setProcessFilter] = useState<string>("all");
  const [hideClosed, setHideClosed] = useState<boolean>(true);
  const [proxyOnly, setProxyOnly] = useState<boolean>(false);
  const [paused, setPaused] = useState<boolean>(false);
  const [clearedBeforeSeq, setClearedBeforeSeq] = useState<string>("");
  const [query, setQuery] = useState("");

  async function refresh() {
    if (paused) return;
    try {
      setEvents(await api.getConnections());
    } catch {
      // Service offline
    }
  }

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 1500);
    return () => clearInterval(t);
  }, [paused]);

  const outboundNameByTag = useMemo(() => {
    const map = new Map<string, string>();
    for (const o of outbounds) {
      map.set(`out-${o.id}`, o.name);
      map.set(o.id, o.name);
    }
    return map;
  }, [outbounds]);

  const ruleNameByChildTag = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of rules) {
      map.set(`children-${sanitizeTag(r.id)}`, r.name);
    }
    return map;
  }, [rules]);

  function formatOutbound(raw: string): string {
    if (!raw || raw === "direct") return "Direct";
    if (raw === "block") return "Block";
    const found = outboundNameByTag.get(raw);
    if (found) return shortenLabel(found, 24);
    const cleaned = raw.replace(/^out-/, "");
    return shortenLabel(cleaned, 24);
  }

  function formatRule(raw: string): string {
    if (!raw || raw === "default" || raw === "Default") return "По умолчанию";
    const childPrefix = "rule_set=children-";
    if (raw.startsWith(childPrefix)) {
      const tag = raw.slice("rule_set=".length);
      const found = ruleNameByChildTag.get(tag);
      if (found) return found;
      return `${raw.slice(childPrefix.length)} (доч.)`;
    }
    if (raw.startsWith("rule_set=")) {
      return shortenLabel(raw.slice("rule_set=".length), 24);
    }
    return shortenLabel(raw, 26);
  }

  const visibleEvents = useMemo(() => {
    if (!clearedBeforeSeq) return events;
    const idx = events.findIndex((e) => e.id === clearedBeforeSeq);
    if (idx === -1) return events;
    return events.slice(0, idx);
  }, [events, clearedBeforeSeq]);

  const processes = useMemo(() => {
    const set = new Set<string>();
    for (const ev of visibleEvents) {
      if (ev.process_name) set.add(ev.process_name);
    }
    return Array.from(set).sort();
  }, [visibleEvents]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return visibleEvents.filter((ev) => {
      if (hideClosed && ev.status === "CLOSED") return false;
      if (proxyOnly && (ev.outbound === "direct" || ev.status === "DIRECT")) return false;
      if (statusFilter !== "all" && ev.status !== statusFilter) return false;
      if (processFilter !== "all" && ev.process_name !== processFilter) return false;
      if (q) {
        const prettyRule = formatRule(ev.rule).toLowerCase();
        const prettyOut = formatOutbound(ev.outbound).toLowerCase();
        return (
          ev.destination.toLowerCase().includes(q) ||
          ev.process_name.toLowerCase().includes(q) ||
          ev.rule.toLowerCase().includes(q) ||
          prettyRule.includes(q) ||
          ev.outbound.toLowerCase().includes(q) ||
          prettyOut.includes(q)
        );
      }
      return true;
    });
  }, [visibleEvents, statusFilter, processFilter, hideClosed, proxyOnly, query, outboundNameByTag, ruleNameByChildTag]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      <div className="row" style={{ flexWrap: "wrap" }}>
        <input
          className="input"
          style={{ flex: 1, minWidth: 200 }}
          placeholder="Поиск по домену, IP, процессу или правилу..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <select
          className="select"
          style={{ width: 135 }}
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="all">Все статусы</option>
          <option value="ACTIVE">ACTIVE</option>
          <option value="FROZEN">FROZEN</option>
          <option value="BLOCKED">BLOCKED</option>
          <option value="DIRECT">DIRECT</option>
          <option value="CLOSED">CLOSED</option>
        </select>
        <select
          className="select"
          style={{ width: 155 }}
          value={processFilter}
          onChange={(e) => setProcessFilter(e.target.value)}
        >
          <option value="all">Все процессы</option>
          {processes.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
        <label className="row muted" style={{ cursor: "pointer", whiteSpace: "nowrap" }}>
          <input
            type="checkbox"
            checked={proxyOnly}
            onChange={(e) => setProxyOnly(e.target.checked)}
          />
          Только прокси
        </label>
        <label className="row muted" style={{ cursor: "pointer", whiteSpace: "nowrap" }}>
          <input
            type="checkbox"
            checked={hideClosed}
            onChange={(e) => setHideClosed(e.target.checked)}
          />
          Скрыть закрытые
        </label>
        <button
          className="btn sm"
          onClick={() => setPaused((p) => !p)}
          title={paused ? "Возобновить автообновление" : "Пауза автообновления"}
        >
          {paused ? <Play size={13} strokeWidth={1.6} /> : <Pause size={13} strokeWidth={1.6} />}
        </button>
        <button className="btn sm" onClick={refresh} title="Обновить сейчас">
          <RefreshCw size={13} strokeWidth={1.6} />
        </button>
        <button
          className="btn sm"
          onClick={() => setClearedBeforeSeq(events[0]?.id || "")}
          title="Очистить текущий вид журнала"
        >
          <Trash2 size={13} strokeWidth={1.6} />
        </button>
      </div>

      <div className="table-wrap">
        <table className="table-compact" style={{ tableLayout: "fixed", width: "100%" }}>
          <colgroup>
            <col style={{ width: 76 }} />
            <col style={{ width: "17%" }} />
            <col style={{ width: "26%" }} />
            <col style={{ width: "17%" }} />
            <col style={{ width: "17%" }} />
            <col style={{ width: 82 }} />
            <col style={{ width: 118 }} />
          </colgroup>
          <thead>
            <tr>
              <th>Время</th>
              <th>Процесс</th>
              <th>Домен / IP</th>
              <th>Правило</th>
              <th>Маршрут</th>
              <th>Статус</th>
              <th>Трафик</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((ev) => {
              const cls =
                ev.status === "ACTIVE"
                  ? "green"
                  : ev.status === "FROZEN"
                  ? "amber"
                  : ev.status === "BLOCKED"
                  ? "red"
                  : "";
              const prettyRule = formatRule(ev.rule);
              const prettyOut = formatOutbound(ev.outbound);
              return (
                <tr key={ev.id}>
                  <td className="mono muted">
                    {new Date(ev.timestamp).toLocaleTimeString()}
                  </td>
                  <td
                    title={ev.process_path || ev.process_name}
                    style={{ fontWeight: 500, overflow: "hidden", textOverflow: "ellipsis" }}
                  >
                    {ev.process_name || "system"}
                  </td>
                  <td
                    className="mono"
                    style={{ overflow: "hidden", textOverflow: "ellipsis" }}
                    title={ev.destination}
                  >
                    {ev.destination}
                  </td>
                  <td
                    className="muted"
                    style={{ overflow: "hidden", textOverflow: "ellipsis" }}
                    title={ev.rule}
                  >
                    {prettyRule}
                  </td>
                  <td
                    className="mono"
                    style={{ overflow: "hidden", textOverflow: "ellipsis" }}
                    title={ev.outbound}
                  >
                    {prettyOut}
                  </td>
                  <td>
                    <span className={`badge ${cls}`}>{ev.status}</span>
                  </td>
                  <td className="mono muted" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                    ↑{fmtBytes(ev.upload_bytes)} ↓{fmtBytes(ev.download_bytes)}
                  </td>
                </tr>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="muted">
                  Нет записей по выбранным фильтрам
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
