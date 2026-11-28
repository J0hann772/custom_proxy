import { useEffect, useMemo, useRef, useState } from "react";
import { GripVertical, Info, Plus, Trash2, X } from "lucide-react";
import { api } from "../api";
import type { AIPack, AppConfig, AppMatchItem, RoutingRule } from "../types";
import { AppPickerModal, type AppPickSubmission } from "./AppPickerModal";
import { ServiceIcon } from "./ServiceIcon";

interface Props {
  config: AppConfig;
  onConfigChange: (cfg: AppConfig) => Promise<void>;
  focusRuleId?: string | null;
  onFocusRuleHandled?: () => void;
}

const matchTypeLabel: Record<string, string> = {
  exact_path: "Точный путь",
  glob_path: "Шаблон пути",
  folder_recursive: "Папка (рекурсивно)",
  process_name: "Имя процесса",
  msix_family: "Microsoft Store (MSIX)"
};

function itemRowKey(it: AppMatchItem): string {
  return `${it.match_type}:${it.value.trim().toLowerCase()}`;
}

function summarizeRuleButton(r: RoutingRule) {
  if (r.apps.mode === "any" || !r.apps.items || r.apps.items.length === 0) {
    if (r.targets.ai_pack) return "Подробнее (домены)";
    return "Подробнее (все)";
  }
  return `Подробнее (${r.apps.items.length})`;
}

export function RulesView({
  config,
  onConfigChange,
  focusRuleId,
  onFocusRuleHandled
}: Props) {
  const [pickerOpen, setPickerOpen] = useState(false);
  const [pickerTargetRuleId, setPickerTargetRuleId] = useState<string | undefined>(undefined);
  const [detailsRuleId, setDetailsRuleId] = useState<string | null>(null);
  const [editingRuleName, setEditingRuleName] = useState("");
  const [aiPacks, setAIPacks] = useState<AIPack[]>([]);
  const [iconsByPath, setIconsByPath] = useState<Record<string, string>>({});
  const iconsRef = useRef<Record<string, string>>({});

  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [overIdx, setOverIdx] = useState<number | null>(null);
  const dragIdxRef = useRef<number | null>(null);
  const overIdxRef = useRef<number | null>(null);
  const [draftApps, setDraftApps] = useState<Record<string, RoutingRule["apps"]>>({});
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
  const pendingSaveRef = useRef<AppConfig | null>(null);
  const flushTimerRef = useRef<number | null>(null);

  useEffect(() => {
    api.getAIPacks().then(setAIPacks).catch(() => {});
  }, []);

  useEffect(() => {
    setSelectedKeys(new Set());
  }, [detailsRuleId]);

  useEffect(() => {
    return () => {
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
      }
    };
  }, []);

  async function flushPendingSave() {
    if (flushTimerRef.current !== null) {
      window.clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    const nextCfg = pendingSaveRef.current;
    pendingSaveRef.current = null;
    if (!nextCfg) return;
    try {
      await onConfigChange(nextCfg);
    } finally {
      if (!pendingSaveRef.current) {
        setDraftApps({});
      }
    }
  }

  useEffect(() => {
    if (!focusRuleId) return;
    if (config.rules.some((r) => r.id === focusRuleId)) {
      setDetailsRuleId(focusRuleId);
      onFocusRuleHandled?.();
    }
  }, [focusRuleId, config.rules, onFocusRuleHandled]);

  const effectiveRules = useMemo(
    () =>
      config.rules.map((r) =>
        draftApps[r.id] ? { ...r, apps: draftApps[r.id] } : r
      ),
    [config.rules, draftApps]
  );

  const detailsRule = effectiveRules.find((r) => r.id === detailsRuleId) || null;

  useEffect(() => {
    if (detailsRule) {
      setEditingRuleName(detailsRule.name);
    }
  }, [detailsRule?.id, detailsRule?.name]);

  // Fetch executable icons for rules that point to concrete .exe paths
  const ruleExePaths = useMemo(() => {
    const paths: string[] = [];
    for (const r of config.rules) {
      if (!r.apps.items) continue;
      for (const it of r.apps.items) {
        if (
          (it.match_type === "exact_path" || (it.match_type === "glob_path" && !it.value.includes("*"))) &&
          it.value
        ) {
          paths.push(it.value);
        }
      }
    }
    return Array.from(new Set(paths));
  }, [config.rules]);

  useEffect(() => {
    const missing = ruleExePaths.filter((p) => !(p in iconsRef.current));
    if (missing.length === 0) return;
    api
      .getAppIcons(missing)
      .then((res) => {
        const next = { ...iconsRef.current };
        for (const p of missing) {
          next[p] = res[p] || "";
        }
        iconsRef.current = next;
        setIconsByPath(next);
      })
      .catch(() => {});
  }, [ruleExePaths]);

  useEffect(() => {
    function handleMouseUp() {
      const from = dragIdxRef.current;
      const to = overIdxRef.current;
      dragIdxRef.current = null;
      overIdxRef.current = null;
      setDragIdx(null);
      setOverIdx(null);
      if (from !== null && to !== null && from !== to) {
        const next = [...config.rules];
        const [moved] = next.splice(from, 1);
        next.splice(to, 0, moved);
        void onConfigChange({ ...config, rules: next });
      }
    }
    window.addEventListener("mouseup", handleMouseUp);
    return () => window.removeEventListener("mouseup", handleMouseUp);
  }, [config, onConfigChange]);

  function startDrag(idx: number) {
    dragIdxRef.current = idx;
    overIdxRef.current = idx;
    setDragIdx(idx);
    setOverIdx(idx);
  }

  function enterRow(idx: number) {
    if (dragIdxRef.current === null) return;
    overIdxRef.current = idx;
    setOverIdx(idx);
  }

  async function toggleRule(id: string) {
    const rules = config.rules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r));
    await onConfigChange({ ...config, rules });
  }

  async function toggleIncludeChildren(id: string) {
    const rules = config.rules.map((r) =>
      r.id === id
        ? { ...r, apps: { ...r.apps, include_children: !r.apps.include_children } }
        : r
    );
    await onConfigChange({ ...config, rules });
  }

  async function renameCustomRule(ruleId: string, nextName: string) {
    const trimmed = nextName.trim();
    if (!trimmed) return;
    const current = config.rules.find((r) => r.id === ruleId);
    if (!current || current.name === trimmed) return;
    const rules = config.rules.map((r) => (r.id === ruleId ? { ...r, name: trimmed } : r));
    await onConfigChange({ ...config, rules });
  }

  function removeAppItems(ruleId: string, keysToRemove: Set<string>, immediate: boolean) {
    if (keysToRemove.size === 0) return;
    const baseCfg = pendingSaveRef.current ?? config;
    let updatedApps: RoutingRule["apps"] | undefined;
    const nextRules = baseCfg.rules.map((r) => {
      const currentApps = r.apps;
      if (r.id !== ruleId || !currentApps.items) return r;
      const nextItems: AppMatchItem[] = [];
      const nextIgnored = currentApps.ignored_children ? [...currentApps.ignored_children] : [];
      const ignoredLower = new Set(nextIgnored.map((x) => x.trim().toLowerCase()));
      for (const it of currentApps.items) {
        if (keysToRemove.has(itemRowKey(it))) {
          if (it.auto_child && it.value) {
            const lower = it.value.trim().toLowerCase();
            if (!ignoredLower.has(lower)) {
              ignoredLower.add(lower);
              nextIgnored.push(it.value);
            }
          }
        } else {
          nextItems.push(it);
        }
      }
      // Keep at least one item in a match_list rule
      if (nextItems.length === 0 && currentApps.items.length > 0) {
        nextItems.push(currentApps.items[0]);
      }
      updatedApps = {
        ...currentApps,
        items: nextItems,
        ignored_children: nextIgnored.length > 0 ? nextIgnored : undefined
      };
      return { ...r, apps: updatedApps };
    });

    if (updatedApps) {
      setDraftApps((prev) => ({ ...prev, [ruleId]: updatedApps! }));
    }
    setSelectedKeys((prev) => {
      if (prev.size === 0) return prev;
      const next = new Set(prev);
      for (const k of keysToRemove) next.delete(k);
      return next;
    });

    const nextCfg: AppConfig = { ...baseCfg, rules: nextRules };
    pendingSaveRef.current = nextCfg;

    if (immediate) {
      void flushPendingSave();
      return;
    }
    if (flushTimerRef.current !== null) {
      window.clearTimeout(flushTimerRef.current);
    }
    flushTimerRef.current = window.setTimeout(() => {
      void flushPendingSave();
    }, 220);
  }

  function removeAllAutoChildren(rule: RoutingRule) {
    const childKeys = new Set(
      (rule.apps.items || []).filter((it) => it.auto_child).map((it) => itemRowKey(it))
    );
    removeAppItems(rule.id, childKeys, true);
  }

  async function changeOutbound(id: string, outboundId: string) {
    const rules = config.rules.map((r) =>
      r.id === id
        ? {
            ...r,
            action: {
              ...r.action,
              type:
                outboundId === "__direct__"
                  ? ("direct" as const)
                  : outboundId === "__block__"
                  ? ("block" as const)
                  : ("proxy" as const),
              outbound_id: outboundId.startsWith("__") ? "" : outboundId
            }
          }
        : r
    );
    await onConfigChange({ ...config, rules });
  }

  async function removeRule(id: string) {
    await onConfigChange({ ...config, rules: config.rules.filter((r) => r.id !== id) });
  }

  async function handlePickerSubmit(sub: AppPickSubmission) {
    if (sub.targetRuleId !== "__new__") {
      const addedItems = sub.groups.flatMap((g) => g.items);
      const anyIncludeChildren = sub.groups.some((g) => g.includeChildren);
      const rules = config.rules.map((r) => {
        if (r.id !== sub.targetRuleId) return r;
        const existing = r.apps.items ? [...r.apps.items] : [];
        const addedLower = new Set<string>();
        for (const it of addedItems) {
          const valKey = it.value.trim().toLowerCase();
          addedLower.add(valKey);
          const dupIdx = existing.findIndex(
            (e) => e.match_type === it.match_type && e.value.trim().toLowerCase() === valKey
          );
          if (dupIdx >= 0) {
            if (existing[dupIdx].auto_child) {
              existing[dupIdx] = { ...existing[dupIdx], auto_child: false };
            }
          } else {
            existing.push({ ...it, auto_child: false });
          }
        }
        const nextIgnored = (r.apps.ignored_children || []).filter(
          (ig) => !addedLower.has(ig.trim().toLowerCase())
        );
        return {
          ...r,
          apps: {
            ...r.apps,
            mode: "match_list",
            include_children: Boolean(r.apps.include_children) || anyIncludeChildren,
            items: existing,
            ignored_children: nextIgnored.length > 0 ? nextIgnored : undefined
          }
        };
      });
      await onConfigChange({ ...config, rules });
      return;
    }

    const baseTime = Date.now();
    const created: RoutingRule[] = sub.groups.map((grp, idx) => {
      const first: AppMatchItem | undefined = grp.items[0];
      const fallbackName =
        first?.label || first?.value.split("\\").pop()?.replace(/\.exe$/i, "") || "Приложение";
      const enabled =
        sub.actionType !== "proxy" ? true : Boolean(sub.outboundId);
      return {
        id: `custom-${baseTime}-${idx}`,
        source: "custom",
        name: grp.ruleName?.trim() || fallbackName,
        enabled,
        apps: {
          mode: "match_list",
          include_children: grp.includeChildren,
          items: grp.items
        },
        targets: { any: true },
        action: {
          type: sub.actionType,
          outbound_id: sub.actionType === "proxy" ? sub.outboundId : "",
          freeze_on_drop: true,
          hold_timeout_sec: config.global.default_hold_timeout_sec || 25
        }
      };
    });
    await onConfigChange({ ...config, rules: [...created, ...config.rules] });
  }

  function findRuleIconUrl(r: RoutingRule): string | undefined {
    if (!r.apps.items) return undefined;
    for (const it of r.apps.items) {
      if (iconsByPath[it.value]) return iconsByPath[it.value];
    }
    return undefined;
  }

  const detailsPack = detailsRule?.targets.ai_pack
    ? aiPacks.find((p) => p.id === detailsRule.targets.ai_pack)
    : undefined;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <span className="muted">
          Перетаскивайте строки за левый край для смены приоритета (проверка сверху вниз).
        </span>
        <button
          className="btn primary"
          onClick={() => {
            setPickerTargetRuleId(undefined);
            setPickerOpen(true);
          }}
        >
          <Plus size={14} strokeWidth={1.6} /> Добавить приложение
        </button>
      </div>

      <div className="table-wrap">
        <table className="table-compact">
          <thead>
            <tr>
              <th style={{ width: 28 }}></th>
              <th style={{ width: 40 }}>Вкл</th>
              <th>Правило</th>
              <th>Приложение</th>
              <th>Через что</th>
              <th style={{ width: 40 }}></th>
            </tr>
          </thead>
          <tbody>
            {effectiveRules.map((r, idx) => {
              const outVal =
                r.action.type === "direct"
                  ? "__direct__"
                  : r.action.type === "block"
                  ? "__block__"
                  : r.action.outbound_id || "";
              const isDragging = dragIdx === idx;
              const isOver = dragIdx !== null && overIdx === idx && dragIdx !== idx;
              const autoChildCount =
                r.apps.items?.filter((it) => it.auto_child).length ?? 0;
              return (
                <tr
                  key={r.id}
                  onMouseEnter={() => enterRow(idx)}
                  className={`${isDragging ? "row-dragging" : ""} ${isOver ? "row-drop-target" : ""}`}
                >
                  <td
                    className="drag-handle"
                    title="Потяните, чтобы изменить приоритет"
                    onMouseDown={(e) => {
                      e.preventDefault();
                      startDrag(idx);
                    }}
                  >
                    <GripVertical size={14} strokeWidth={1.6} />
                  </td>
                  <td>
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      onChange={() => toggleRule(r.id)}
                    />
                  </td>
                  <td>
                    <div className="row" style={{ fontWeight: 500 }}>
                      <ServiceIcon rule={r} iconUrl={findRuleIconUrl(r)} size={15} />
                      <span>{r.name}</span>
                      {autoChildCount > 0 && (
                        <span
                          className="badge blue"
                          title={`Автоматически добавлено дочерних процессов: ${autoChildCount}`}
                        >
                          +{autoChildCount} доч.
                        </span>
                      )}
                    </div>
                  </td>
                  <td>
                    <button
                      className="btn sm"
                      onClick={() => setDetailsRuleId(r.id)}
                    >
                      <Info size={12} strokeWidth={1.6} /> {summarizeRuleButton(r)}
                    </button>
                  </td>
                  <td>
                    <select
                      className="select"
                      style={{ minWidth: 160, maxWidth: 220 }}
                      value={outVal}
                      onChange={(e) => changeOutbound(r.id, e.target.value)}
                    >
                      <option value="">— выбрать прокси —</option>
                      {config.outbounds.map((o) => (
                        <option key={o.id} value={o.id}>
                          {o.name} ({o.type.toUpperCase()})
                        </option>
                      ))}
                      <option value="__direct__">Напрямую (Direct)</option>
                      <option value="__block__">Блокировать (Block)</option>
                    </select>
                  </td>
                  <td>
                    {r.source === "custom" && (
                      <button
                        className="btn sm danger"
                        onClick={() => removeRule(r.id)}
                        title="Удалить правило"
                      >
                        <Trash2 size={12} strokeWidth={1.6} />
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {detailsRule && (
        <div className="modal-backdrop">
          <div className="modal" style={{ width: 680 }}>
            <div className="modal-header">
              <span>Отслеживается: {detailsRule.name}</span>
              <button
                className="btn sm"
                onClick={() => {
                  void flushPendingSave();
                  setDetailsRuleId(null);
                }}
              >
                <X size={14} strokeWidth={1.6} />
              </button>
            </div>
            <div className="modal-body">
              {detailsRule.source === "custom" && (
                <div className="row" style={{ gap: 10 }}>
                  <span className="muted" style={{ whiteSpace: "nowrap" }}>Название правила:</span>
                  <input
                    className="input"
                    value={editingRuleName}
                    onChange={(e) => setEditingRuleName(e.target.value)}
                    onBlur={() => void renameCustomRule(detailsRule.id, editingRuleName)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        void renameCustomRule(detailsRule.id, editingRuleName);
                        (e.target as HTMLInputElement).blur();
                      }
                    }}
                  />
                </div>
              )}

              <div className="row" style={{ justifyContent: "space-between" }}>
                <div style={{ fontWeight: 500 }}>Приложения и процессы</div>
                {detailsRule.source !== "system" && detailsRule.apps.mode === "match_list" && (
                  <button
                    className="btn sm"
                    onClick={() => {
                      setPickerTargetRuleId(detailsRule.id);
                      setPickerOpen(true);
                    }}
                  >
                    <Plus size={12} strokeWidth={1.6} /> Добавить приложение
                  </button>
                )}
              </div>

              {detailsRule.apps.mode === "any" || !detailsRule.apps.items?.length ? (
                <div className="muted">
                  Любые браузеры и программы на ПК (фильтрация по целевым доменам ниже).
                </div>
              ) : (
                <>
                  <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                    <label className="row muted" style={{ cursor: "pointer" }}>
                      <input
                        type="checkbox"
                        checked={Boolean(detailsRule.apps.include_children)}
                        onChange={() => void toggleIncludeChildren(detailsRule.id)}
                      />
                      Включать дочерние процессы (автопоиск подпроцессов в фоне)
                    </label>
                    <div className="row" style={{ gap: 6 }}>
                      {selectedKeys.size > 0 && (
                        <button
                          className="btn sm danger"
                          onClick={() => removeAppItems(detailsRule.id, selectedKeys, true)}
                        >
                          <Trash2 size={12} strokeWidth={1.6} /> Удалить выбранные ({selectedKeys.size})
                        </button>
                      )}
                      {detailsRule.apps.items.some((it) => it.auto_child) && (
                        <button
                          className="btn sm danger"
                          onClick={() => removeAllAutoChildren(detailsRule)}
                        >
                          <Trash2 size={12} strokeWidth={1.6} /> Удалить все дочерние (
                          {detailsRule.apps.items.filter((it) => it.auto_child).length})
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="table-wrap" style={{ maxHeight: 320, overflowY: "auto" }}>
                    <table className="table-compact">
                      <thead>
                        <tr>
                          <th style={{ width: 28 }}>
                            {detailsRule.apps.items.some((it) => it.auto_child) && (
                              <input
                                type="checkbox"
                                title="Выбрать все дочерние"
                                checked={
                                  detailsRule.apps.items.filter((it) => it.auto_child).length > 0 &&
                                  detailsRule.apps.items
                                    .filter((it) => it.auto_child)
                                    .every((it) => selectedKeys.has(itemRowKey(it)))
                                }
                                onChange={(e) => {
                                  const childKeys = detailsRule.apps.items!
                                    .filter((it) => it.auto_child)
                                    .map((it) => itemRowKey(it));
                                  setSelectedKeys((prev) => {
                                    const next = new Set(prev);
                                    if (e.target.checked) {
                                      for (const k of childKeys) next.add(k);
                                    } else {
                                      for (const k of childKeys) next.delete(k);
                                    }
                                    return next;
                                  });
                                }}
                              />
                            )}
                          </th>
                          <th>Процесс</th>
                          <th>Тип</th>
                          <th>Путь / Маска</th>
                          <th style={{ width: 36 }}></th>
                        </tr>
                      </thead>
                      <tbody>
                        {detailsRule.apps.items.map((it) => {
                          const rk = itemRowKey(it);
                          const hasMultiple = Boolean(
                            detailsRule.apps.items && detailsRule.apps.items.length > 1
                          );
                          const isLastRemaining =
                            !selectedKeys.has(rk) &&
                            (detailsRule.apps.items?.filter((x) => !selectedKeys.has(itemRowKey(x))).length ?? 0) <= 1;
                          return (
                            <tr key={rk}>
                              <td>
                                {hasMultiple && (
                                  <input
                                    type="checkbox"
                                    disabled={isLastRemaining}
                                    checked={selectedKeys.has(rk)}
                                    onChange={(e) => {
                                      setSelectedKeys((prev) => {
                                        const next = new Set(prev);
                                        if (e.target.checked) next.add(rk);
                                        else next.delete(rk);
                                        return next;
                                      });
                                    }}
                                  />
                                )}
                              </td>
                              <td style={{ fontWeight: 500 }}>
                                <div className="row" style={{ gap: 6 }}>
                                  <span>{it.label || it.value.split("\\").pop() || it.value}</span>
                                  {it.auto_child && (
                                    <span
                                      className="badge blue"
                                      title="Автоматически добавлен фоновым наблюдателем как дочерний процесс"
                                    >
                                      Дочерний
                                    </span>
                                  )}
                                </div>
                              </td>
                              <td>
                                <span className="badge">
                                  {matchTypeLabel[it.match_type] || it.match_type}
                                </span>
                              </td>
                              <td
                                className="mono muted"
                                style={{ whiteSpace: "normal", wordBreak: "break-all" }}
                              >
                                {it.value}
                              </td>
                              <td>
                                {hasMultiple && (
                                  <button
                                    className="btn sm danger"
                                    title="Убрать из списка"
                                    onClick={() => removeAppItems(detailsRule.id, new Set([rk]), false)}
                                  >
                                    <Trash2 size={12} strokeWidth={1.6} />
                                  </button>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </>
              )}

              <div style={{ fontWeight: 500, marginTop: 6 }}>Отслеживаемые домены / трафик</div>
              {detailsPack ? (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <div className="muted">{detailsPack.description}</div>
                  <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                    {detailsPack.domain_suffixes.map((d) => (
                      <span className="badge mono" key={d}>*.{d}</span>
                    ))}
                    {detailsPack.domains.map((d) => (
                      <span className="badge mono" key={d}>{d}</span>
                    ))}
                  </div>
                </div>
              ) : detailsRule.targets.domains?.length || detailsRule.targets.domain_suffixes?.length ? (
                <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                  {detailsRule.targets.domain_suffixes?.map((d) => (
                    <span className="badge mono" key={d}>*.{d}</span>
                  ))}
                  {detailsRule.targets.domains?.map((d) => (
                    <span className="badge mono" key={d}>{d}</span>
                  ))}
                </div>
              ) : (
                <div className="muted">
                  {detailsRule.apps.mode === "any"
                    ? "Весь остальной сетевой трафик, не попавший под правила выше."
                    : "Весь сетевой трафик указанных выше приложений (TCP, UDP, DNS)."}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <AppPickerModal
        open={pickerOpen}
        rules={config.rules}
        outbounds={config.outbounds}
        initialTargetRuleId={pickerTargetRuleId}
        onClose={() => {
          setPickerOpen(false);
          setPickerTargetRuleId(undefined);
        }}
        onSubmit={handlePickerSubmit}
      />
    </div>
  );
}
