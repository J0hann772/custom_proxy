export interface GlobalConfig {
  auto_start_windows: boolean;
  auto_reconnect_on_boot: boolean;
  proxy_enabled: boolean;
  strict_kill_switch: boolean;
  strict_vpn_bypass_ai: boolean;
  strict_vpn_bypass_all: boolean;
  block_ipv6_on_proxy: boolean;
  block_stun_webrtc: boolean;
  fake_ip_enabled: boolean;
  default_hold_timeout_sec: number;
  max_held_connections: number;
  tun_interface_name: string;
  tun_address: string;
  remote_dns: string;
  direct_dns: string;
}

export interface Subscription {
  id: string;
  name: string;
  url: string;
  update_interval_hours: number;
  last_updated?: string;
  upload_bytes?: number;
  download_bytes?: number;
  total_bytes?: number;
  expire_unix?: number;
  last_error?: string;
}

export interface OutboundDiagnostics {
  last_checked?: string;
  reachable: boolean;
  auth_ok: boolean;
  latency_ms?: number;
  download_mbps?: number;
  upload_mbps?: number;
  exit_ip?: string;
  exit_ipv6?: string;
  country?: string;
  country_code?: string;
  city?: string;
  asn?: string;
  isp?: string;
  reverse_dns?: string;
  network_kind?: "residential" | "mobile" | "datacenter" | "unknown" | string;
  ai_status?: Record<string, string>;
  last_error?: string;
}

export interface OutboundProfile {
  id: string;
  name: string;
  type: string;
  host: string;
  port: number;
  username?: string;
  password?: string;
  secret?: string;
  raw_uri?: string;
  subscription_id?: string;
  params?: Record<string, string>;
  udp_over_tcp?: boolean;
  allow_quic?: boolean;
  diagnostics?: OutboundDiagnostics;
}

export type AppMatchType =
  | "exact_path"
  | "glob_path"
  | "folder_recursive"
  | "process_name"
  | "msix_family";

export interface AppMatchItem {
  match_type: AppMatchType;
  value: string;
  label?: string;
  auto_child?: boolean;
}

export interface RoutingRule {
  id: string;
  source: "ai_card" | "custom" | "system" | string;
  name: string;
  enabled: boolean;
  apps: {
    mode: "any" | "match_list" | "preset_group" | string;
    include_children?: boolean;
    preset_ids?: string[];
    items?: AppMatchItem[];
    ignored_children?: string[];
  };
  targets: {
    any?: boolean;
    ai_pack?: string;
    domains?: string[];
    domain_suffixes?: string[];
    ip_cidrs?: string[];
    ports?: number[];
  };
  action: {
    type: "proxy" | "direct" | "block";
    outbound_id?: string;
    freeze_on_drop?: boolean;
    hold_timeout_sec?: number;
  };
}

export interface AppConfig {
  version: number;
  global: GlobalConfig;
  subscriptions: Subscription[];
  outbounds: OutboundProfile[];
  rules: RoutingRule[];
}

export interface FreezeStatusSnapshot {
  outbound_id: string;
  state: "CONNECTED" | "RECONNECTING" | "FROZEN_HOLD" | "FAILED_BLOCKED" | string;
  held_count: number;
  reconnect_attempts: number;
  last_error?: string;
}

export interface RuntimeStatus {
  running: boolean;
  kill_switch_active: boolean;
  tun_interface: string;
  physical_interface?: string;
  active_vpns?: string[];
  last_error?: string;
  freeze_states: FreezeStatusSnapshot[];
  active_conns: number;
  child_event_seq?: number;
}

export interface ChildProcessEvent {
  seq: number;
  id: string;
  timestamp: string;
  rule_id: string;
  rule_name: string;
  parent_name: string;
  child_name: string;
  child_path: string;
}

export interface RunningApp {
  name: string;
  exe_path: string;
  suggested_pattern?: string;
  process_count: number;
  pids: number[];
}

export interface RunningRuleApp {
  rule_id: string;
  rule_name: string;
  app_name: string;
  exe_path: string;
  process_count: number;
  pids: number[];
  kill_pids: number[];
  is_gui: boolean;
}

export interface DiscoveredApp {
  id: string;
  name: string;
  category: string;
  note?: string;
  found: boolean;
  source: "standard" | "squirrel" | "msix" | "registry" | "path" | "not_found" | string;
  exe_path: string;
  extra_exe_paths?: string[];
  checked_paths?: string[];
  msix_family?: string;
  recommended_match_type: AppMatchType;
  recommended_value: string;
  extra_items?: AppMatchItem[];
  include_children_default: boolean;
}

export interface AIPack {
  id: string;
  name: string;
  description: string;
  domain_suffixes: string[];
  domains: string[];
  health_check_url: string;
}

export interface ConnectionEvent {
  id: string;
  timestamp: string;
  process_name: string;
  process_path: string;
  destination: string;
  network: string;
  protocol?: string;
  rule: string;
  outbound: string;
  status: "ACTIVE" | "FROZEN" | "BLOCKED" | "DIRECT" | "CLOSED" | string;
  upload_bytes: number;
  download_bytes: number;
}
