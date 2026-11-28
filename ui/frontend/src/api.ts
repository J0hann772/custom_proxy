import type {
  AIPack,
  AppConfig,
  ChildProcessEvent,
  ConnectionEvent,
  DiscoveredApp,
  OutboundDiagnostics,
  OutboundProfile,
  RunningApp,
  RunningRuleApp,
  RuntimeStatus
} from "./types";

declare global {
  interface Window {
    go?: {
      main?: {
        App?: {
          ServiceCall(method: string, paramsJSON: string): Promise<string>;
          EnsureServiceRunning(): Promise<void>;
          GetWindowsAutostart(): Promise<boolean>;
          SetWindowsAutostart(enabled: boolean): Promise<void>;
          PickExecutableFile(): Promise<string>;
          PickDirectory(): Promise<string>;
          OpenURL(rawURL: string): Promise<void>;
          RestartApp(exePath: string, killPIDs: number[]): Promise<void>;
        };
      };
    };
  }
}

async function call<T>(method: string, params?: unknown): Promise<T> {
  const bridge = window.go?.main?.App;
  if (!bridge) {
    throw new Error("Wails bridge unavailable");
  }
  const raw = await bridge.ServiceCall(method, params ? JSON.stringify(params) : "");
  return JSON.parse(raw) as T;
}

export const api = {
  getStatus: () => call<RuntimeStatus>("get_status"),
  getConfig: () => call<AppConfig>("get_config"),
  getAIPacks: () => call<AIPack[]>("get_ai_packs"),
  saveConfig: (cfg: AppConfig) => call<AppConfig>("save_config", cfg),
  startProxy: () => call<RuntimeStatus>("start_proxy"),
  stopProxy: () => call<RuntimeStatus>("stop_proxy"),
  resetWFP: () => call<{ reset: boolean }>("reset_wfp"),
  importProxy: (input: string, defaultType: string, save = true, name = "") =>
    call<OutboundProfile>("import_proxy", { input, name, default_type: defaultType, save }),
  testDraftProxy: (input: string, defaultType: string) =>
    call<OutboundDiagnostics>("test_draft_proxy", { input, default_type: defaultType }),
  importSubscription: (name: string, url: string) =>
    call<AppConfig>("import_subscription", { name, url }),
  testOutbound: (outboundId: string, speedTest = false) =>
    call<OutboundDiagnostics>("test_outbound", { outbound_id: outboundId, speed_test: speedTest }),
  listRunningApps: () => call<RunningApp[]>("list_running_apps"),
  scanInstalledApps: () => call<DiscoveredApp[]>("scan_installed_apps"),
  checkRunningRuleApps: () => call<RunningRuleApp[]>("check_running_rule_apps"),
  getAppIcons: (paths: string[]) => call<Record<string, string>>("get_app_icons", { paths }),
  getChildEvents: (sinceSeq = 0) =>
    call<ChildProcessEvent[]>("get_child_events", { since_seq: sinceSeq }),
  getConnections: () => call<ConnectionEvent[]>("get_connections"),
  launchIsolatedBrowser: (profileId: string, startUrl: string, language = "en-US") =>
    call<{ exe_path: string }>("launch_isolated_browser", {
      profile_id: profileId,
      start_url: startUrl,
      language,
      disable_webrtc_ip: true
    }),
  ensureServiceRunning: async () => {
    const bridge = window.go?.main?.App;
    if (!bridge) throw new Error("Wails bridge unavailable");
    await bridge.EnsureServiceRunning();
  },
  getWindowsAutostart: async (): Promise<boolean> => {
    const bridge = window.go?.main?.App;
    if (!bridge) return false;
    return bridge.GetWindowsAutostart();
  },
  setWindowsAutostart: async (enabled: boolean): Promise<void> => {
    const bridge = window.go?.main?.App;
    if (!bridge) throw new Error("Wails bridge unavailable");
    await bridge.SetWindowsAutostart(enabled);
  },
  pickExeFile: async (): Promise<string> => {
    const bridge = window.go?.main?.App;
    if (!bridge) return "";
    return bridge.PickExecutableFile();
  },
  pickDir: async (): Promise<string> => {
    const bridge = window.go?.main?.App;
    if (!bridge) return "";
    return bridge.PickDirectory();
  },
  openURL: async (url: string): Promise<void> => {
    const bridge = window.go?.main?.App;
    if (bridge?.OpenURL) {
      await bridge.OpenURL(url);
      return;
    }
    window.open(url, "_blank", "noopener,noreferrer");
  },
  restartApp: async (exePath: string, killPIDs: number[]): Promise<void> => {
    const bridge = window.go?.main?.App;
    if (!bridge?.RestartApp) {
      throw new Error("Перезапуск доступен только в десктопном приложении");
    }
    await bridge.RestartApp(exePath, killPIDs);
  }
};
