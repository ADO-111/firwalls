export type Mode = "block" | "monitor";

export interface Settings {
  mode: Mode;
  security_headers: boolean;
  hsts: boolean;
  force_https: boolean;
  hide_server_headers: boolean;
  block_sqli: boolean;
  block_xss: boolean;
  block_path_traversal: boolean;
  block_command_injection: boolean;
  block_bad_bots: boolean;
  block_sensitive_files: boolean;
  rate_limit: { enabled: boolean; requests_per_minute: number };
  ip_blocklist: string[];
  ip_allowlist: string[];
  protected_paths: { enabled: boolean; paths: string[]; allowed_ips: string[] };
  max_body_kb: number;
}

export interface Site {
  id: number;
  domain: string;
  origin_url: string;
  preserve_host: boolean;
  enabled: boolean;
  verified: boolean;
  verify_token: string;
  verify_record: string;
  verify_value: string;
  settings: Settings;
  created_at: string;
  updated_at: string;
}

export interface User {
  id: number;
  email: string;
  name: string;
}

export interface SecurityEvent {
  id: number;
  ts: string;
  ip: string;
  method: string;
  path: string;
  rule: string;
  detail: string;
  action: "blocked" | "logged";
  user_agent: string;
  ray_id: string;
}

export interface Count {
  value: string;
  count: number;
}

export interface Stats {
  days: { day: string; requests: number; blocked: number }[];
  top_rules: Count[];
  top_ips: Count[];
  top_paths: Count[];
}

export interface Meta {
  proxy_host: string;
  tls_enabled: boolean;
  dev_auto_verify: boolean;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method,
      credentials: "same-origin",
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network", "اتصال به سرور برقرار نشد. اینترنت خود را بررسی کنید.");
  }
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/auth/") && location.pathname !== "/login") {
      location.assign("/login");
    }
    const err = data?.error;
    throw new ApiError(res.status, err?.code ?? "unknown", err?.message ?? "خطای ناشناخته رخ داد.");
  }
  return data as T;
}

export const api = {
  me: () => request<User>("GET", "/me"),
  meta: () => request<Meta>("GET", "/meta"),
  login: (email: string, password: string) => request<User>("POST", "/auth/login", { email, password }),
  register: (name: string, email: string, password: string) =>
    request<User>("POST", "/auth/register", { name, email, password }),
  logout: () => request<void>("POST", "/auth/logout"),

  sites: () => request<Site[]>("GET", "/sites"),
  site: (id: number) => request<Site>("GET", `/sites/${id}`),
  createSite: (domain: string, origin_url: string) => request<Site>("POST", "/sites", { domain, origin_url }),
  updateSite: (id: number, patch: Partial<Pick<Site, "origin_url" | "preserve_host" | "enabled">>) =>
    request<Site>("PATCH", `/sites/${id}`, patch),
  deleteSite: (id: number) => request<void>("DELETE", `/sites/${id}`),
  saveSettings: (id: number, s: Settings) => request<Site>("PUT", `/sites/${id}/settings`, s),
  verify: (id: number) => request<Site>("POST", `/sites/${id}/verify`),
  events: (id: number, before = 0) =>
    request<{ events: SecurityEvent[]; next_before: number }>("GET", `/sites/${id}/events?limit=50&before=${before}`),
  stats: (id: number, days = 14) => request<Stats>("GET", `/sites/${id}/stats?days=${days}`),
};
