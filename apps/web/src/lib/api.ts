/* The API client. One place that knows the paths, the token, and the error shape
   (`{"error": "..."}`), so no page invents its own fetch. */

export type User = { id: string; email: string; role: string };
export type Run = {
  id: string;
  user_id: string;
  goal: string;
  status: string;
  created_at: string;
  updated_at: string;
};
export type RunItem = { id: string; kind: string; payload: Record<string, unknown>; ts: string };
export type AuditEntry = {
  action?: string;
  detail?: string | Record<string, unknown>;
  ts?: string;
  hash?: string;
  chain_ok?: boolean;
  broken_at?: number | null;
};
export type Approval = {
  id: string;
  user_id: string;
  run_id: string | null;
  tool: string;
  capability: string;
  target: string | null;
  reason: string;
  status: string;
  created_at: string;
  decided_at: string | null;
  decided_by: string | null;
  note: string | null;
};
export type Provider = {
  name: string;
  kind: string;
  base_url: string | null;
  free: boolean;
  key_env: string | null;
  notes?: string;
  relay?: boolean;
  has_key: boolean;
  last4: string | null;
  models: string[];
  source: string | null;
  fetched_at: string | null;
  note: string;
  error: string | null;
};
export type ModelsState = {
  providers: Provider[];
  chains: Record<string, string[]>;
  secrets: { path: string; mode: string | null };
};

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

const BASE = process.env.NEXT_PUBLIC_API_BASE ?? "";

export type SecurityVerdict = {
  verdict: string;
  confidence: string;
  reportable: boolean;
  reason: string;
};

export type SecurityWeakness = {
  cwe: { id: string | number; name: string } | null;
  capec: { id: string | number; name?: string }[];
};

export type SecurityFinding = {
  id: string;
  engagement: string;
  title: string;
  severity: string;
  url: string | null;
  version: number;
  quote: string | null;
  no_traffic_reason: string | null;
  verdict: SecurityVerdict | null;
  weakness: SecurityWeakness | null;
};

export type SecurityState = {
  available: boolean;
  path: string;
  reason?: string;
  engagements: { id: string; exchanges: number; findings: number; plans_pending: number }[];
  findings: SecurityFinding[];
  counts: {
    engagements: number;
    findings: number;
    exchanges: number;
    plans_pending: number;
    by_severity: Record<string, number>;
    by_verdict?: Record<string, number>;
    reportable?: number;
  };
  integrity: { ok: boolean; broken: { finding: string; version: number; evidence_id: number }[] };
};

export type ConsoleAsset = {
  store: string;
  engagement: string;
  url: string;
  method: string;
  source: string;
  created_at: string;
  backed: boolean;
  why: string;
};
export type ConsoleLead = {
  store: string;
  engagement: string;
  id: string;
  check_id: string;
  title: string;
  severity: string;
  proof_level: string;
  url: string;
  backed: boolean;
  evidence_count: number;
  quote: string;
  quote_hidden: boolean;
  quote_why: string;
  why: string;
};
export type ConsoleRun = {
  id: string;
  kind: string;
  name: string;
  target: string;
  status: string;
  started_at: string;
  finished_at: string;
  steps: number;
  steps_ran: number;
  findings: number;
  records: number;
  proof_met: boolean | null;
  store: string;
  store_present: boolean;
  engagement: string;
  note: string;
  sensitive: boolean;
  sensitive_why: string;
};

export type ConsoleState = {
  runs: ConsoleRun[];
  runs_why: string;
  assets: ConsoleAsset[];
  leads: ConsoleLead[];
  stores: { path: string; read: boolean; why: string; exchanges: number; findings: number;
    assets: number }[];
  totals: {
    runs: number; runs_completed: number;
    stores: number; stores_read: number; assets: number; assets_backed: number;
    leads: number; leads_backed: number;
  };
};

export async function consoleState(): Promise<ConsoleState> {
  return api<ConsoleState>("/api/console");
}

export async function securityState(): Promise<SecurityState> {
  return api<SecurityState>("/api/security");
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(BASE + path, {
    ...init,
    credentials: "same-origin",
    headers: { "content-type": "application/json", ...(init.headers ?? {}) },
  });
  const text = await response.text();
  let payload: unknown = null;
  try {
    payload = text ? JSON.parse(text) : null;
  } catch {
    payload = null;
  }
  if (!response.ok) {
    const message =
      payload && typeof payload === "object" && "error" in payload
        ? String((payload as { error: unknown }).error)
        : `request failed (${response.status})`;
    throw new ApiError(response.status, message);
  }
  return payload as T;
}

export const get = <T,>(path: string) => api<T>(path);
export const post = <T,>(path: string, body: unknown) =>
  api<T>(path, { method: "POST", body: JSON.stringify(body) });
export const del = <T,>(path: string) => api<T>(path, { method: "DELETE" });
export const patch = <T,>(path: string, body: unknown) =>
  api<T>(path, { method: "PATCH", body: JSON.stringify(body) });

/* ---- endpoints ---- */

export const signIn = (email: string, password: string) =>
  post<{ token: string; user: User }>("/api/login", { email, password });

export const signOut = () => post<{ ok: boolean }>("/api/logout", {});

export const me = () => get<{ user: User; permissions: string[] }>("/api/me");

export const listRuns = () => get<{ runs: Run[] }>("/api/runs");

export const createRun = (goal: string) => post<{ run: Run }>("/api/runs", { goal });

export const runDetail = (id: string) =>
  get<{ run: Run; items: RunItem[] }>(`/api/runs/${encodeURIComponent(id)}`);

export const runAudit = (id: string) =>
  get<{ audit: AuditEntry[] }>(`/api/runs/${encodeURIComponent(id)}/audit`);

/** The live push for one run: status, items and audit rows over one open connection. */
export const runStreamUrl = (id: string) =>
  `${BASE}/api/runs/${encodeURIComponent(id)}/stream`;

export const executeRun = (id: string) =>
  post<{ run_id: string; task_id: string; status: string }>(
    `/api/runs/${encodeURIComponent(id)}/execute`,
    {},
  );

export type SignedScope = {
  id: string;
  name: string;
  kind: string;
  status: string;
  signed_by: string | null;
  expires_at: string;
  targets: { kind: string; pattern: string; ports: number[]; methods: string[] }[];
};

export const signSecurityScope = (host: string, ports: number[], minutes: number) =>
  post<{ scope: SignedScope; host: string; ports: number[]; expires_at: string }>(
    "/api/security/scope",
    { host, ports, minutes },
  );

export const executeSecurityRun = (
  id: string,
  scope: SignedScope,
  urls: string[],
) =>
  post<{ run_id: string; task_id: string; status: string; mode: string }>(
    `/api/runs/${encodeURIComponent(id)}/execute`,
    { mode: "security", scope, urls },
  );

export type Account = {
  id: string;
  email: string;
  role: string;
  created_at?: string;
  disabled: boolean;
};

export type AccountsState = {
  users: Account[];
  roles: string[];
  permissions: Record<string, string[]>;
  you: string;
};

export const listAccounts = () => get<AccountsState>("/api/users");

export const changeAccount = (id: string, body: { role?: string; disabled?: boolean }) =>
  patch<{ user: Account }>(`/api/users/${encodeURIComponent(id)}`, body);

export const listApprovals = () =>
  get<{ pending: Approval[]; recent: Approval[] }>("/api/approvals");

export const decideApproval = (id: string, decision: "allow" | "deny", note = "") =>
  post<{ approval: Approval }>(`/api/approvals/${encodeURIComponent(id)}`, { decision, note });

export const modelsState = () => get<ModelsState>("/api/models");

export const saveKey = (provider: string, key: string) =>
  post<Record<string, unknown>>("/api/models/key", { provider, key });

export const refreshModels = (provider: string) =>
  post<Record<string, unknown>>("/api/models/refresh", { provider });

export const saveChains = (chains: Record<string, string[]>) =>
  post<{ chains: Record<string, string[]> }>("/api/models/chain", { chains });

/* ---- the chat stream ---- */

export type ChatEvent = { event: string; data: Record<string, unknown> };

export async function* streamChat(
  message: string,
  signal: AbortSignal,
): AsyncGenerator<ChatEvent> {
  const response = await fetch(BASE + "/api/chat", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ message }),
    signal,
  });
  if (!response.ok || !response.body) {
    throw new ApiError(response.status, `chat failed (${response.status})`);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let split: number;
    while ((split = buffer.indexOf("\n\n")) >= 0) {
      const raw = buffer.slice(0, split);
      buffer = buffer.slice(split + 2);
      const parsed = parseEvent(raw);
      if (parsed) yield parsed;
    }
  }
  const tail = parseEvent(buffer);
  if (tail) yield tail;
}

function parseEvent(raw: string): ChatEvent | null {
  const lines = raw.split("\n");
  let event = "message";
  const dataLines: string[] = [];
  for (const line of lines) {
    if (line.startsWith("event:")) event = line.slice(6).trim();
    else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
  }
  if (!dataLines.length) return null;
  try {
    return { event, data: JSON.parse(dataLines.join("\n")) as Record<string, unknown> };
  } catch {
    return { event, data: {} };
  }
}

/* ---- conversations ---- */

export type ChatMessage = {
  id: string;
  role: string;
  content: string;
  model: string;
  ts: string;
};
export type ChatThread = {
  id: string;
  title: string;
  model: string;
  created_at: string;
  updated_at: string;
  messages?: ChatMessage[];
  messages_count?: number;
};

export const chatThreads = () => get<{ threads: ChatThread[] }>("/api/chat/threads");
export const chatThread = (id: string) =>
  get<ChatThread>(`/api/chat/threads/${encodeURIComponent(id)}`);
export const createChatThread = (title = "") =>
  post<ChatThread>("/api/chat/threads", { title });
export const deleteChatThread = (id: string) =>
  del<{ deleted: string }>(`/api/chat/threads/${encodeURIComponent(id)}`);

/* ---- the terminal and the shell: one stream shape for both ---- */

export type StreamEvent = { event: string; data: Record<string, unknown> };

export async function* stream(path: string, body: unknown, signal?: AbortSignal) {
  const response = await fetch(BASE + path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!response.ok || !response.body) {
    let message = `request failed (${response.status})`;
    try {
      const payload = (await response.json()) as { error?: string };
      if (payload.error) message = payload.error;
    } catch {
      /* the status is the message when there is no body */
    }
    throw new ApiError(response.status, message);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let split: number;
    while ((split = buffer.indexOf("\n\n")) >= 0) {
      const raw = buffer.slice(0, split);
      buffer = buffer.slice(split + 2);
      const parsed = parseEvent(raw);
      if (parsed) yield parsed;
    }
  }
  const tail = parseEvent(buffer);
  if (tail) yield tail;
}

export type TerminalCommand = { name: string; help: string };
export type TerminalRun = {
  id: string;
  command: string;
  exit_code: number;
  started_at: string;
  ended_at: string;
};

export const terminalCommands = () =>
  get<{ commands: TerminalCommand[] }>("/api/terminal/commands");
export const terminalHistory = () => get<{ runs: TerminalRun[] }>("/api/terminal/history");

export type ShellState = {
  enabled: boolean;
  bind_host: string;
  loopback: boolean;
  switch: string;
  privileges: string;
  owner: boolean;
  password_session: boolean;
  session: { id: string; cwd: string; created_at: string };
};
export type ShellCommand = {
  id: string;
  command: string;
  cwd: string;
  exit_code: number;
  started_at: string;
  ended_at: string;
};

export const shellState = () => get<ShellState>("/api/shell");
export const shellHistory = () => get<{ commands: ShellCommand[] }>("/api/shell/history");

/* ---- the scope registry ------------------------------------------------ */

export type ScopeTarget = {
  kind: string;
  pattern: string;
  ports: number[];
  methods: string[];
};

export type ScopeDocument = {
  id: string;
  name: string;
  kind: string;
  targets: ScopeTarget[];
  status?: string;
  signed_by?: string | null;
  signed_at?: string | null;
  expires_at?: string | null;
  max_requests_per_second?: number | null;
  max_requests_per_minute?: number | null;
  max_requests_total?: number | null;
  notes?: string;
  project_id?: string | null;
  authorization?: string;
  excluded_assets?: string[];
  restricted_methods?: string[];
  time_restrictions?: {
    days?: string[];
    start?: string;
    end?: string;
    timezone?: string;
  } | null;
  data_handling_rules?: string[];
  approval_required?: boolean;
  required_headers?: Record<string, string>;
};

export type ScopeRow = {
  id: string;
  name: string;
  kind: string;
  content_hash: string;
  hash_matches: boolean;
  signed_by: string | null;
  signed_at: string | null;
  recorded_by: string;
  expires_at: string;
  created_at: string;
  document: ScopeDocument;
  live: "active" | "expired" | "unreadable";
  why?: string;
};

export type ScopesState = { scopes: ScopeRow[]; count: number };

export const scopesState = () => get<ScopesState>("/api/scopes");
export const saveScope = (document: Partial<ScopeDocument>) =>
  post<{ scope: ScopeRow }>("/api/scopes", { document });

/* ---- the knowledge base ------------------------------------------------
   CVEs and CWEs mirrored from NVD into the local store by scripts/kb_refresh.py.
   The status answers "what is mirrored so far", the search answers "what can the
   engine cite", and the two detail reads answer "what exactly does this record say". */

export type KbStatus = {
  path: string;
  cwe_count: number;
  cve_count: number;
  by_severity: Record<string, number>;
  nvd_total: number;
  fetched_pages: number;
  last_page_at: string | null;
  last_window: string | null;
  complete: boolean;
  kev_count?: number;
  kev_date_released?: string;
};

export type KbCve = {
  id: string;
  published: string;
  description: string;
  cvss_score: number | null;
  severity: string;
  cwe_ids: string[];
  known_exploited?: boolean;
};

export type KbCveDetail = KbCve & {
  modified: string | null;
  cvss_vector: string | null;
  references: string[];
  kev?: {
    cve_id: string;
    title: string;
    date_added: string;
    due_date: string;
    required_action: string;
    known_ransomware: string;
  };
};

export type KbCwe = {
  id: string;
  name: string;
  description: string;
  category: string | null;
  status: string | null;
  cve_count: number;
};

export const kbStatus = () => get<KbStatus>("/api/kb/status");

export const kbSearch = (params: { q?: string; severity?: string; cwe?: string; limit?: number }) => {
  const query = new URLSearchParams();
  if (params.q && params.q.trim()) query.set("q", params.q.trim());
  if (params.severity) query.set("severity", params.severity);
  if (params.cwe && params.cwe.trim()) query.set("cwe", params.cwe.trim());
  if (params.limit) query.set("limit", String(params.limit));
  const suffix = query.toString();
  return get<KbCve[]>(`/api/kb/cve/search${suffix ? `?${suffix}` : ""}`);
};

export const kbCve = (id: string) =>
  get<KbCveDetail>(`/api/kb/cve/${encodeURIComponent(id)}`);

export const kbCwe = (id: string) =>
  get<KbCwe>(`/api/kb/cwe/${encodeURIComponent(id)}`);

/* ---- CISA's known-exploited catalog ------------------------------------
   What CISA publishes about exploitation in the wild, as this store holds it,
   with the feed's own date. An unloaded catalog is a 404 with the reason. */

export type KevEntry = {
  cve_id: string;
  title: string;
  date_added: string;
  due_date: string;
  known_ransomware: string;
};

export type KevList = {
  entries: KevEntry[];
  total: number;
  date_released: string;
  fetched_at: string;
  note: string;
};

export const kbKev = (params: { limit?: number; ransomware?: boolean } = {}) => {
  const query = new URLSearchParams();
  if (params.limit) query.set("limit", String(params.limit));
  if (params.ransomware) query.set("ransomware", "true");
  const suffix = query.toString();
  return get<KevList>(`/api/kb/kev${suffix ? `?${suffix}` : ""}`);
};

/* ---- skills ------------------------------------------------------------
   The runnable skills directory: what is installed, what each skill needs, and
   what the linter says about it before anything runs. */

export type Skill = {
  id: string;
  name: string;
  description: string;
  tools: (string | Record<string, unknown>)[];
  inputs: (string | Record<string, unknown>)[];
  status: string;
  lint: (string | Record<string, unknown>)[];
};

export const listSkills = () => get<{ skills: Skill[] }>("/api/skills");

/* ---- agents ------------------------------------------------------------
   The agent registry: who can run, on what tools, under what limits. A registry
   that cannot explain itself publishes its problems alongside the agents. */

export type Agent = {
  id: string;
  name: string;
  role: string;
  description: string;
  tools: (string | Record<string, unknown>)[];
  status: string;
  limits: string | (string | Record<string, unknown>)[];
};

export const listAgents = () => get<{ agents: Agent[]; problems?: (string | Record<string, unknown>)[] }>(
  "/api/agents",
);

/* ---- the run's surface --------------------------------------------------
   The run's own record as a graph: hosts, paths, facts, findings, and the
   exchanges that connect them. Only what the run recorded is in it. */

export type SurfaceNode = {
  id: string;
  kind: string;
  label: string;
  host?: string;
  severity?: string;
};

export type SurfaceEdge = {
  source: string;
  target: string;
  kind: string;
  method?: string;
  status?: number;
  url?: string;
  exchange_id?: string;
  refused?: boolean;
  statement?: string;
  fact_id?: string;
  finding_id?: string;
};

export type SurfaceGraph = {
  run_id: string;
  node_count: number;
  edge_count: number;
  nodes: SurfaceNode[];
  edges: SurfaceEdge[];
  store?: string;
};

export const runSurface = (id: string) =>
  get<SurfaceGraph>(`/api/runs/${encodeURIComponent(id)}/surface`);

/* ---- run reports -------------------------------------------------------
   The report endpoint answers with a document, not JSON: markdown or html as
   text, pdf as bytes. Errors (404 unknown run, 409 refused export) carry their
   reason in `{"error": ...}` and that reason is shown to the reader verbatim. */

export type ReportFormat = "md" | "html" | "pdf";
export type ReportLang = "en" | "ar";

export const reportUrl = (runId: string, format: ReportFormat, lang: ReportLang) => {
  const query = new URLSearchParams({ format, lang });
  return `/api/runs/${encodeURIComponent(runId)}/report?${query.toString()}`;
};

export const runReportText = async (
  runId: string,
  format: "md" | "html",
  lang: ReportLang,
): Promise<string> => {
  const response = await fetch(BASE + reportUrl(runId, format, lang), {
    credentials: "same-origin",
  });
  const text = await response.text();
  if (!response.ok) {
    let message = `report failed (${response.status})`;
    try {
      const payload = JSON.parse(text) as { error?: string };
      if (payload && typeof payload.error === "string" && payload.error) message = payload.error;
    } catch {
      /* the body was not the error shape, so the status line is the message */
    }
    throw new ApiError(response.status, message);
  }
  return text;
};

/* ---- the methodology chain ----------------------------------------------
   One authorized domain in, a walk of ~800 chained steps out: each step
   continues from the one before it, and when a step needs an account the
   walk stops and names the need. The screen reads the same records the
   registry holds; nothing here invents a state the walk did not report. */

export type ChainStepRecord = {
  id: string;
  phase: number;
  family: string;
  title: string;
  status:
    | "pending"
    | "running"
    | "awaiting"
    | "done"
    | "skipped"
    | "failed"
    | "blocked_scope";
  why: string;
  summary: string;
  ts: string;
  findings: number;
  cost_cents: number;
};

export type ChainState = {
  run_id: string;
  target: string;
  status: "queued" | "running" | "awaiting_credentials" | "completed" | "failed" | "canceled";
  phase: string;
  cursor: number;
  plan_size: number;
  needs: string;
  waiting_step: string;
  stopped_because: string;
  error: string;
  done: number;
  skipped: number;
  failed: number;
  events?: Array<Record<string, unknown>>;
  steps?: ChainStepRecord[];
};

export type ChainCatalog = {
  source: string;
  phases: number;
  steps: number;
  by_phase: Record<string, string>;
  families: Record<string, number>;
  account_steps: number;
  flag_vocabulary: Record<string, string>;
};

export type ChainStartRequest = {
  target: string;
  scope_id: string;
  notes?: string;
  initial_flags?: Record<string, boolean>;
};

export const chainCatalog = () => get<ChainCatalog>("/api/chain/catalog");
export const startChain = (body: ChainStartRequest) =>
  post<{ run_id: string; status: string; target: string; plan_size: number }>(
    "/api/chain/start",
    body,
  );
export const chainStatus = (id: string) =>
  get<ChainState>(`/api/chain/${encodeURIComponent(id)}`);
export const chainCredentials = (
  id: string,
  credentials: Array<{ kind: string; username: string; password: string; notes: string }>,
) =>
  post<{ ok: boolean; was_waiting: boolean; accepted: number; note: string }>(
    `/api/chain/${encodeURIComponent(id)}/credentials`,
    { credentials },
  );
export const chainCancel = (id: string) =>
  post<{ ok: boolean; status: string }>(`/api/chain/${encodeURIComponent(id)}/cancel`, {});
export const chainStreamUrl = (id: string) =>
  `/api/chain/${encodeURIComponent(id)}/stream`;
