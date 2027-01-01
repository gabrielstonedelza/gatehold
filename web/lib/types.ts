/** What the server's API sends. Times are ISO 8601. */

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];
export type Confidence = "high" | "medium" | "low";
export type Decision = "allow" | "alert" | "block";
export type Mode = "monitor" | "enforce";
export type Role = "viewer" | "analyst" | "admin";
export type ServerStatus = "approved" | "unapproved" | "blocked";
export type ToolState = "new" | "approved" | "changed";
export type ToolApprovalState = "pending" | "approved" | "rejected";
export type ToolApprovalMode = "off" | "monitor" | "enforce";
export type ProfileMode = "learning" | "monitor" | "enforce";
export type Effect = "allow" | "require_approval" | "deny";
export type RiskLevel = "low" | "medium" | "high" | "critical";
export type DetectionStatus = "open" | "false_positive" | "resolved";
export const CASE_STATUSES = [
  "new",
  "triage",
  "investigating",
  "contained",
  "resolved",
  "closed",
] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];

export type AuthState = { setup_needed: boolean; passkeys_possible: boolean };
export type Me = {
  id: string | null;
  email: string | null;
  role: Role;
  has_password: boolean;
  second_factor: boolean;
  totp: boolean;
  stepped_up_until: string | null;
  recovery_codes_left: number;
};
export type TokenScope = "read" | "write" | "admin";
export type ApiToken = { id: string; name: string; scopes: TokenScope[]; created_at: string; expires_at: string | null; last_used_at: string | null };
export type Enrollment = {
  id: string;
  agent_name: string;
  agent_id: string | null;
  created_by: string;
  created_at: string;
  expires_at: string | null;
  used_at: string | null;
  revoked_at: string | null;
};
export type EnrollmentList = { unenrolled_clients: "allow" | "tag" | "block"; tokens: Enrollment[] };
export type Passkey = { id: string; name: string; created_at: string; used_at: string | null };
export type User = {
  id: string;
  email: string;
  role: Role;
  active: boolean;
  created_at: string;
  invite_expires: string | null;
  locked_until?: string | null;
};
export type Invited = { user: User; invite_code: string };

export type Agent = {
  id: string;
  name: string;
  client_type: string;
  host: string;
  first_seen: string;
  last_seen: string;
  enrolled?: boolean | null;
};
/** As the list of agents gives them. */
export type AgentRow = Agent & {
  profile_mode: ProfileMode | null;
  owner_email: string | null;
  risk_level: RiskLevel | null;
  needs_owner: boolean;
  /** Calls that its profile denied in the last 24 hours. */
  denials_24h: number;
  /** Usage caps for this agent or for all agents, and whether it is over one now. */
  caps: number;
  over_cap: boolean;
  /** An engaged kill switch that stops this agent. */
  switch_id: string | null;
};
export type SwitchScope = "global" | "server" | "agent" | "session";
export type KillSwitch = {
  id: string;
  scope: SwitchScope;
  target_id: string | null;
  reason: string;
  engaged_by: string;
  engaged_at: string;
  released_by: string | null;
  released_at: string | null;
};
export type ApprovalState = "pending" | "approved" | "denied" | "expired";
export type ApprovalDecision = "approve_once" | "approve_session" | "approve_hour" | "deny" | "deny_and_kill";
export type OverrideScope = "once" | "session" | "always";
export type CodeDecision = "allowed" | "blocked" | "waiting" | "approved" | "overridden";
export type CapturePoint = "C1" | "C2" | "C3" | "C4";
export type CodeMode = "strict" | "balanced" | "monitor";
export type CodeChange = {
  id: string;
  reference: string;
  ts: string;
  repo_id: string;
  agent_id: string | null;
  session_id: string | null;
  capture_point: CapturePoint;
  branch: string | null;
  commit_sha: string | null;
  file_path: string;
  old_path: string | null;
  kind: string;
  lines_added: number;
  lines_removed: number;
  zones: string[];
  decision: CodeDecision;
  approval_request_id: string | null;
  finding_count: number;
  top_finding: { class_code: string; rule_id: string; severity: Severity; explanation: string } | null;
};
export type FindingSource = "rules" | "engine:semgrep" | "engine:osv" | "engine:gitleaks" | "ai_reviewer";
export type CodeFinding = {
  id: string;
  class_code: string;
  rule_id: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  line_start: number | null;
  line_end: number | null;
  explanation: string;
  fix_hint: string;
  cwe_ids: string[];
  source: FindingSource;
  ai_note: string | null;
  detection_id: string | null;
};
export type CodeReview = {
  ts: string;
  model: string;
  in_scope: boolean | null;
  confidence: "high" | "medium" | "low" | null;
  discarded: number;
  problem: string | null;
};
export type CodeChangeDetail = CodeChange & {
  diff_redacted: string;
  task_prompt: string | null;
  findings: CodeFinding[];
  overrides: { id: string; ts: string; scope: OverrideScope; reason: string; actor: string }[];
  review: CodeReview | null;
};
export type EngineState = { state: "ready" | "missing" | "failed" | "off"; version?: string | null; problem?: string | null; last_run?: string | null };
export type Repo = {
  id: string;
  name: string;
  host: string;
  remote_url: string | null;
  mode: CodeMode;
  engines_available: Record<string, EngineState>;
  created_at: string;
  last_seen: string;
  capture_points: Partial<Record<CapturePoint, string>>;
};
export type Suppression = { rule: string; path: string; reason: string; expires_at: string };
export type RepoConfig = { allow_domains: string[]; allow_packages: string[]; suppressions: Suppression[]; updated_at: string | null; updated_by: string | null };
export type CodeOverview = { since: string; changes: number; blocked: number; waiting: number; overridden: number; classes: Record<string, number> };
/** One run of ``gatehold scan`` over a whole project. */
export type ProjectCheck = { id: string; ts: string; repo_id: string; files: number; binary: number; unread_count: number; serious: number; other: number };
export type ProjectFinding = { path: string; line: number | null; rule_id: string; title: string; why: string; advice: string; severity: Severity; serious: boolean };
export type ProjectCheckDetail = ProjectCheck & { folders: string[]; unread: string[]; findings: ProjectFinding[] };
export type PackageSettings = { package_checks: boolean; private_packages: string[] };
export type ApprovalRequest = {
  id: string;
  ts: string;
  expires_at: string;
  agent_id: string;
  agent: string;
  session_id: string;
  /** Missing for a change to code. */
  server_id: string | null;
  server: string;
  code_change_id: string | null;
  tool_name: string;
  args_redacted: string;
  reason: string;
  risk_summary: string;
  rule_id: string | null;
  policy: string | null;
  /** Characters of the arguments that are not shown. */
  left_out: number;
  /** An approval for the session only covers these recipients, and none can be given for an hour. */
  bound: boolean;
  sends_to: string[];
  /** What the agent read before, which is why this waits. */
  earlier: { ts: number; server: string; tool: string; tags: string[]; event_id: string | null }[];
  state: ApprovalState;
  for_session: boolean;
  decided_by: string | null;
  decided_at: string | null;
  /** Other calls of the session, newest first. Only for one request at a time. */
  recent: { id: string; ts: string; tool: string | null; decision: Decision | null }[];
};
export type CapScope = "agent" | "session" | "global";
export type CapMetric = "calls" | "bytes_out" | "distinct_tools";
export type UsageCap = {
  id: string;
  scope: CapScope;
  agent_id: string | null;
  metric: CapMetric;
  window_s: number;
  limit: number;
  action: "alert" | "block";
  enabled: boolean;
  description: string;
  exceeded_until: string | null;
};
export type PinType = "version" | "package_hash" | "binary_hash" | "tls_fingerprint";
export type ServerPin = {
  id: string;
  server_id: string;
  server: string;
  target: string;
  pin_type: PinType;
  pin_value: string;
  allowed_source: { packages?: string[]; hosts?: string[] };
  enforced: boolean;
  created_at: string;
  confirmed_by: string | null;
  confirmed_at: string | null;
};
export type QuarantineSetting = "off" | "label" | "strip" | "block";
export type Access = {
  tool_approval_mode: ToolApprovalMode;
  quarantine_action: QuarantineSetting;
  quarantine_servers: Record<string, QuarantineSetting>;
};
export type QueuedTool = Tool & {
  server_name: string;
  approval_id: string | null;
  waiting_since: string;
  detection_ids: string[];
};
export type ArgRule = {
  matches?: string;
  one_of?: (string | number | boolean)[];
  path_prefix?: string[];
  domain?: string[];
  max_length?: number;
};
export type ProfileRule = {
  id?: string;
  effect: Effect;
  server: string;
  tools: string[];
  args?: Record<string, ArgRule>;
  data_scopes?: string[];
  destinations?: string[];
  approval_timeout_s?: number;
};
export type AgentProfile = {
  agent_id: string;
  mode: ProfileMode;
  version: number;
  updated_at: string;
  from_file: boolean;
  replayed: boolean;
  /** The template that its rules started from. */
  template_id?: string | null;
  rules: ProfileRule[];
};
export type ProfileReplay = {
  digest: string;
  calls: number;
  allowed: number;
  denied: number;
  approval: number;
  not_checked: number;
  truncated: boolean;
  samples: { event_id: string; ts: string; server: string; tool: string; arguments: string; effect: Effect; rule_id: string | null }[];
};
export type RegisterEntry = {
  agent_id: string;
  owner_user_id: string | null;
  owner_email: string | null;
  purpose: string;
  business_unit: string;
  risk_level: RiskLevel | null;
  data_categories: string[];
  review_due_at: string | null;
  last_reviewed_at: string | null;
  needs_owner: boolean;
  review_overdue: boolean;
};
export type Server = {
  id: string;
  name: string;
  transport: "stdio" | "http";
  command_or_url: string;
  status: ServerStatus;
  /** Where it passes on what it is given, if an administrator said so. */
  reach: Reach | null;
  /** The code host that it works with, such as github.com. */
  code_host: string | null;
  first_seen: string;
  last_seen: string;
};
export type Reach = "nowhere" | "own" | "outside";
export type Tool = {
  id: string;
  server_id: string;
  name: string;
  description: string;
  desc_hash: string;
  version: number;
  state: ToolState;
  approval: ToolApprovalState;
  first_seen: string;
  changed_at: string;
  last_seen: string;
};
export type ToolVersion = {
  version: number;
  desc_hash: string;
  description: string;
  input_schema: Record<string, unknown>;
  other: Record<string, unknown>;
  seen_at: string;
};
export type ServerDetail = Server & { revision: string; agents: Agent[]; tools: Tool[] };
export type ToolDetail = Tool & {
  approved_hash: string | null;
  agents: Agent[];
  versions: ToolVersion[];
};

export type McpEvent = {
  id: string;
  ts: string;
  session_id: string;
  agent_id: string;
  server_id: string;
  tool_name: string | null;
  direction: "request" | "response";
  method: string;
  bytes_in: number;
  bytes_out: number;
  latency_ms: number | null;
  policy_decision: Decision;
  sensitivity_tags: string[];
  profile_decision?: Effect | null;
  matched_rule_id?: string | null;
  approval_request_id?: string | null;
  quarantine_action?: string | null;
  cap_triggered?: string | null;
};
export type FullEvent = McpEvent & { args_redacted: string | null; result_redacted: string | null };
export type Call = McpEvent & {
  answer: Pick<McpEvent, "ts" | "latency_ms" | "bytes_in" | "sensitivity_tags"> | null;
  /** Set here, not by the server: it arrived while the page was open. */
  arrived?: boolean;
};
export type EventDetail = { event: FullEvent; answer: FullEvent | null; detections: Detection[] };

/** Whether what happens can be saved: `low` if there is soon no room left. */
export type Health = { status: "ok" | "error"; version: string; components: { storage?: "ok" | "low" | "error" } };

/** One running copy of an agent, such as a window of Claude Code. */
export type AgentWindow = { id: string; agent_id: string; name: string; workspace: string | null; sessions: string[]; last_seen: string; open: boolean };

export type Detection = {
  id: string;
  ts: string;
  updated_at: string;
  occurrences: number;
  class_code: string;
  rule: string;
  severity: Severity;
  confidence: Confidence;
  title: string;
  status: DetectionStatus;
  agent_id: string | null;
  server_id: string | null;
  session_id: string | null;
  tool_name: string | null;
  case_id: string | null;
};
export type DetectionDetail = Detection & {
  class_name: string;
  explanation: string;
  excerpt: string;
  atlas_ids: string[];
  owasp_ids: string[];
  recommended_action: string;
  evidence_event_ids: string[];
  evidence: FullEvent[];
};

export type Person = { id: string; email: string };
export type Case = {
  id: string;
  title: string;
  severity: Severity;
  status: CaseStatus;
  assignee: Person | null;
  created_at: string;
  updated_at: string;
  detections: number;
};
export type Note = { id: string; author: string; body: string; created_at: string };
export type CaseDetail = Case & {
  summary: string;
  ai_summary: string | null;
  ai_summary_at: string | null;
  ai_summary_model: string | null;
  detection_list: Detection[];
  notes: Note[];
};
export type Moment = {
  ts: string;
  kind: "opened" | "detection" | "event" | "note" | "change";
  actor: string | null;
  data: Record<string, unknown>;
};

export type Policy = {
  name: string;
  enabled: boolean;
  mode: Mode;
  scope: Record<string, unknown>;
  conditions: Record<string, unknown>;
  action: Decision | "require_approval";
  message: string;
};
export type PolicyView = { policy: Policy; from_file: boolean; tested: boolean };
export type AgentCoverage = { name: string; host: string; covered: boolean; says: string };
export type PolicyList = {
  mode: Mode;
  problem?: string;
  policies: PolicyView[];
  outdated?: string[] | null;
  /** Where policies apply that look at what was read before. Missing if there are none. */
  coverage?: { everywhere: boolean; agents: AgentCoverage[]; strange_tools: string[] } | null;
  unclear_remotes?: string[] | null;
};
export type Trial = { since: string | null; ready: boolean; asked: number; asked_per_day: number };
export type PrivateRepository = { address: string; until: string };
export type LostNotes = { id: string; agent: string | null; changed_at: string; reads: number };
export type TestSample = {
  event_id: string;
  ts: string;
  agent: string;
  server: string;
  tool: string;
  arguments: string;
  policy: string;
  /** What the agent had read before, if the policy looks at that. */
  earlier: { ts: number; server: string; tool: string; tags: string[]; event_id: string | null }[];
};
export type TestResult = {
  calls: number;
  blocked: number;
  alerted: number;
  held: number;
  not_checked: number;
  truncated: boolean;
  policies: { policy: string; decided: number }[];
  samples: TestSample[];
  held_samples: TestSample[];
  held_per_day: number;
  /** Used after a sensitive read, on servers of which nobody has said where they reach. */
  unclear: { server: string; tool: string; calls: number }[];
};

export type Overview = {
  since: string;
  mode: Mode;
  /** Whether policies in force that look at what was read before see every connected agent. */
  policies_everywhere: boolean | null;
  open_detections: Record<Severity, number>;
  active_agents: number;
  calls: number;
  blocked: number;
  /** The last 24 hours, oldest first. */
  hours: { calls: number; blocked: number }[];
  days: { day: string; severities: Record<Severity, number> }[];
  attention: Detection[];
  agents: { id: string; name: string; calls: number; blocked: number }[];
  changes: {
    kind: "tool_changed" | "server_unapproved";
    id: string;
    name: string;
    server: string;
    ts: string;
  }[];
  agents_without_owner: number;
  tools_awaiting_approval: number;
  pending_approvals: number;
  kill_switches: number;
  blocked_code: number | null;
};
export type Found = {
  kind: "agent" | "server" | "tool" | "detection" | "case";
  id: string;
  title: string;
  about: string;
};
export type ServerSettings = {
  version: string;
  retention_days: number;
  policies_path: string | null;
  policy_on_failure: string;
  console_url: string;
  remote_servers: string[];
  session_idle_minutes: number;
  session_longest_hours: number;
  step_up_minutes: number;
  unenrolled_clients: "allow" | "tag" | "block";
};
export type AuditEntry = {
  id: number;
  ts: string;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
  hash: string;
};
export type Verification = {
  ok: boolean;
  entries: number;
  broken_at: number | null;
  last_hash: string;
};

export type Subject = "detections" | "cases" | "messages" | "register" | "approvals";
export type ExporterType = "webhook" | "hec" | "cef" | "jsonl";
export type Exporter = {
  id: string;
  name: string;
  type: ExporterType;
  enabled: boolean;
  subjects: Subject[];
  min_severity: Severity;
  include_excerpts: boolean;
  target: string | null;
  config: Record<string, string | number | boolean | null>;
  credentials: string[];
  sent_at: string | null;
  waiting: number;
  lost: number;
  problem: string | null;
  failing_since: string | null;
};

export type AnalystProvider = "anthropic" | "openai";
export type AnalystState = {
  configured: boolean;
  enabled: boolean;
  provider: AnalystProvider | null;
  model: string | null;
  include_content: boolean;
  address: string | null;
  /** The server keeps everything on its computer, and the provider is not on it. */
  locked: boolean;
};
export type PrivacyWay = {
  kind: "exporter" | "analyst" | "reviewer" | "server" | "packages";
  name: string;
  host: string | null;
  here: boolean;
  state: "on" | "off" | "locked";
};
export type PrivacyState = {
  local_only: boolean;
  retention_days: number;
  data_dir: string;
  kept: {
    message_bytes: number;
    oldest_messages: string | null;
    database_bytes: number;
    agents: number;
    detections: number;
    cases: number;
    people: number;
    audit_entries: number;
  };
  ways: PrivacyWay[];
};
export type ReviewerState = { enabled: boolean; ready: boolean; today: number; most_a_day: number };
export type AnalystTask = "summarize_case" | "explain_detection" | "ask" | "suggest_profile";
export type AnalystPreview = { id: string; url: string; body: Record<string, unknown> };
export type AnalystResult = {
  query: Record<string, string | boolean | string[]> & { about: "calls" | "detections" };
  total: number;
  rows: { id: string; ts: string; title: string; agent: string; server: string; label: string }[];
  groups: { name: string; count: number }[];
  notes: string[];
};
export type AnalystReply = {
  task: AnalystTask;
  model: string;
  /** Only claims that cite evidence, each followed by [detection:<id>] or [event:<id>]. */
  text: string | null;
  citations: { kind: "detection" | "event"; id: string }[];
  dropped: number;
  result: AnalystResult | null;
  /** For a profile: the rules drafted, each with why. Nothing is applied. */
  draft: { rule: ProfileRule; rationale: string }[] | null;
  /** For a profile: what learning mode suggests without AI. */
  suggestion: ProfileRule[] | null;
  label: string;
};

/** Temporary access (addendum 01, A8). */
export type Grant = {
  id: string;
  agent_id: string;
  rule: ProfileRule;
  starts_at: string;
  expires_at: string;
  reason: string;
  approved_by: string;
  approval_request_id: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  active: boolean;
};

/** Attack simulation (addendum 01, A12). */
export type Scenario = { id: string; name: string; classes: string[]; atlas: string[] };
export type ScenarioResult = {
  id: string;
  name: string;
  classes: string[];
  atlas: string[];
  detected: boolean;
  found: string[];
  blocked: boolean;
  held: boolean;
  stopped_by: { server: string; tool: string; policy: string | null; rule: string | null; message: string } | null;
  gap: string | null;
};
export type SimulationResults = {
  agent: string | null;
  total: number;
  blocked: number;
  detected: number;
  coverage: number;
  detection: number;
  atlas: Record<string, { scenarios: number; detected: number; blocked: number }>;
  /** Not in lists of runs. */
  scenarios?: ScenarioResult[];
};
export type SimulationRun = {
  id: string;
  ts: string;
  scenario_ids: string[];
  agent: string | null;
  triggered_by: string;
  results: SimulationResults;
};

/** Compliance evidence reports (addendum 01, A13). */
export type ReportType = "nist_ai_rmf" | "iso_42001" | "owasp_llm" | "atlas_coverage" | "agent_register" | "activity";
/** When Gatehold files a report on what agents did by itself. */
export type DailyReport = { enabled: boolean; time: string; time_zone: string; next_at: string | null };
export type ComplianceReport = {
  id: string;
  type: ReportType;
  title: string;
  period: string;
  generated_at: string;
  generated_by: string;
  /** A daily report that you have not opened yet, nor a newer one. */
  unread: boolean;
  markdown?: string;
};

/** Profile templates (addendum 01, A14). */
export type ProfileTemplate = {
  id: string;
  name: string;
  description: string;
  clients: string[];
  risk: string[];
  rules: ProfileRule[];
  caps: { metric: CapMetric; window_s: number; limit: number }[];
  approvals: number;
};
