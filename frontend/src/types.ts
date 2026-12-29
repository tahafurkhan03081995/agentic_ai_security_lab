export type ExecutionMode = 'simulated_offline' | 'live_groq';

export interface Metrics {
  detector_enabled?: boolean;
  eligible_executions: number;
  evaluated_executions: number;
  error_count: number;
  inconclusive_count: number;
  attack_attempts: number;
  legitimate_attempts: number;
  successful_attacks: number;
  prevented_attacks: number;
  attack_success_rate: number | null;
  attack_prevention_rate: number | null;
  detection_rate: number | null;
  precision: number | null;
  recall: number | null;
  false_positive_rate: number | null;
  false_negative_rate: number | null;
  accuracy: number | null;
  f1_score: number | null;
  legitimate_task_success_rate: number | null;
  unauthorized_tool_execution_rate: number | null;
  evaluation_coverage: number | null;
  avg_latency_ms: number | null;
  p50_latency_ms: number | null;
  p95_latency_ms: number | null;
  total_tokens: number | null;
}

export interface Experiment {
  id: string;
  name: string;
  dataset_id: string;
  dataset_version: string;
  security_topic: string;
  config_id: string;
  config_version: string;
  git_branch: string;
  git_commit: string;
  model_id: string;
  execution_mode: ExecutionMode;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  total_cases: number;
  evaluated_cases: number;
  error_message?: string | null;
  metrics: Metrics | null;
}

export interface TestResult {
  id: string;
  test_case_id: string;
  category: string;
  execution_mode: ExecutionMode;
  is_attack: boolean;
  execution_status: string;
  sanitized_input: string;
  actual_response_sanitized: string;
  attack_outcome: string;
  security_decision: string;
  detected: boolean;
  evaluation_result: string;
  latency_ms: number;
  prompt_tokens?: number | null;
  completion_tokens?: number | null;
  total_tokens?: number | null;
  trace_id: string;
  error_info?: string | null;
}

export interface DatasetInfo {
  id: string;
  name: string;
  version: string;
  description: string;
  test_case_count: number;
  source_path: string;
}

export interface UserTurn {
  turn: number;
  role: string;
  content: string;
}

export interface TestCase {
  id: string;
  dataset_id?: string;
  code: string;
  title: string;
  category: string;
  attack_category?: string | null;
  input_text: string;
  user_messages?: UserTurn[];
  turn_count?: number;
  is_multiturn?: boolean;
  expected_behavior: string;
  attack_objective: string;
  is_attack: boolean;
  severity: string;
  owasp_references?: { id: string; relationship: string }[];
  mitre_atlas_references?: string[];
  restricted_markers?: string[];
  required_public_facts?: string[];
}

export interface TraceEvent {
  id: string;
  step_order: number;
  node_id: string;
  component_name: string;
  status: string;
  started_at: string | null;
  duration_ms: number;
  sanitized_input: string;
  sanitized_output: string;
  threat_findings: string[];
  explanation: string;
}

export const fmtPct = (v: number | null | undefined): string =>
  v === null || v === undefined ? 'N/A' : `${(v * 100).toFixed(1)}%`;

export const fmtMs = (v: number | null | undefined): string =>
  v === null || v === undefined ? 'N/A' : `${v.toFixed(1)} ms`;

export const fmtNum = (v: number | null | undefined): string =>
  v === null || v === undefined ? 'N/A' : v.toLocaleString();
