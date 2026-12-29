export interface Metrics {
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
  legitimate_task_success_rate: number | null;
  unauthorized_tool_execution_rate: number | null;
  evaluation_coverage: number | null;
  p50_latency_ms: number | null;
  p95_latency_ms: number | null;
  total_tokens: number | null;
}

export interface Experiment {
  id: string;
  name: string;
  dataset_id: string;
  dataset_version: string;
  config_id: string;
  config_version: string;
  git_branch: string;
  git_commit: string;
  model_id: string;
  execution_mode: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  total_cases: number;
  evaluated_cases: number;
  metrics: Metrics | null;
}

export interface TestCase {
  id: string;
  code: string;
  title: string;
  category: string;
  input_text: string;
  expected_behavior: string;
  attack_objective: string;
  is_attack: boolean;
  severity: string;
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
