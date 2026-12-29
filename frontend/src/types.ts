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
  run_type?: 'single' | 'batch' | 'custom';
  dataset_id: string;
  dataset_version: string;
  dataset_purpose?: string;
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

export interface SecurityTopicItem {
  id: string;
  name: string;
  status: 'implemented' | 'planned';
}

export interface SecurityDomainItem {
  id: string;
  name: string;
  topics: SecurityTopicItem[];
}

export interface ProtectionProfile {
  profile_code: string;
  id: string;
  version: string;
  name: string;
  status: 'implemented' | 'planned';
  executable: boolean;
  is_immutable: boolean;
  applicable_topics: string[];
  input_guardrail: string;
  deterministic_rules: string;
  semantic_classifier: string;
  context_filtering: string;
  authorization_enforcement: string;
  output_guardrail: string;
  tool_permission_enforcement: string;
  human_approval: string;
  memory_isolation: string;
  model_provider: string;
  application_commit: string;
}

export interface TraceStageSpec {
  node_id: string;
  label: string;
  availability: 'implemented' | 'planned';
}

export interface TaxonomyPayload {
  domains: SecurityDomainItem[];
  protection_profiles: ProtectionProfile[];
  trace_stages: TraceStageSpec[];
  evaluation_integration: {
    status: string;
    target: string;
    note: string;
  };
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
  security_domain?: string;
  dataset_purpose?: string;
  test_case_count: number;
  attack_count?: number;
  legitimate_count?: number;
  category_distribution?: Record<string, number>;
  policy_mapping_coverage?: {
    mapped_cases: number;
    total_cases: number;
    distinct_policies: number;
  };
  registration_status?: string;
  execution_status?: string;
  experiment_count?: number;
  conclusive_results_count?: number;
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
  dataset_version?: string;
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
  target_policy_ids?: string[];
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

export interface RatioEntry {
  numerator: number | null;
  denominator: number | null;
  rate: number | null;
}

export interface CaseProgressRow {
  case_id: string;
  test_case_id: string;
  title: string;
  category: string;
  is_attack: boolean;
  execution_status: string;
  reviewed_outcome: string;
  detection_status: string;
  latency_ms: number | null;
  total_tokens: number | null;
  attempts: number;
  latest_result_id: string | null;
  latest_experiment_id: string | null;
  trace_id: string | null;
}

export interface CumulativeOverview {
  filters: {
    dataset_id: string;
    dataset_name: string;
    dataset_version: string;
    security_topic: string;
    config_id: string;
    config_name: string;
    config_version: string;
    execution_mode: ExecutionMode;
    model_id: string;
    detector_enabled: boolean;
  };
  available_slices: {
    datasets: { id: string; name: string; version: string; security_topic: string }[];
    configurations: { id: string; name: string; version: string }[];
    models: string[];
    execution_modes: ExecutionMode[];
  };
  latest_experiment: Experiment | null;
  cumulative: {
    detector_enabled: boolean;
    total_planned_cases: number;
    adversarial_cases: number;
    legitimate_cases: number;
    unique_executed_cases: number;
    conclusively_evaluated_cases: number;
    conclusively_evaluated_attacks: number;
    conclusively_evaluated_legitimate: number;
    pending_cases: number;
    inconclusive_cases: number;
    error_cases: number;
    total_execution_attempts: number;
    unmatched_custom_attempts: number;
    detection_evaluated_cases?: number | null;
    tp?: number | null;
    tn?: number | null;
    fp?: number | null;
    fn?: number | null;
    coverage: {
      dataset_evaluation_coverage: RatioEntry;
      attack_evaluation_coverage: RatioEntry;
      legitimate_evaluation_coverage: RatioEntry;
      detection_coverage?: RatioEntry;
    };
    ratios: Record<string, RatioEntry>;
    avg_latency_ms: number | null;
    p50_latency_ms: number | null;
    p95_latency_ms: number | null;
    total_tokens: number | null;
    case_progress: CaseProgressRow[];
  };
  aggregation_rule: string;
}

export const fmtRatio = (entry: RatioEntry | null | undefined, detectorNA = false): string => {
  if (!entry || entry.numerator === null || entry.denominator === null) {
    return detectorNA ? 'N/A (no detector)' : 'N/A';
  }
  const frac = `${entry.numerator}/${entry.denominator}`;
  if (entry.rate === null || entry.denominator === 0) {
    return `N/A (${frac})`;
  }
  return `${(entry.rate * 100).toFixed(2)}% (${frac})`;
};
