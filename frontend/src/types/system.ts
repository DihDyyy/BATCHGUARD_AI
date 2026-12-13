export type ComponentState = 'ready' | 'not_loaded' | 'unconfigured' | 'error';

export interface ComponentStatus {
  status: ComponentState;
  detail: string;
}

export interface SystemStatusResponse {
  app_name: string;
  version: string;
  backend: ComponentStatus;
  database: ComponentStatus;
  ml_model: ComponentStatus;
  ai_agent: ComponentStatus;
  analysis_counts: {
    total: number;
    Benign: number;
    Suspicious: number;
    Malicious: number;
    Unknown: number;
  };
  timestamp: string;
}

export interface HealthResponse {
  status: 'ok' | 'degraded';
  app_name: string;
  version: string;
  environment: string;
  timestamp: string;
}

export interface StaticFinding {
  rule_id: string;
  title: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  line_number: number;
  line_content: string;
  matched_text: string;
  explanation: string;
  weight: number;
}

export interface ContextualCorrelation {
  correlation_id: string;
  title: string;
  categories: string[];
  line_numbers: number[];
  score_delta: number;
  explanation: string;
}

export interface StaticAnalysisReport {
  engine_version: string;
  classification: string;
  risk_score: number;
  command_counts: Record<string, number>;
  behavior_categories: Record<string, number>;
  findings: StaticFinding[];
  correlations: ContextualCorrelation[];
  strings: {
    urls: string[];
    ips: string[];
    domains: string[];
    file_paths: string[];
    registry_keys: string[];
    base64_candidates: string[];
    decoded_base64_previews: string[];
    suspicious_keywords: string[];
    shannon_entropy: number;
  };
  obfuscation: {
    detected: boolean;
    obfuscation_score: number;
    techniques: string[];
    caret_escape_count: number;
    var_slicing_count: number;
    var_substitution_count: number;
    quote_splitting_count: number;
    long_line_count: number;
    symbol_ratio: number;
  };
  structure: Record<string, number | boolean>;
  summary: string;
}

export interface MLPrediction {
  available?: boolean;
  model_id?: string;
  model_name?: string;
  model_type?: string;
  version?: string;
  feature_schema_version?: string;
  predicted_label?: string;
  malicious_probability?: number | null;
  benign_probability?: number | null;
  inference_time_ms?: number;
  detail?: string;
}

export interface AgentTimelineStep {
  step: number;
  phase: 'reason' | 'act' | 'observe' | 'final';
  tool_name: string | null;
  action_summary: string;
  observation_summary: string;
  tool_output: Record<string, unknown> | null;
  duration_ms: number;
  status: string;
  timestamp: string;
}

export interface AgentTrace {
  status: string;
  execution_mode: string;
  llm_provider: string;
  final_classification: string;
  final_risk_score: number;
  explanation: string;
  tools_called: string[];
  timeline: AgentTimelineStep[];
  evidence: Array<{
    source: string;
    rule_id: string;
    category: string;
    severity: string;
    line_number: number;
    line_content: string;
    matched_text: string;
    explanation: string;
  }>;
  risk_assessment?: {
    reconciliation_note?: string;
    static_ml_agreement?: boolean | null;
  };
}

export interface AnalysisSummary {
  id: string;
  filename: string;
  file_size: number;
  sha256: string;
  encoding: string;
  status: string;
  classification: 'Benign' | 'Suspicious' | 'Malicious' | 'Unknown';
  risk_score: number | null;
  created_at: string | null;
  completed_at: string | null;
}

export interface AnalysisDetail extends AnalysisSummary {
  static_analysis: StaticAnalysisReport | null;
  ml_prediction: MLPrediction | null;
  agent_trace: AgentTrace | null;
  raw_content: string;
}

export interface ModelMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number;
  false_positive_rate: number;
  confusion_matrix?: { tn: number; fp: number; fn: number; tp: number };
  training_time_seconds: number;
  inference_time_ms_per_sample: number;
}

export interface RegisteredModel {
  model_id: string;
  model_name: string;
  model_type: string;
  version: string;
  feature_schema_version: string;
  sha256: string;
  relative_path: string;
  synced_at: string;
  cv_best_f1?: number;
  best_params?: Record<string, string>;
  validation_metrics?: ModelMetrics;
  test_metrics?: ModelMetrics;
  trained_at?: string;
  train_samples?: number;
  validation_samples?: number;
  test_samples?: number;
}

export interface EvaluationModelRow {
  model_id: string;
  model_name: string;
  model_type: string;
  version: string;
  feature_schema_version: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number;
  false_positive_rate: number;
  tn: number;
  fp: number;
  fn: number;
  tp: number;
  training_time_seconds: number;
  inference_time_ms_per_sample: number;
  confusion_matrix_png: string;
}

export interface DatasetManifest {
  dataset_name: string;
  version: string;
  created_at: string;
  random_seed: number;
  total_samples: number;
  duplicates_removed: number;
  label_distribution: Record<string, number>;
  origin_distribution: Record<string, number>;
  family_distribution: Record<string, number>;
  splits: Record<string, { total: number; Benign: number; Malicious: number }>;
  feature_schema: {
    schema_version: string;
    schema_sha256: string;
    dimension: number;
    groups: Record<string, string[]>;
  };
  transparency_note: string;
}

export interface RuntimeSettings {
  app_name: string;
  app_version: string;
  environment: string;
  security: {
    allowed_extensions: string[];
    max_upload_size_bytes: number;
    analysis_timeout_seconds: number;
    allowed_encodings: string[];
    never_execute_uploaded_files: boolean;
  };
  feature_schema: {
    schema_version: string;
    schema_sha256: string;
    dimension: number;
    groups: Record<string, string[]>;
  };
  ml_registry: {
    active_model_id: string | null;
    registered_models_count: number;
  };
  ai_agent: {
    framework: string;
    llm_provider: string;
    llm_model: string;
    llm_configured: boolean;
    execution_mode: string;
    max_iterations: number;
    api_key_stored_in_source: boolean;
  };
}
