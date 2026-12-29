export type Classification = "SAFE" | "SUSPICIOUS" | "PHISHING";

export interface FeatureContribution {
  name: string;
  value: number;
  contribution: number | null;
  description: string;
  direction: "increases_risk" | "decreases_risk" | "neutral";
}

export interface ThreatIntelResult {
  provider: string;
  match_status: "match" | "clean" | "unavailable" | "error";
  detail: string;
  checked_at: string;
  metadata: Record<string, unknown>;
}

export interface DomainInfo {
  hostname: string;
  registered_domain: string;
  dns_status: "resolved" | "blocked" | "unavailable";
  resolved_ips: string[];
  dns_records: Record<string, string[]>;
  tls_status: "valid" | "expired" | "invalid" | "unavailable" | "skipped";
  tls_issuer: string | null;
  tls_not_after: string | null;
  tls_days_remaining: number | null;
  notes: string[];
}

export interface ScanResult {
  id: number;
  submitted_url: string;
  normalized_url: string;
  domain: string;
  classification: Classification;
  classification_label: string;
  risk_score: number;
  model_confidence: number;
  ml_probability: number;
  detection_method: string;
  model_version: string;
  status: string;
  explanation_summary: string;
  reasons: string[];
  recommendations: string[];
  features: FeatureContribution[];
  domain_info: DomainInfo;
  threat_intel: ThreatIntelResult[];
  disclaimer: string;
  created_at: string;
}

export interface ScanListItem {
  id: number;
  submitted_url: string;
  normalized_url: string;
  domain: string;
  classification: Classification;
  classification_label: string;
  risk_score: number;
  model_confidence: number;
  model_version: string;
  status: string;
  created_at: string;
}

export interface PaginatedScans {
  items: ScanListItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface DailyActivityPoint {
  date: string;
  total: number;
  safe: number;
  suspicious: number;
  phishing: number;
}

export interface TopIndicatorItem {
  feature_name: string;
  count: number;
  description: string;
}

export interface DashboardStats {
  total_scans: number;
  safe_count: number;
  suspicious_count: number;
  phishing_count: number;
  phishing_rate_percent: number;
  suspicious_rate_percent: number;
  safe_rate_percent: number;
  recent_scans: ScanListItem[];
  daily_activity: DailyActivityPoint[];
  top_indicators: TopIndicatorItem[];
  model_available: boolean;
  model_name: string | null;
  model_version: string | null;
  data_note: string;
}

export interface HealthResponse {
  status: string;
  app_name: string;
  environment: string;
  model_available: boolean;
  model_name: string | null;
  model_version: string | null;
  database_connected: boolean;
  configured_threat_intel_providers: string[];
}

export interface ModelMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number;
  pr_auc: number;
  false_positive_rate: number;
  false_negative_rate: number;
  selection_score: number;
  confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
}

export interface ModelInfo {
  available: boolean;
  model_name?: string;
  model_display_name?: string;
  model_version?: string;
  trained_at?: string;
  feature_count?: number;
  shap_available: boolean;
  xgboost_available: boolean;
  metrics: Partial<ModelMetrics>;
  dataset: {
    name?: string;
    source?: string;
    source_url?: string;
    license?: string;
    final_rows?: number;
    class_distribution?: { phishing_1: number; legitimate_0: number; phishing_ratio: number };
    split_strategy?: string;
    domain_overlap_count?: number;
    url_overlap_count?: number;
  };
  selection_criterion?: string;
  classification_thresholds: Record<string, number>;
}

export interface ModelPerformance {
  generated_at: string;
  model_version: string;
  selected_model: string;
  selection_criterion: string;
  models: Record<string, ModelMetrics>;
  feature_importances: Record<string, number>;
  dataset: ModelInfo["dataset"];
  available_plots: string[];
}
