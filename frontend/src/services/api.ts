import type {
  AnalysisDetail,
  AnalysisSummary,
  DatasetManifest,
  EvaluationModelRow,
  HealthResponse,
  RegisteredModel,
  RuntimeSettings,
  SystemStatusResponse,
} from '../types/system';

export const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '/api/v1';

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  if (!response.ok) {
    let message = `API request failed (${response.status})`;
    try {
      const errBody = (await response.json()) as { message?: string; detail?: string };
      message = errBody.message ?? errBody.detail ?? message;
    } catch {
      // ignore json parse failure
    }
    throw new Error(message);
  }
  return (await response.json()) as T;
}

export function getHealth(): Promise<HealthResponse> {
  return fetchJson<HealthResponse>('/health');
}

export function getSystemStatus(): Promise<SystemStatusResponse> {
  return fetchJson<SystemStatusResponse>('/system/status');
}

export async function uploadBatchFile(file: File): Promise<AnalysisDetail> {
  const form = new FormData();
  form.append('file', file);
  return fetchJson<AnalysisDetail>('/analysis/upload', {
    method: 'POST',
    body: form,
  });
}

export function getAnalysisHistory(params?: {
  classification?: string;
  search?: string;
  limit?: number;
}): Promise<{ total: number; items: AnalysisSummary[] }> {
  const sp = new URLSearchParams();
  if (params?.classification && params.classification !== 'All') {
    sp.set('classification', params.classification);
  }
  if (params?.search) sp.set('search', params.search);
  if (params?.limit) sp.set('limit', String(params.limit));
  const qs = sp.toString();
  return fetchJson(`/analysis/history${qs ? `?${qs}` : ''}`);
}

export function getAnalysisDetail(id: string): Promise<AnalysisDetail> {
  return fetchJson<AnalysisDetail>(`/analysis/${encodeURIComponent(id)}`);
}

export function deleteAnalysis(id: string): Promise<{ status: string; id: string }> {
  return fetchJson(`/analysis/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function getExportUrl(id: string, format: 'markdown' | 'json'): string {
  return `${API_BASE}/analysis/${encodeURIComponent(id)}/export?format=${format}`;
}

export function getModels(): Promise<{
  schema_version: string;
  active_model_id: string | null;
  updated_at: string | null;
  models: RegisteredModel[];
}> {
  return fetchJson('/models');
}

export function activateModel(modelId: string): Promise<{ status: string; active_model_id: string }> {
  return fetchJson(`/models/${encodeURIComponent(modelId)}/activate`, {
    method: 'POST',
  });
}

export function getEvaluation(): Promise<{
  available: boolean;
  report: {
    evaluated_at: string;
    test_samples: number;
    models: EvaluationModelRow[];
  } | null;
  confusion_matrices: string[];
}> {
  return fetchJson('/evaluation');
}

export function getConfusionMatrixUrl(filename: string): string {
  return `${API_BASE}/evaluation/confusion-matrix/${encodeURIComponent(filename)}`;
}

export function getDatasetManifest(): Promise<{
  available: boolean;
  manifest: DatasetManifest | null;
}> {
  return fetchJson('/datasets');
}

export function getTrainingRuns(): Promise<{
  available: boolean;
  runs: Array<{
    run_id: string;
    completed_at: string;
    seed: number;
    models: Array<{
      model_id: string;
      model_name: string;
      cv_best_f1: number;
      test_metrics: {
        accuracy: number;
        precision: number;
        recall: number;
        f1_score: number;
        roc_auc: number;
        false_positive_rate: number;
        training_time_seconds: number;
      };
    }>;
  }>;
  logs: Array<{ filename: string; content: string }>;
}> {
  return fetchJson('/training/runs');
}

export function getRuntimeSettings(): Promise<RuntimeSettings> {
  return fetchJson<RuntimeSettings>('/settings');
}
