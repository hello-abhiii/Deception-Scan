import type {
  DashboardStats,
  HealthResponse,
  ModelInfo,
  ModelPerformance,
  PaginatedScans,
  ScanResult,
} from "@/types/api";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/$/, "") || "http://localhost:8000";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const res = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        ...(init?.headers ?? {}),
      },
      signal: controller.signal,
      cache: "no-store",
    });

    if (!res.ok) {
      let detail = `Request failed (${res.status})`;
      try {
        const body = (await res.json()) as { detail?: string };
        if (body?.detail) detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      } catch {
        // ignore JSON parse failure
      }
      throw new ApiError(detail, res.status);
    }
    return (await res.json()) as T;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof Error && err.name === "AbortError") {
      throw new ApiError("Request timed out while contacting the Deception Scan backend.", 504);
    }
    throw new ApiError(
      `Cannot reach backend API at ${API_BASE_URL}. Ensure the FastAPI server is running.`,
      0
    );
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  health: () => requestJson<HealthResponse>("/api/health"),
  scanUrl: (url: string, includeNetworkChecks = true) =>
    requestJson<ScanResult>("/api/scan", {
      method: "POST",
      body: JSON.stringify({ url, include_network_checks: includeNetworkChecks }),
    }),
  getScans: (params: { page?: number; pageSize?: number; classification?: string; search?: string } = {}) => {
    const qs = new URLSearchParams();
    if (params.page) qs.set("page", String(params.page));
    if (params.pageSize) qs.set("page_size", String(params.pageSize));
    if (params.classification && params.classification !== "ALL") qs.set("classification", params.classification);
    if (params.search?.trim()) qs.set("search", params.search.trim());
    const q = qs.toString();
    return requestJson<PaginatedScans>(`/api/scans${q ? `?${q}` : ""}`);
  },
  getScanById: (id: number | string) => requestJson<ScanResult>(`/api/scans/${id}`),
  deleteScan: (id: number) => requestJson<{ deleted: boolean; count: number; message: string }>(`/api/scans/${id}`, { method: "DELETE" }),
  clearHistory: () => requestJson<{ deleted: boolean; count: number; message: string }>("/api/scans", { method: "DELETE" }),
  dashboardStats: () => requestJson<DashboardStats>("/api/dashboard/stats"),
  modelInfo: () => requestJson<ModelInfo>("/api/model/info"),
  modelPerformance: () => requestJson<ModelPerformance>("/api/model/performance"),
  plotUrl: (plotName: string) => `${API_BASE_URL}/api/model/plots/${plotName}`,
};
