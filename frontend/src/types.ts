export type Label = "SAFE" | "SUSPICIOUS" | "MALICIOUS" | "UNKNOWN";
export interface IntelResult { source: string; status: "clean" | "listed" | "not_found" | "unavailable" | "error"; detail: string }
export interface Scan {
  id: number; url: string; host: string; scanned_at: string; label: Label; heuristic_score: number; confidence: number | null;
  ml: { available: boolean; score: number | null; model?: string; calibrated: boolean };
  intel: IntelResult[]; features: Record<string, number>; reasons: { text: string; source: string }[];
  actions: string[]; checks_unavailable: string[]; intel_checked: number;
}
export interface Health { status: string; model_loaded: boolean; model: { name?: string; split?: string; n_rows?: number; metrics?: Record<string, number>; note?: string }; sources: { name: string; configured: boolean; mode: string; needs: string }[] }
export interface Analytics { total: number; by_label: Record<string, number>; per_day: { day: string; label: string; n: number }[]; top_reasons: { reason: string; count: number }[] }
