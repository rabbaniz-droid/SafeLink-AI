import type { Analytics, Health, Scan } from "./types";
async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let r: Response;
  try { r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...init }); }
  catch { throw new Error("Cannot reach the SafeLink API. Start the backend with uvicorn on port 8000."); }
  if (!r.ok) { const b = await r.json().catch(() => ({})); throw new Error(typeof b.detail === "string" ? b.detail : `Request failed (${r.status}).`); }
  return r.json();
}
export const scanUrl = (url: string) => call<Scan>("/api/scan", { method: "POST", body: JSON.stringify({ url }) });
export const getHistory = (limit = 50) => call<Scan[]>(`/api/history?limit=${limit}`);
export const getScan = (id: string) => call<Scan>(`/api/history/${id}`);
export const getAnalytics = () => call<Analytics>("/api/analytics");
export const getHealth = () => call<Health>("/api/health");
