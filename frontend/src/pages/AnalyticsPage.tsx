import { useEffect, useState } from "react";
import { Bar, BarChart, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { getAnalytics } from "../api";
import type { Analytics } from "../types";
import { VERDICT } from "../components/Verdict";
const COLORS: Record<string, string> = { SAFE: "#34D399", SUSPICIOUS: "#FBBF24", MALICIOUS: "#F87171", UNKNOWN: "#94A3B8" };
export default function AnalyticsPage() {
  const [a, setA] = useState<Analytics | null>(null); const [err, setErr] = useState("");
  useEffect(() => { getAnalytics().then(setA).catch((e) => setErr(e.message)); }, []);
  if (err) return <p role="alert" className="text-bad">{err}</p>; if (!a) return <p className="text-slate-400">Loading…</p>;
  if (a.total === 0) return <div><h1 className="text-2xl font-semibold">Analytics</h1><p className="mt-4 text-sm text-slate-500">No scans yet. Results will chart here after your first scan.</p></div>;
  const pie = Object.entries(a.by_label).map(([k, v]) => ({ name: VERDICT[k as keyof typeof VERDICT].name, key: k, value: v }));
  const days = [...new Set(a.per_day.map((d) => d.day))].sort().map((day) => ({ day: day.slice(5), ...Object.fromEntries(a.per_day.filter((d) => d.day === day).map((d) => [d.label, d.n])) }));
  const tip = { contentStyle: { background: "#0F2038", border: "1px solid #1C3354", borderRadius: 8, color: "#e2e8f0" } };
  return (
    <div><h1 className="text-2xl font-semibold">Analytics</h1><p className="mt-1 text-sm text-slate-400">{a.total} scans recorded on this server.</p>
      <div className="mt-6 grid gap-6 md:grid-cols-2">
        <section className="card p-4"><h2 className="mb-2 text-base font-semibold">Results by type</h2><div className="h-64"><ResponsiveContainer><PieChart><Pie data={pie} dataKey="value" nameKey="name" innerRadius={50} outerRadius={85} stroke="#0F2038">{pie.map((p) => <Cell key={p.key} fill={COLORS[p.key]} />)}</Pie><Tooltip {...tip} /><Legend /></PieChart></ResponsiveContainer></div></section>
        <section className="card p-4"><h2 className="mb-2 text-base font-semibold">Scans per day</h2><div className="h-64"><ResponsiveContainer><BarChart data={days}><XAxis dataKey="day" stroke="#64748b" fontSize={12} /><YAxis allowDecimals={false} stroke="#64748b" fontSize={12} /><Tooltip {...tip} /><Legend />
          {Object.keys(COLORS).map((k) => <Bar key={k} dataKey={k} name={VERDICT[k as keyof typeof VERDICT].name} stackId="a" fill={COLORS[k]} />)}</BarChart></ResponsiveContainer></div></section></div>
      <section className="card mt-6 p-4"><h2 className="text-base font-semibold">Most common warning signs</h2>
        {a.top_reasons.length === 0 ? <p className="mt-2 text-sm text-slate-500">No suspicious or malicious scans yet.</p> : <ul className="mt-3 space-y-2 text-sm">{a.top_reasons.map((r) => <li key={r.reason} className="flex justify-between gap-4"><span>{r.reason}</span><span className="font-mono text-slate-400">{r.count}</span></li>)}</ul>}</section>
    </div>
  );
}
