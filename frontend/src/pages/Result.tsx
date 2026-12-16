import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { getScan } from "../api";
import type { Scan } from "../types";
import { VERDICT } from "../components/Verdict";
const statusText: Record<string, string> = { listed: "Listed as a threat", not_found: "No match", clean: "Clean", unavailable: "Not checked", error: "Check failed" };
const statusColor: Record<string, string> = { listed: "text-bad", not_found: "text-slate-300", clean: "text-safe", unavailable: "text-slate-500", error: "text-warn" };
export default function Result() {
  const { id } = useParams(); const [s, setS] = useState<Scan | null>(null); const [err, setErr] = useState("");
  useEffect(() => { getScan(id!).then(setS).catch((e) => setErr(e.message)); }, [id]);
  if (err) return <p role="alert" className="text-bad">{err}</p>; if (!s) return <p className="text-slate-400">Loading result…</p>;
  const v = VERDICT[s.label]; const Icon = v.icon;
  return (
    <div className="space-y-6">
      <Link to="/" className="inline-flex items-center gap-1 text-sm text-slate-400 hover:text-white"><ArrowLeft className="h-4 w-4" aria-hidden />Scan another link</Link>
      <section className={`rounded-xl border p-5 md:p-6 ${v.bg}`}>
        <div className={`flex items-center gap-3 ${v.color}`}><Icon className="h-8 w-8" aria-hidden /><h1 className={`text-2xl font-semibold ${v.color}`}>{v.name}</h1></div>
        <p className="mt-3 break-all font-mono text-sm text-slate-200">{s.url}</p>
        <p className="mt-2 text-xs text-slate-400">Scanned {new Date(s.scanned_at).toLocaleString()}. The page was not opened.</p>
        {s.confidence !== null && <p className="mt-2 text-sm text-slate-300">Calibrated model confidence: {Math.round(s.confidence * 100)}%. This is an estimate, not a guarantee.</p>}
        {s.label === "UNKNOWN" && <p className="mt-2 text-sm text-slate-300">There is not enough evidence either way. That is different from safe.</p>}
      </section>
      <div className="grid gap-6 md:grid-cols-2">
        <section className="card p-5"><h2 className="text-base font-semibold">Why this result</h2>
          <ul className="mt-3 space-y-2 text-sm">{s.reasons.map((r, i) => <li key={i}><span className="text-slate-200">{r.text}</span> <span className="text-xs text-slate-500">({r.source})</span></li>)}</ul></section>
        <section className="card p-5"><h2 className="text-base font-semibold">What to do</h2><ul className="mt-3 list-disc space-y-2 pl-5 text-sm">{s.actions.map((a, i) => <li key={i}>{a}</li>)}</ul></section>
      </div>
      <section className="card p-5"><h2 className="text-base font-semibold">Machine-learning prediction</h2>
        {s.ml.available ? <p className="mt-2 text-sm">{s.ml.model} scored this URL <b className="text-white">{Math.round((s.ml.score ?? 0) * 100)}%</b> likely to be malicious{s.ml.calibrated ? " (calibrated)" : ""}. A low score is not proof of safety.</p>
          : <p className="mt-2 text-sm text-warn">No trained model is loaded, so this result uses URL-pattern rules and threat feeds only. Run the training script to enable the model.</p>}</section>
      <section className="card p-5"><h2 className="text-base font-semibold">Threat intelligence</h2>
        <ul className="mt-3 divide-y divide-navy-700 text-sm">{s.intel.map((i) => <li key={i.source} className="flex flex-col gap-1 py-2 md:flex-row md:justify-between"><span className="font-medium text-white">{i.source}</span><span className="md:text-right"><span className={statusColor[i.status]}>{statusText[i.status]}</span><span className="block text-xs text-slate-500">{i.detail}</span></span></li>)}</ul>
        {s.checks_unavailable.length > 0 && <p className="mt-3 text-xs text-slate-400">Unavailable for this scan: {s.checks_unavailable.join(", ")}.</p>}</section>
      <section className="card p-5"><h2 className="text-base font-semibold">Extracted features</h2>
        <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-1 font-mono text-xs md:grid-cols-3">{Object.entries(s.features).map(([k, val]) => <div key={k} className="flex justify-between border-b border-navy-700/60 py-1"><dt className="text-slate-400">{k}</dt><dd className="text-white">{val}</dd></div>)}</dl></section>
    </div>
  );
}
