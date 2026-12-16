import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getHistory } from "../api";
import type { Label, Scan } from "../types";
import { Badge, VERDICT } from "../components/Verdict";
export default function History() {
  const [rows, setRows] = useState<Scan[] | null>(null); const [f, setF] = useState<Label | "ALL">("ALL"); const [err, setErr] = useState("");
  useEffect(() => { getHistory(200).then(setRows).catch((e) => setErr(e.message)); }, []);
  const shown = (rows ?? []).filter((r) => f === "ALL" || r.label === f);
  return (
    <div><h1 className="text-2xl font-semibold">Scan history</h1>
      <div className="mt-4 flex flex-wrap gap-2" role="group" aria-label="Filter by result">
        {(["ALL", "SAFE", "SUSPICIOUS", "MALICIOUS", "UNKNOWN"] as const).map((l) => (
          <button key={l} onClick={() => setF(l)} aria-pressed={f === l} className={`rounded-full border px-3 py-1 text-xs ${f === l ? "border-teal bg-teal/10 text-teal" : "border-navy-600 text-slate-400 hover:text-white"}`}>{l === "ALL" ? "All" : VERDICT[l].name}</button>))}
      </div>
      {err && <p role="alert" className="mt-4 text-bad">{err}</p>}
      {rows && shown.length === 0 && <p className="mt-6 text-sm text-slate-500">No scans match. <Link to="/" className="text-teal hover:underline">Scan a link</Link>.</p>}
      {shown.length > 0 && <div className="card mt-4 overflow-x-auto"><table className="w-full text-left text-sm"><thead className="border-b border-navy-700 text-xs text-slate-400"><tr><th className="p-3 font-medium">URL</th><th className="p-3 font-medium">Result</th><th className="p-3 font-medium">Model</th><th className="p-3 font-medium">When</th></tr></thead>
        <tbody className="divide-y divide-navy-700">{shown.map((s) => <tr key={s.id} className="hover:bg-navy-700/30"><td className="max-w-[22rem] p-3"><Link to={`/scan/${s.id}`} className="block truncate font-mono text-xs hover:text-teal">{s.url}</Link></td><td className="p-3"><Badge label={s.label} /></td><td className="p-3 text-xs text-slate-400">{s.ml.score === null ? "n/a" : `${Math.round(s.ml.score * 100)}%`}</td><td className="whitespace-nowrap p-3 text-xs text-slate-400">{new Date(s.scanned_at).toLocaleString()}</td></tr>)}</tbody></table></div>}
    </div>
  );
}
