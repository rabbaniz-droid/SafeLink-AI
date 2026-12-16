import { useEffect, useState } from "react";
import { getHealth } from "../api";
import type { Health } from "../types";
export default function Intel() {
  const [h, setH] = useState<Health | null>(null); const [err, setErr] = useState("");
  useEffect(() => { getHealth().then(setH).catch((e) => setErr(e.message)); }, []);
  return (
    <div><h1 className="text-2xl font-semibold">Threat intelligence</h1>
      <p className="mt-2 max-w-2xl text-sm text-slate-400">Each source is optional. When one is not set up, scans still run on the local model and rules, and the result says which checks were skipped. Keys live in the backend <code className="font-mono text-slate-300">.env</code> file and never reach the browser.</p>
      {err && <p role="alert" className="mt-4 text-bad">{err}</p>}
      {h && <>
        <div className="mt-6 grid gap-4 md:grid-cols-2">{h.sources.map((s) => (
          <div key={s.name} className="card p-4"><div className="flex items-center justify-between"><h2 className="text-base font-semibold">{s.name}</h2>
            <span className={`rounded-full px-2 py-0.5 text-xs ${s.configured ? "bg-safe/15 text-safe" : "bg-unk/15 text-unk"}`}>{s.configured ? "Connected" : "Not configured"}</span></div>
            <p className="mt-2 text-sm text-slate-400">{s.mode}</p>{!s.configured && <p className="mt-1 font-mono text-xs text-slate-500">Needs {s.needs}</p>}</div>))}</div>
        <section className="card mt-6 p-4"><h2 className="text-base font-semibold">Local model</h2>
          {h.model_loaded ? <div className="mt-2 text-sm text-slate-300"><p>{h.model.name} trained on {h.model.n_rows?.toLocaleString()} URLs ({h.model.split}).</p>
            {h.model.metrics && <p className="mt-1 font-mono text-xs text-slate-400">recall {h.model.metrics.recall} · FPR {h.model.metrics.fpr} · ROC-AUC {h.model.metrics.roc_auc}</p>}
            <p className="mt-2 text-xs text-slate-500">{h.model.note}</p></div>
            : <p className="mt-2 text-sm text-warn">No trained model found. Run <code className="font-mono">python ml/prepare_dataset.py</code> then <code className="font-mono">python ml/train.py</code> in the backend folder.</p>}</section></>}
    </div>
  );
}
