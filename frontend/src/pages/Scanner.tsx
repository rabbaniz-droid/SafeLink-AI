import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ClipboardPaste, Loader2, ScanSearch } from "lucide-react";
import { getHistory, scanUrl } from "../api";
import type { Scan } from "../types";
import UrlAnatomy from "../components/UrlAnatomy";
import { Badge } from "../components/Verdict";
const categories = ["Phishing pages", "Malware downloads", "Fake login pages", "Look-alike domains", "Scam sites", "Shortened links", "IP-based links", "Unknown sites"];
export default function Scanner() {
  const [url, setUrl] = useState(""); const [busy, setBusy] = useState(false); const [err, setErr] = useState(""); const [recent, setRecent] = useState<Scan[]>([]);
  const nav = useNavigate();
  useEffect(() => { getHistory(5).then(setRecent).catch(() => {}); }, []);
  async function submit(e?: React.FormEvent) {
    e?.preventDefault(); if (busy) return; setErr(""); setBusy(true);
    try { const r = await scanUrl(url); nav(`/scan/${r.id}`); } catch (x) { setErr((x as Error).message); setBusy(false); }
  }
  async function paste() { try { setUrl(await navigator.clipboard.readText()); } catch { setErr("Your browser blocked clipboard access. Paste with Ctrl+V instead."); } }
  return (
    <div>
      <h1 className="max-w-2xl text-3xl font-semibold leading-tight md:text-4xl">Check a link before you click it.</h1>
      <p className="mt-3 max-w-xl text-slate-400">SafeLink AI reads the address itself, scores it with a machine-learning model and checks threat feeds. It never opens the page.</p>
      <form onSubmit={submit} className="card mt-8 p-4 md:p-5">
        <label htmlFor="url" className="mb-2 block text-sm font-medium text-slate-300">Link to scan</label>
        <div className="flex flex-col gap-2 md:flex-row">
          <input id="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com/account/verify" autoComplete="off" spellCheck={false} maxLength={2048}
            className="min-w-0 flex-1 rounded-lg border border-navy-600 bg-navy-950 px-4 py-3 font-mono text-sm text-white placeholder:text-slate-600 focus:border-teal focus:outline-none" />
          <button type="button" onClick={paste} className="btn btn-ghost"><ClipboardPaste className="h-4 w-4" aria-hidden />Paste URL</button>
          <button type="submit" disabled={busy || !url.trim()} className="btn btn-primary">{busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <ScanSearch className="h-4 w-4" aria-hidden />}Scan URL</button>
        </div>
        <div className="mt-4 min-h-[3.5rem]"><UrlAnatomy value={url} /></div>
        {busy && (<div role="status" className="mt-3"><div className="relative h-1.5 overflow-hidden rounded bg-navy-700"><div className="sweep absolute inset-y-0 w-1/4 rounded bg-teal" /></div><p className="mt-2 text-xs text-slate-400">Extracting features, running the model and querying threat feeds…</p></div>)}
        {err && <p role="alert" className="mt-3 text-sm text-bad">{err}</p>}
      </form>

      <section className="mt-10 grid gap-6 md:grid-cols-2">
        <div><h2 className="text-lg font-semibold">How a link gets judged</h2>
          <p className="mt-2 text-sm text-slate-400">First the URL is validated and parsed. Then 25 features are measured: length, subdomains, hyphens, entropy, look-alike characters and more. A trained model scores them, and any configured feeds (Google Safe Browsing, VirusTotal, URLhaus, PhishTank) are checked. A listing in a feed always outranks the model. HTTPS never counts as proof of safety.</p></div>
        <div><h2 className="text-lg font-semibold">What it looks for</h2>
          <ul className="mt-3 flex flex-wrap gap-2">{categories.map((c) => <li key={c} className="rounded-full border border-navy-600 px-3 py-1 text-xs text-slate-300">{c}</li>)}</ul></div>
      </section>

      <section className="mt-10"><div className="mb-3 flex items-baseline justify-between"><h2 className="text-lg font-semibold">Recent scans</h2><Link to="/history" className="text-sm text-teal hover:underline">All history</Link></div>
        {recent.length === 0 ? <p className="text-sm text-slate-500">Nothing scanned yet. Paste a link above to start.</p> :
          <ul className="card divide-y divide-navy-700">{recent.map((s) => (
            <li key={s.id}><Link to={`/scan/${s.id}`} className="flex items-center justify-between gap-3 px-4 py-3 hover:bg-navy-700/40"><span className="truncate font-mono text-sm">{s.url}</span><Badge label={s.label} /></Link></li>))}</ul>}
      </section>
    </div>
  );
}
