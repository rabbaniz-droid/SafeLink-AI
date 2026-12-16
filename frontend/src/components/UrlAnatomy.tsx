const MULTI = new Set(["co.uk", "org.uk", "com.au", "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "nic.in", "co.jp", "com.br", "com.cn", "co.za"]);
export function parseAnatomy(raw: string) {
  const t = raw.trim(); if (!t) return null;
  try {
    const u = new URL(t.includes("://") ? t : "https://" + t);
    const host = u.hostname; const isIp = /^[\d.]+$/.test(host) || host.includes(":");
    const labels = host.split("."); const tld = labels.length > 2 && MULTI.has(labels.slice(-2).join(".")) ? 2 : 1;
    const dom = isIp ? host : labels.slice(-(tld + 1)).join("."); const sub = isIp ? "" : labels.slice(0, -(tld + 1)).join(".");
    return { scheme: u.protocol + "//", user: u.username ? u.username + "@" : "", sub: sub ? sub + "." : "", dom, port: u.port ? ":" + u.port : "", rest: u.pathname.replace(/^\/$/, "") + u.search, isIp };
  } catch { return null; }
}
/** Live breakdown of the typed URL: the highlighted part is the domain the browser actually trusts. */
export default function UrlAnatomy({ value }: { value: string }) {
  const a = parseAnatomy(value);
  if (!a) return <p className="font-mono text-sm text-slate-500">Type or paste a link to see which part decides where it really goes.</p>;
  return (
    <div>
      <p className="break-all font-mono text-sm leading-7" aria-label="URL broken into parts">
        <span className="text-slate-500">{a.scheme}</span>
        {a.user && <span className="rounded bg-bad/20 px-0.5 text-bad">{a.user}</span>}
        <span className="text-slate-400">{a.sub}</span>
        <span className="rounded bg-teal/15 px-0.5 font-medium text-teal">{a.dom}</span>
        <span className="text-slate-500">{a.port}</span><span className="text-slate-400">{a.rest}</span>
      </p>
      <p className="mt-1 text-xs text-slate-500">
        {a.user ? "Everything before @ is ignored by the browser. " : ""}
        {a.isIp ? "This link uses a raw IP address instead of a name. " : "The teal part is the domain that owns this link. "}
        Words before it can imitate a brand but do not change the owner.
      </p>
    </div>
  );
}
