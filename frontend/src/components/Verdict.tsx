import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert } from "lucide-react";
import type { Label } from "../types";
export const VERDICT: Record<Label, { name: string; color: string; bg: string; icon: typeof CheckCircle2 }> = {
  SAFE: { name: "Safe", color: "text-safe", bg: "bg-safe/10 border-safe/40", icon: CheckCircle2 },
  SUSPICIOUS: { name: "Suspicious", color: "text-warn", bg: "bg-warn/10 border-warn/40", icon: AlertTriangle },
  MALICIOUS: { name: "Phishing / malicious", color: "text-bad", bg: "bg-bad/10 border-bad/40", icon: ShieldAlert },
  UNKNOWN: { name: "Unknown", color: "text-unk", bg: "bg-unk/10 border-unk/40", icon: HelpCircle },
};
export function Badge({ label }: { label: Label }) {
  const v = VERDICT[label]; const Icon = v.icon;
  return <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${v.bg} ${v.color}`}><Icon className="h-3.5 w-3.5" aria-hidden />{v.name}</span>;
}
