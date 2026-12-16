import { NavLink } from "react-router-dom";
import { BarChart3, Database, History, Info, ScanSearch, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
const nav = [
  { to: "/", label: "Scanner", icon: ScanSearch }, { to: "/intel", label: "Threat intelligence", icon: Database },
  { to: "/history", label: "History", icon: History }, { to: "/analytics", label: "Analytics", icon: BarChart3 }, { to: "/about", label: "About", icon: Info },
];
export default function Layout({ children }: { children: ReactNode }) {
  return (
    <div className="min-h-screen md:flex">
      <aside className="border-b border-navy-700 bg-navy-950 md:sticky md:top-0 md:h-screen md:w-60 md:shrink-0 md:border-b-0 md:border-r">
        <div className="flex items-center gap-2 px-5 py-4 md:py-6">
          <ShieldCheck className="h-6 w-6 text-teal" aria-hidden />
          <span className="font-display text-lg font-semibold text-white">SafeLink AI</span>
        </div>
        <nav className="flex gap-1 overflow-x-auto px-3 pb-3 md:flex-col md:pb-0" aria-label="Main">
          {nav.map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) =>
              `flex shrink-0 items-center gap-2 rounded-lg px-3 py-2 text-sm ${isActive ? "bg-navy-700 text-white" : "text-slate-400 hover:bg-navy-800 hover:text-white"}`}>
              <Icon className="h-4 w-4" aria-hidden />{label}
            </NavLink>
          ))}
        </nav>
      </aside>
      <main className="min-w-0 flex-1 px-4 py-8 md:px-10 md:py-10"><div className="mx-auto max-w-5xl">{children}</div></main>
    </div>
  );
}
