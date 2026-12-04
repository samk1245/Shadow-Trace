import { ArrowLeft, Check, ShieldAlert } from "lucide-react";
import type { NavSectionDefinition } from "../../types/navigation";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";

interface ModuleBlueprintViewProps {
  section: NavSectionDefinition;
  onReturnOverview: () => void;
}

export function ModuleBlueprintView({
  section,
  onReturnOverview,
}: ModuleBlueprintViewProps) {
  return (
    <div className="space-y-6">
      <Card elevated>
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="blue">Scheduled for Phase {section.targetPhase}</Badge>
              <Badge tone="neutral">Architecture Verified</Badge>
            </div>
            <h2 className="font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
              {section.label}
            </h2>
            <p className="max-w-2xl text-sm leading-relaxed text-slate-400">
              {section.description}
            </p>
          </div>

          <button
            type="button"
            onClick={onReturnOverview}
            className="inline-flex shrink-0 items-center gap-2 rounded-xl border border-slate-800 bg-[#06070a] px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Overview</span>
          </button>
        </div>

        <div className="mt-5 rounded-xl border border-slate-800/80 bg-[#06070a] px-4 py-3">
          <span className="font-mono text-[11px] uppercase tracking-wider text-slate-500">
            Planned Endpoint Contract
          </span>
          <p className="mt-1 font-mono text-xs text-sky-300">{section.endpoint}</p>
        </div>
      </Card>

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
            Planned Capabilities
          </h3>
          <ul className="mt-3 space-y-2.5">
            {section.capabilities.map((capability) => (
              <li key={capability} className="flex items-start gap-2.5 text-xs text-slate-300">
                <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span>{capability}</span>
              </li>
            ))}
          </ul>
        </Card>

        <Card>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-sky-400" />
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Security Boundaries & Safeguards
            </h3>
          </div>
          <ul className="mt-3 space-y-2.5">
            {section.securitySafeguards.map((rule) => (
              <li key={rule} className="flex items-start gap-2.5 text-xs text-slate-300">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-sky-400" />
                <span>{rule}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}
