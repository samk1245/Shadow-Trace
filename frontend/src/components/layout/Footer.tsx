import { ShieldCheck } from "lucide-react";
import { memo } from "react";

interface FooterProps {
  workspaceName?: string;
  version?: string;
  onJumpOverview?: () => void;
}

export const Footer = memo(function Footer({ workspaceName, version = "0.1.0", onJumpOverview }: FooterProps) {
  return (
    <footer className="mt-12 border-t border-slate-800/75 px-4 py-6 sm:px-6 lg:px-8">
      <div className="mx-auto flex max-w-7xl flex-col gap-3 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5 font-[var(--font-display)] font-semibold text-slate-300">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            <span>ShadowTrace</span>
          </span>
          <span className="font-mono text-[11px] text-slate-600">v{version}</span>
          {workspaceName ? (
            <span className="font-mono text-[11px] text-slate-400">
              Tenant: {workspaceName}
            </span>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-4 font-mono text-[11px]">
          <span className="text-emerald-400/80">SSRF Guarded</span>
          <span className="text-cyan-400/80">Zero-Execution Sandbox</span>
          <span className="text-slate-400">Argon2id + RBAC</span>
          {onJumpOverview ? (
            <button
              type="button"
              onClick={onJumpOverview}
              className="text-slate-400 transition hover:text-emerald-300"
            >
              Command Hub
            </button>
          ) : null}
        </div>
      </div>
    </footer>
  );
});
