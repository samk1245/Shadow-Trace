import type { LucideIcon } from "lucide-react";
import { Inbox } from "lucide-react";
import { cn } from "../../lib/cn";

interface EmptyStateProps {
  icon?: LucideIcon;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  className?: string;
}

export function EmptyState({
  icon: Icon = Inbox,
  title,
  description,
  actionLabel,
  onAction,
  className,
}: EmptyStateProps) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center rounded-xl border border-dashed border-[var(--st-border-strong)] bg-[var(--st-surface-inset)] px-6 py-10 text-center",
        className,
      )}
    >
      <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[var(--st-border)] bg-[var(--st-surface)] text-[var(--st-text-muted)]">
        <Icon className="h-5 w-5" />
      </div>
      <h4 className="mt-3 font-[var(--font-display)] text-sm font-semibold text-[var(--st-text-primary)]">
        {title}
      </h4>
      <p className="mt-1 max-w-md text-xs leading-relaxed text-[var(--st-text-secondary)]">
        {description}
      </p>
      {actionLabel && onAction ? (
        <button
          type="button"
          onClick={onAction}
          className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/12 px-3.5 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20 active:scale-[0.98]"
        >
          {actionLabel}
        </button>
      ) : null}
    </div>
  );
}
