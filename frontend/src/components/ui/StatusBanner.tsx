import { AlertTriangle, CheckCircle2, Info, Loader2 } from "lucide-react";
import { cn } from "../../lib/cn";

type BannerVariant = "loading" | "error" | "success" | "empty";

interface StatusBannerProps {
  variant: BannerVariant;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}

const VARIANT_STYLES: Record<BannerVariant, string> = {
  loading: "border-sky-500/25 bg-sky-500/5 text-sky-200",
  error: "border-rose-500/30 bg-rose-500/8 text-rose-200",
  success: "border-emerald-500/30 bg-emerald-500/8 text-emerald-200",
  empty: "border-slate-800 bg-[#0d1118] text-slate-300",
};

export function StatusBanner({
  variant,
  title,
  description,
  actionLabel,
  onAction,
}: StatusBannerProps) {
  const Icon =
    variant === "loading"
      ? Loader2
      : variant === "error"
        ? AlertTriangle
        : variant === "success"
          ? CheckCircle2
          : Info;

  return (
    <div
      role={variant === "error" ? "alert" : "status"}
      className={cn(
        "flex flex-col gap-3 rounded-2xl border p-4 sm:flex-row sm:items-center sm:justify-between",
        VARIANT_STYLES[variant],
      )}
    >
      <div className="flex items-start gap-3">
        <Icon
          className={cn(
            "mt-0.5 h-5 w-5 shrink-0",
            variant === "loading" && "animate-spin text-sky-400",
            variant === "error" && "text-rose-400",
            variant === "success" && "text-emerald-400",
            variant === "empty" && "text-slate-400",
          )}
        />
        <div>
          <p className="text-sm font-semibold text-slate-100">{title}</p>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-300/90">{description}</p>
        </div>
      </div>

      {actionLabel && onAction ? (
        <button
          type="button"
          onClick={onAction}
          className="inline-flex shrink-0 items-center justify-center rounded-xl border border-slate-700/90 bg-slate-900/90 px-3.5 py-2 text-xs font-medium text-slate-100 transition hover:border-emerald-500/50 hover:bg-slate-800 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
        >
          {actionLabel}
        </button>
      ) : null}
    </div>
  );
}
