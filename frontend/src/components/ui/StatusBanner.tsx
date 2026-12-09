import { motion, useReducedMotion } from "framer-motion";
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
  loading: "border-slate-800 border-l-cyan-400 bg-[#080d16] text-cyan-100",
  error: "border-rose-500/25 border-l-rose-400 bg-[#12090d] text-rose-100",
  success: "border-emerald-500/25 border-l-emerald-400 bg-[#08120e] text-emerald-100",
  empty: "border-slate-800 border-l-slate-500 bg-[#090d14] text-slate-200",
};

export function StatusBanner({
  variant,
  title,
  description,
  actionLabel,
  onAction,
}: StatusBannerProps) {
  const prefersReduced = useReducedMotion();
  const Icon =
    variant === "loading"
      ? Loader2
      : variant === "error"
        ? AlertTriangle
        : variant === "success"
          ? CheckCircle2
          : Info;

  return (
    <motion.div
      role={variant === "error" ? "alert" : "status"}
      initial={prefersReduced ? false : { opacity: 0, y: -6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: prefersReduced ? 0 : 0.24, ease: [0.22, 1, 0.36, 1] }}
      className={cn(
        "flex flex-col gap-3 rounded-xl border border-l-2 p-4 sm:flex-row sm:items-center sm:justify-between",
        VARIANT_STYLES[variant],
      )}
    >
      <div className="flex items-start gap-3">
        <Icon
          className={cn(
            "mt-0.5 h-4.5 w-4.5 shrink-0",
            variant === "loading" && "animate-spin text-cyan-400",
            variant === "error" && "text-rose-400",
            variant === "success" && "text-emerald-400",
            variant === "empty" && "text-slate-400",
          )}
        />
        <div>
          <p className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
            {title}
          </p>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-300/90">{description}</p>
        </div>
      </div>

      {actionLabel && onAction ? (
        <button
          type="button"
          onClick={onAction}
          className="inline-flex shrink-0 items-center justify-center rounded-lg border border-slate-700/80 bg-[#0d131d] px-3.5 py-2 text-xs font-medium text-slate-100 transition hover:border-emerald-400/50 hover:text-emerald-300 active:scale-[0.98] focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
        >
          {actionLabel}
        </button>
      ) : null}
    </motion.div>
  );
}
