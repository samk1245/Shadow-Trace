import type { ReactNode } from "react";
import { cn } from "../../lib/cn";

type BadgeTone = "emerald" | "blue" | "amber" | "red" | "neutral";

const TONE_CLASSES: Record<BadgeTone, string> = {
  emerald: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  blue: "border-sky-400/30 bg-sky-400/10 text-sky-300",
  amber: "border-amber-400/30 bg-amber-400/10 text-amber-300",
  red: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  neutral: "border-slate-700/80 bg-slate-800/70 text-slate-300",
};

interface BadgeProps {
  children: ReactNode;
  tone?: BadgeTone;
  className?: string;
}

export function Badge({ children, tone = "neutral", className }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium tracking-tight",
        TONE_CLASSES[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}
