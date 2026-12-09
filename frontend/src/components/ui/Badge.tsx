import type { ReactNode } from "react";
import { cn } from "../../lib/cn";

export type BadgeTone =
  | "emerald"
  | "lime"
  | "cyan"
  | "orange"
  | "blue"
  | "amber"
  | "red"
  | "neutral";

const TONE_CLASSES: Record<BadgeTone, string> = {
  emerald: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  lime: "border-lime-400/30 bg-lime-400/10 text-lime-300",
  cyan: "border-cyan-400/30 bg-cyan-400/10 text-cyan-300",
  orange: "border-orange-400/30 bg-orange-400/10 text-orange-300",
  blue: "border-cyan-400/30 bg-cyan-500/10 text-cyan-300",
  amber: "border-amber-400/30 bg-amber-400/10 text-amber-300",
  red: "border-rose-500/35 bg-rose-500/12 text-rose-300",
  neutral: "border-slate-700/75 bg-slate-800/60 text-slate-300",
};

interface BadgeProps {
  children: ReactNode;
  tone?: BadgeTone;
  pill?: boolean;
  className?: string;
}

export function Badge({ children, tone = "neutral", pill = false, className }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 border px-2 py-0.5 font-mono text-[11px] font-medium tracking-tight",
        pill ? "rounded-full px-2.5" : "rounded-md",
        TONE_CLASSES[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}
