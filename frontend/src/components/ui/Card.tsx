import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { ChevronDown } from "lucide-react";
import { memo, useState, type ReactNode } from "react";
import { cn } from "../../lib/cn";

export type AccentColor = "emerald" | "cyan" | "orange" | "lime" | "none";

interface CardProps {
  children: ReactNode;
  className?: string;
  elevated?: boolean;
  tilt?: boolean;
  glow?: AccentColor;
  accentTop?: AccentColor;
}

const HOVER_BORDER: Record<AccentColor, string> = {
  emerald: "hover:border-emerald-500/30",
  cyan: "hover:border-cyan-400/30",
  orange: "hover:border-orange-400/30",
  lime: "hover:border-lime-400/30",
  none: "",
};

const TOP_LINE_COLOR: Record<Exclude<AccentColor, "none">, string> = {
  emerald: "bg-emerald-500/45",
  cyan: "bg-cyan-400/45",
  orange: "bg-orange-400/45",
  lime: "bg-lime-400/45",
};

export const Card = memo(function Card({
  children,
  className,
  elevated = false,
  glow = "emerald",
  accentTop = "none",
}: CardProps) {
  return (
    <div
      className={cn(
        "group relative overflow-hidden rounded-xl p-5 transition-[border-color,background-color,box-shadow] duration-200",
        elevated ? "st-panel-elevated" : "st-panel",
        HOVER_BORDER[glow],
        className,
      )}
    >
      {accentTop !== "none" ? (
        <div
          aria-hidden="true"
          className={cn(
            "pointer-events-none absolute inset-x-0 top-0 h-[1.5px] opacity-75",
            TOP_LINE_COLOR[accentTop],
          )}
        />
      ) : null}
      <div className="relative z-10">{children}</div>
    </div>
  );
});

interface ExpandableCardProps {
  title: ReactNode;
  subtitle?: ReactNode;
  badge?: ReactNode;
  meta?: ReactNode;
  defaultOpen?: boolean;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  accent?: Exclude<AccentColor, "none">;
  children: ReactNode;
  className?: string;
}

const LEFT_ACCENT_BAR: Record<Exclude<AccentColor, "none">, string> = {
  emerald: "bg-emerald-400",
  cyan: "bg-cyan-400",
  orange: "bg-orange-400",
  lime: "bg-lime-400",
};

const OPEN_CARD_RING: Record<Exclude<AccentColor, "none">, string> = {
  emerald: "border-emerald-500/35",
  cyan: "border-cyan-400/35",
  orange: "border-orange-400/35",
  lime: "border-lime-400/35",
};

export const ExpandableCard = memo(function ExpandableCard({
  title,
  subtitle,
  badge,
  meta,
  defaultOpen = false,
  open: controlledOpen,
  onOpenChange,
  accent = "cyan",
  children,
  className,
}: ExpandableCardProps) {
  const [internalOpen, setInternalOpen] = useState(defaultOpen);
  const prefersReduced = useReducedMotion();
  const isOpen = controlledOpen !== undefined ? controlledOpen : internalOpen;

  const toggle = () => {
    const next = !isOpen;
    if (controlledOpen === undefined) {
      setInternalOpen(next);
    }
    onOpenChange?.(next);
  };

  return (
    <Card
      elevated={isOpen}
      glow={accent}
      className={cn(
        "p-0 transition-[border-color] duration-200",
        isOpen && OPEN_CARD_RING[accent],
        className,
      )}
    >
      <div
        aria-hidden="true"
        className={cn(
          "absolute top-3 bottom-3 left-0 w-0.5 rounded-r-full transition-opacity duration-200",
          isOpen
            ? cn("opacity-100", LEFT_ACCENT_BAR[accent])
            : "bg-slate-700/50 opacity-0 group-hover:opacity-60",
        )}
      />

      <button
        type="button"
        aria-expanded={isOpen}
        onClick={toggle}
        className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left transition-colors hover:bg-white/[0.018] focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
      >
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              {title}
            </span>
            {badge}
          </div>
          {subtitle ? <p className="text-xs leading-relaxed text-slate-400">{subtitle}</p> : null}
        </div>

        <div className="flex shrink-0 items-center gap-3">
          {meta ? <div className="hidden sm:block">{meta}</div> : null}
          <motion.span
            animate={{ rotate: isOpen ? 180 : 0 }}
            transition={
              prefersReduced ? { duration: 0 } : { duration: 0.2, ease: [0.22, 1, 0.36, 1] }
            }
            className={cn(
              "flex h-7 w-7 items-center justify-center rounded-lg border transition-colors",
              isOpen
                ? "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
                : "border-slate-800 bg-[#070a10] text-slate-400 group-hover:border-slate-700 group-hover:text-slate-200",
            )}
          >
            <ChevronDown className="h-3.5 w-3.5" />
          </motion.span>
        </div>
      </button>

      <AnimatePresence initial={false}>
        {isOpen ? (
          <motion.div
            initial={prefersReduced ? { opacity: 1 } : { height: 0, opacity: 0 }}
            animate={prefersReduced ? { opacity: 1 } : { height: "auto", opacity: 1 }}
            exit={prefersReduced ? { opacity: 0 } : { height: 0, opacity: 0 }}
            transition={
              prefersReduced
                ? { duration: 0 }
                : {
                    height: { duration: 0.22, ease: [0.22, 1, 0.36, 1] },
                    opacity: { duration: 0.16, ease: "easeOut" },
                  }
            }
            className="overflow-hidden border-t border-slate-800/80"
          >
            <div className="px-5 py-4">{children}</div>
          </motion.div>
        ) : null}
      </AnimatePresence>
    </Card>
  );
});
