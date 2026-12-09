import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { ChevronDown } from "lucide-react";
import { memo, useRef, useState, type MouseEvent, type ReactNode } from "react";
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

const SPOT_COLOR: Record<Exclude<AccentColor, "none">, string> = {
  emerald: "rgba(16, 185, 129, 0.085)",
  cyan: "rgba(34, 211, 238, 0.085)",
  orange: "rgba(251, 146, 60, 0.085)",
  lime: "rgba(163, 230, 53, 0.08)",
};

const HOVER_BORDER: Record<AccentColor, string> = {
  emerald: "hover:border-emerald-500/35 hover:shadow-[0_18px_44px_-22px_rgba(16,185,129,0.22)]",
  cyan: "hover:border-cyan-400/35 hover:shadow-[0_18px_44px_-22px_rgba(34,211,238,0.22)]",
  orange: "hover:border-orange-400/35 hover:shadow-[0_18px_44px_-22px_rgba(251,146,60,0.22)]",
  lime: "hover:border-lime-400/35 hover:shadow-[0_18px_44px_-22px_rgba(163,230,53,0.18)]",
  none: "",
};

const TOP_LINE_GRADIENT: Record<Exclude<AccentColor, "none">, string> = {
  emerald: "from-transparent via-emerald-400/60 to-transparent",
  cyan: "from-transparent via-cyan-400/60 to-transparent",
  orange: "from-transparent via-orange-400/65 to-transparent",
  lime: "from-transparent via-lime-400/60 to-transparent",
};

export const Card = memo(function Card({
  children,
  className,
  elevated = false,
  tilt = false,
  glow = "emerald",
  accentTop = "none",
}: CardProps) {
  const prefersReduced = useReducedMotion();
  const cardRef = useRef<HTMLDivElement | null>(null);
  const [transform, setTransform] = useState("perspective(1100px) rotateX(0deg) rotateY(0deg)");
  const [spot, setSpot] = useState<{ x: number; y: number; active: boolean }>({
    x: 50,
    y: 50,
    active: false,
  });

  const canTilt = tilt && !prefersReduced;

  function handleMouseMove(e: MouseEvent<HTMLDivElement>) {
    const el = cardRef.current;
    if (!el) {
      return;
    }
    const rect = el.getBoundingClientRect();
    if (!rect.width || !rect.height) {
      return;
    }
    const px = ((e.clientX - rect.left) / rect.width) * 100;
    const py = ((e.clientY - rect.top) / rect.height) * 100;
    setSpot({ x: px, y: py, active: true });

    if (canTilt) {
      const rx = ((py - 50) / 50) * -3.5;
      const ry = ((px - 50) / 50) * 3.8;
      setTransform(
        `perspective(1100px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg) translateZ(3px)`,
      );
    }
  }

  function handleMouseLeave() {
    setSpot((prev) => ({ ...prev, active: false }));
    if (canTilt) {
      setTransform("perspective(1100px) rotateX(0deg) rotateY(0deg) translateZ(0px)");
    }
  }

  return (
    <div
      ref={cardRef}
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
      style={
        canTilt
          ? {
              transform,
              transition: spot.active
                ? "transform 95ms ease-out, border-color 220ms ease, box-shadow 220ms ease"
                : "transform 440ms cubic-bezier(0.22, 1, 0.36, 1), border-color 220ms ease, box-shadow 220ms ease",
              transformStyle: "preserve-3d",
            }
          : undefined
      }
      className={cn(
        "group relative overflow-hidden rounded-xl p-5 transition-[border-color,box-shadow] duration-200",
        elevated ? "st-panel-elevated" : "st-panel",
        HOVER_BORDER[glow],
        className,
      )}
    >
      {accentTop !== "none" ? (
        <div
          aria-hidden="true"
          className={cn(
            "pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r",
            TOP_LINE_GRADIENT[accentTop],
          )}
        />
      ) : null}

      {glow !== "none" && !prefersReduced ? (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 transition-opacity duration-300"
          style={{
            opacity: spot.active ? 1 : 0,
            background: `radial-gradient(340px circle at ${spot.x}% ${spot.y}%, ${SPOT_COLOR[glow]}, transparent 72%)`,
          }}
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
  emerald: "bg-emerald-400 shadow-[0_0_12px_rgba(52,211,153,0.5)]",
  cyan: "bg-cyan-400 shadow-[0_0_12px_rgba(34,211,238,0.5)]",
  orange: "bg-orange-400 shadow-[0_0_12px_rgba(251,146,60,0.5)]",
  lime: "bg-lime-400 shadow-[0_0_12px_rgba(163,230,53,0.45)]",
};

const OPEN_CARD_RING: Record<Exclude<AccentColor, "none">, string> = {
  emerald: "border-emerald-500/40 shadow-[0_22px_50px_-24px_rgba(16,185,129,0.28)]",
  cyan: "border-cyan-400/40 shadow-[0_22px_50px_-24px_rgba(34,211,238,0.26)]",
  orange: "border-orange-400/40 shadow-[0_22px_50px_-24px_rgba(251,146,60,0.26)]",
  lime: "border-lime-400/40 shadow-[0_22px_50px_-24px_rgba(163,230,53,0.22)]",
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
    <motion.div
      animate={
        prefersReduced
          ? undefined
          : {
              scale: isOpen ? 1.003 : 1,
            }
      }
      transition={{ duration: 0.25, ease: [0.22, 1, 0.36, 1] }}
      className="st-perspective"
    >
      <Card
        elevated={isOpen}
        glow={accent}
        className={cn(
          "p-0 transition-[border-color,box-shadow] duration-300",
          isOpen && OPEN_CARD_RING[accent],
          className,
        )}
      >
        <div
          aria-hidden="true"
          className={cn(
            "absolute top-3 bottom-3 left-0 w-0.5 rounded-r-full transition-all duration-300",
            isOpen ? cn("opacity-100", LEFT_ACCENT_BAR[accent]) : "bg-slate-700/50 opacity-0 group-hover:opacity-60",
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
                prefersReduced ? { duration: 0 } : { type: "spring", stiffness: 280, damping: 26 }
              }
              className={cn(
                "flex h-7 w-7 items-center justify-center rounded-lg border transition-colors",
                isOpen
                  ? "border-emerald-500/40 bg-emerald-500/12 text-emerald-300"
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
              initial={
                prefersReduced
                  ? { opacity: 1 }
                  : { height: 0, opacity: 0, rotateX: -5 }
              }
              animate={
                prefersReduced
                  ? { opacity: 1 }
                  : { height: "auto", opacity: 1, rotateX: 0 }
              }
              exit={
                prefersReduced
                  ? { opacity: 0 }
                  : { height: 0, opacity: 0 }
              }
              transition={
                prefersReduced
                  ? { duration: 0 }
                  : {
                      height: { duration: 0.24, ease: [0.22, 1, 0.36, 1] },
                      opacity: { duration: 0.18, ease: "easeOut" },
                      rotateX: { duration: 0.24, ease: [0.22, 1, 0.36, 1] },
                    }
              }
              style={{ transformOrigin: "top center" }}
              className="overflow-hidden border-t border-slate-800/80"
            >
              <motion.div
                initial={prefersReduced ? false : { opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.2, delay: prefersReduced ? 0 : 0.04, ease: [0.22, 1, 0.36, 1] }}
                className="px-5 py-4"
              >
                {children}
              </motion.div>
            </motion.div>
          ) : null}
        </AnimatePresence>
      </Card>
    </motion.div>
  );
});
