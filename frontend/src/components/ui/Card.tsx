import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { ChevronDown } from "lucide-react";
import { useRef, useState, type MouseEvent, type ReactNode } from "react";
import { cn } from "../../lib/cn";

interface CardProps {
  children: ReactNode;
  className?: string;
  elevated?: boolean;
  tilt?: boolean;
  glow?: "emerald" | "cyan" | "none";
}

export function Card({
  children,
  className,
  elevated = false,
  tilt = false,
  glow = "emerald",
}: CardProps) {
  const prefersReduced = useReducedMotion();
  const cardRef = useRef<HTMLDivElement | null>(null);
  const [transform, setTransform] = useState("perspective(1000px) rotateX(0deg) rotateY(0deg)");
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
      const rx = ((py - 50) / 50) * -4.2;
      const ry = ((px - 50) / 50) * 4.5;
      setTransform(
        `perspective(1000px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg) translateZ(4px)`,
      );
    }
  }

  function handleMouseLeave() {
    setSpot((prev) => ({ ...prev, active: false }));
    if (canTilt) {
      setTransform("perspective(1000px) rotateX(0deg) rotateY(0deg) translateZ(0px)");
    }
  }

  const spotlightColor =
    glow === "cyan" ? "rgba(34, 211, 238, 0.09)" : "rgba(16, 185, 129, 0.09)";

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
                ? "transform 90ms ease-out, border-color 220ms ease, box-shadow 220ms ease"
                : "transform 420ms cubic-bezier(0.22, 1, 0.36, 1), border-color 220ms ease, box-shadow 220ms ease",
              transformStyle: "preserve-3d",
            }
          : undefined
      }
      className={cn(
        "group relative overflow-hidden rounded-2xl p-5 transition-[border-color,box-shadow] duration-200",
        elevated ? "st-glass" : "st-glass-subtle",
        glow === "cyan"
          ? "hover:border-cyan-400/35 hover:shadow-[0_18px_45px_-20px_rgba(34,211,238,0.22)]"
          : glow === "emerald"
            ? "hover:border-emerald-500/35 hover:shadow-[0_18px_45px_-20px_rgba(16,185,129,0.22)]"
            : "",
        className,
      )}
    >
      {glow !== "none" && !prefersReduced ? (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 transition-opacity duration-300"
          style={{
            opacity: spot.active ? 1 : 0,
            background: `radial-gradient(360px circle at ${spot.x}% ${spot.y}%, ${spotlightColor}, transparent 72%)`,
          }}
        />
      ) : null}
      <div className="relative z-10">{children}</div>
    </div>
  );
}

interface ExpandableCardProps {
  title: ReactNode;
  subtitle?: ReactNode;
  badge?: ReactNode;
  defaultOpen?: boolean;
  children: ReactNode;
  className?: string;
}

export function ExpandableCard({
  title,
  subtitle,
  badge,
  defaultOpen = false,
  children,
  className,
}: ExpandableCardProps) {
  const [open, setOpen] = useState(defaultOpen);
  const prefersReduced = useReducedMotion();

  return (
    <Card className={cn("p-0", className)} glow="cyan">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-center justify-between gap-3 p-5 text-left transition-colors hover:bg-white/[0.02] focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
      >
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              {title}
            </span>
            {badge}
          </div>
          {subtitle ? <p className="text-xs text-slate-400">{subtitle}</p> : null}
        </div>
        <motion.span
          animate={{ rotate: open ? 180 : 0 }}
          transition={prefersReduced ? { duration: 0 } : { type: "spring", stiffness: 280, damping: 24 }}
          className="shrink-0 rounded-lg border border-slate-800 bg-[#070a10] p-1.5 text-slate-400"
        >
          <ChevronDown className="h-4 w-4" />
        </motion.span>
      </button>

      <AnimatePresence initial={false}>
        {open ? (
          <motion.div
            initial={prefersReduced ? { opacity: 1 } : { height: 0, opacity: 0 }}
            animate={prefersReduced ? { opacity: 1 } : { height: "auto", opacity: 1 }}
            exit={prefersReduced ? { opacity: 0 } : { height: 0, opacity: 0 }}
            transition={
              prefersReduced
                ? { duration: 0 }
                : { type: "spring", stiffness: 260, damping: 28, mass: 0.9 }
            }
            className="overflow-hidden border-t border-slate-800/75"
          >
            <div className="p-5">{children}</div>
          </motion.div>
        ) : null}
      </AnimatePresence>
    </Card>
  );
}
