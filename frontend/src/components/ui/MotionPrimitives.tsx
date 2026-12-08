import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { X } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { cn } from "../../lib/cn";

interface TooltipProps {
  content: string;
  children: ReactNode;
  className?: string;
}

export function Tooltip({ content, children, className }: TooltipProps) {
  const [open, setOpen] = useState(false);
  const prefersReduced = useReducedMotion();

  return (
    <span
      className={cn("relative inline-flex", className)}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
    >
      {children}
      <AnimatePresence>
        {open ? (
          <motion.span
            role="tooltip"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 4, scale: 0.96 }}
            animate={prefersReduced ? { opacity: 1 } : { opacity: 1, y: 0, scale: 1 }}
            exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: 4, scale: 0.96 }}
            transition={{ duration: 0.14 }}
            className="pointer-events-none absolute bottom-full left-1/2 z-50 mb-2 -translate-x-1/2 whitespace-nowrap rounded-lg border border-slate-700/80 bg-[#0a0e16]/95 px-2.5 py-1 text-[11px] font-medium text-slate-200 shadow-xl backdrop-blur-md"
          >
            {content}
          </motion.span>
        ) : null}
      </AnimatePresence>
    </span>
  );
}

export function SkeletonCard({ rows = 3, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn("st-glass-subtle rounded-2xl p-5", className)}>
      <div className="st-skeleton h-4 w-36 rounded-md" />
      <div className="mt-4 space-y-2.5">
        {Array.from({ length: rows }).map((_, i) => (
          <div
            key={i}
            className={cn("st-skeleton h-3 rounded-md", i === rows - 1 ? "w-2/3" : "w-full")}
          />
        ))}
      </div>
    </div>
  );
}

export function SkeletonTable({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-2.5 py-2">
      {Array.from({ length: rows }).map((_, idx) => (
        <div
          key={idx}
          className="flex items-center justify-between gap-4 rounded-xl border border-slate-800/60 bg-[#070a10] px-3 py-2.5"
        >
          <div className="st-skeleton h-3.5 w-32 rounded" />
          <div className="st-skeleton h-3.5 w-48 rounded" />
          <div className="st-skeleton h-5 w-16 rounded-full" />
        </div>
      ))}
    </div>
  );
}

interface SlideOverPanelProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: ReactNode;
}

export function SlideOverPanel({
  open,
  onClose,
  title,
  subtitle,
  children,
}: SlideOverPanelProps) {
  const prefersReduced = useReducedMotion();

  useEffect(() => {
    if (!open) {
      return;
    }
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [onClose, open]);

  return (
    <AnimatePresence>
      {open ? (
        <div className="fixed inset-0 z-50 flex justify-end">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: prefersReduced ? 0 : 0.2 }}
            onClick={onClose}
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
          />

          <motion.aside
            role="dialog"
            aria-modal="true"
            aria-label={title}
            initial={prefersReduced ? { opacity: 1 } : { x: "100%", opacity: 0.7 }}
            animate={prefersReduced ? { opacity: 1 } : { x: 0, opacity: 1 }}
            exit={prefersReduced ? { opacity: 0 } : { x: "100%", opacity: 0.7 }}
            transition={
              prefersReduced
                ? { duration: 0 }
                : { type: "spring", stiffness: 320, damping: 32 }
            }
            className="st-glass relative z-10 flex h-full w-full max-w-xl flex-col border-l border-slate-800/90"
          >
            <div className="flex items-start justify-between gap-3 border-b border-slate-800/80 px-6 py-4">
              <div>
                <h2 className="font-[var(--font-display)] text-lg font-semibold text-slate-100">
                  {title}
                </h2>
                {subtitle ? <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p> : null}
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close panel"
                className="rounded-xl border border-slate-800 bg-[#070a10] p-2 text-slate-400 transition hover:border-emerald-500/40 hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
          </motion.aside>
        </div>
      ) : null}
    </AnimatePresence>
  );
}
