import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { Moon, Sun } from "lucide-react";
import { cn } from "../../lib/cn";
import { useTheme } from "../../lib/theme";

interface ThemeToggleProps {
  compact?: boolean;
  className?: string;
}

export function ThemeToggle({ compact = false, className }: ThemeToggleProps) {
  const { theme, toggleTheme } = useTheme();
  const prefersReduced = useReducedMotion();
  const isDark = theme === "dark";

  return (
    <button
      type="button"
      onClick={toggleTheme}
      aria-label={isDark ? "Switch to light theme" : "Switch to dark theme"}
      title={isDark ? "Switch to light theme" : "Switch to dark theme"}
      className={cn(
        "inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg border border-[var(--st-border-strong)] bg-[var(--st-surface-inset)] text-xs font-medium text-[var(--st-text-secondary)] transition hover:border-emerald-500/45 hover:text-[var(--st-text-primary)] focus:outline-none focus:ring-2 focus:ring-emerald-500/40",
        compact ? "h-8 w-8 p-0" : "px-2.5 py-1.5",
        className,
      )}
    >
      <AnimatePresence mode="wait" initial={false}>
        <motion.span
          key={theme}
          initial={prefersReduced ? false : { rotate: -30, opacity: 0, scale: 0.85 }}
          animate={{ rotate: 0, opacity: 1, scale: 1 }}
          exit={prefersReduced ? { opacity: 0 } : { rotate: 30, opacity: 0, scale: 0.85 }}
          transition={{ duration: prefersReduced ? 0 : 0.16, ease: [0.22, 1, 0.36, 1] }}
          className="inline-flex items-center justify-center"
        >
          {isDark ? (
            <Sun className="h-3.5 w-3.5 text-amber-400" />
          ) : (
            <Moon className="h-3.5 w-3.5 text-slate-700" />
          )}
        </motion.span>
      </AnimatePresence>
      {!compact ? <span className="hidden sm:inline">{isDark ? "Light" : "Dark"}</span> : null}
    </button>
  );
}
