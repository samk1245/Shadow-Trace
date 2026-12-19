import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { memo, useEffect, useState, type ReactNode } from "react";
import { cn } from "../../lib/cn";

type GradientStyle = "none" | "full" | "emerald-lime" | "cyan-sheen" | "ember";

const GRADIENT_CLASS: Record<GradientStyle, string> = {
  none: "",
  full: "st-gradient-text",
  "emerald-lime": "st-gradient-emerald-lime",
  "cyan-sheen": "st-gradient-cyan-sheen",
  ember: "st-gradient-ember",
};

interface TextRevealProps {
  text: string;
  className?: string;
  as?: "h1" | "h2" | "h3" | "p" | "span";
  staggerMs?: number;
  gradient?: boolean;
  accent?: GradientStyle;
  splitWords?: boolean;
  variant?: "clip-up" | "word-slide" | "letter-stagger" | "slide-right";
}

export const TextReveal = memo(function TextReveal({
  text,
  className,
  as = "h1",
  staggerMs = 42,
  gradient = false,
  accent,
  splitWords = false,
  variant,
}: TextRevealProps) {
  const prefersReduced = useReducedMotion();
  const Tag = as;
  const resolvedAccent: GradientStyle = accent ?? (gradient ? "full" : "none");
  const gradientCls = GRADIENT_CLASS[resolvedAccent];
  const resolvedVariant = variant ?? (splitWords ? "word-slide" : "clip-up");

  if (prefersReduced) {
    return <Tag className={cn(gradientCls, className)}>{text}</Tag>;
  }

  if (resolvedVariant === "letter-stagger") {
    const chars = Array.from(text);
    return (
      <Tag className={cn("inline-block", gradientCls, className)}>
        {chars.map((char, idx) =>
          char === " " ? (
            " "
          ) : (
            <motion.span
              key={`${char}-${idx}`}
              initial={{ opacity: 0, y: 12, filter: "brightness(0.55)" }}
              animate={{ opacity: 1, y: 0, filter: "brightness(1)" }}
              transition={{
                duration: 0.36,
                delay: idx * (Math.min(staggerMs, 26) / 1000),
                ease: [0.22, 1, 0.36, 1],
              }}
              className="inline-block will-change-transform"
            >
              {char}
            </motion.span>
          ),
        )}
      </Tag>
    );
  }

  if (resolvedVariant === "word-slide") {
    const words = text.split(" ");
    return (
      <Tag className={cn("st-perspective inline-block", className)}>
        {words.map((word, idx) => (
          <span key={`${word}-${idx}`}>
            <span className="inline-block overflow-hidden align-bottom">
              <motion.span
                initial={{ opacity: 0, y: 20, rotateX: -24, filter: "brightness(0.6)" }}
                animate={{ opacity: 1, y: 0, rotateX: 0, filter: "brightness(1)" }}
                transition={{
                  duration: 0.5,
                  delay: idx * (staggerMs / 1000),
                  ease: [0.22, 1, 0.36, 1],
                }}
                className={cn("inline-block will-change-transform", gradientCls)}
              >
                {word}
              </motion.span>
            </span>
            {idx < words.length - 1 ? " " : ""}
          </span>
        ))}
      </Tag>
    );
  }

  const initialState =
    resolvedVariant === "slide-right"
      ? { opacity: 0, x: -18, filter: "brightness(0.65)" }
      : { opacity: 0, y: 12, rotateX: -14, filter: "brightness(0.65)" };

  const revealProps = {
    initial: initialState,
    animate: { opacity: 1, x: 0, y: 0, rotateX: 0, filter: "brightness(1)" },
    transition: { duration: 0.45, ease: [0.22, 1, 0.36, 1] as const },
    className: cn("inline-block will-change-transform", gradientCls, className),
  };

  const headingNode =
    as === "h1" ? (
      <motion.h1 {...revealProps}>{text}</motion.h1>
    ) : as === "h2" ? (
      <motion.h2 {...revealProps}>{text}</motion.h2>
    ) : as === "h3" ? (
      <motion.h3 {...revealProps}>{text}</motion.h3>
    ) : as === "p" ? (
      <motion.p {...revealProps}>{text}</motion.p>
    ) : (
      <motion.span {...revealProps}>{text}</motion.span>
    );

  return <span className="st-perspective block">{headingNode}</span>;
});

interface AnimatedCounterProps {
  value: number;
  durationMs?: number;
  className?: string;
  suffix?: string;
}

export function AnimatedCounter({
  value,
  durationMs = 550,
  className,
  suffix = "",
}: AnimatedCounterProps) {
  const prefersReduced = useReducedMotion();
  const [display, setDisplay] = useState(value);

  useEffect(() => {
    if (prefersReduced) {
      setDisplay(value);
      return;
    }

    let frame = 0;
    const startVal = display;
    const delta = value - startVal;
    if (delta === 0) {
      return;
    }

    const startTime = performance.now();
    const tick = (now: number) => {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / durationMs);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplay(Math.round(startVal + delta * eased));
      if (progress < 1) {
        frame = window.requestAnimationFrame(tick);
      }
    };
    frame = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(frame);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, prefersReduced, durationMs]);

  return (
    <motion.span
      key={value}
      initial={prefersReduced ? false : { opacity: 0.4, y: 6, scale: 0.95 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      transition={{ duration: prefersReduced ? 0 : 0.35, ease: [0.22, 1, 0.36, 1] }}
      className={cn("inline-block tabular-nums", className)}
    >
      {display}
      {suffix}
    </motion.span>
  );
}

interface SlidingPhrasesProps {
  phrases: string[];
  intervalMs?: number;
  className?: string;
}

export function SlidingPhrases({
  phrases,
  intervalMs = 3400,
  className,
}: SlidingPhrasesProps) {
  const prefersReduced = useReducedMotion();
  const [index, setIndex] = useState(0);

  useEffect(() => {
    if (prefersReduced || phrases.length <= 1) {
      return;
    }
    const id = window.setInterval(() => {
      setIndex((prev) => (prev + 1) % phrases.length);
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs, phrases.length, prefersReduced]);

  const current = phrases[index % phrases.length] ?? "";

  if (prefersReduced) {
    return <span className={className}>{current}</span>;
  }

  return (
    <span className={cn("relative inline-flex overflow-hidden align-bottom", className)}>
      <AnimatePresence mode="wait">
        <motion.span
          key={current}
          initial={{ opacity: 0, y: 12, filter: "brightness(0.7)" }}
          animate={{ opacity: 1, y: 0, filter: "brightness(1)" }}
          exit={{ opacity: 0, y: -12, filter: "brightness(0.7)" }}
          transition={{ duration: 0.3, ease: [0.22, 1, 0.36, 1] }}
          className="inline-block"
        >
          {current}
        </motion.span>
      </AnimatePresence>
    </span>
  );
}

interface ScrollRevealProps {
  children: ReactNode;
  delay?: number;
  direction?: "up" | "left" | "right" | "scale";
  className?: string;
}

export function ScrollReveal({
  children,
  delay = 0,
  direction = "up",
  className,
}: ScrollRevealProps) {
  const prefersReduced = useReducedMotion();

  if (prefersReduced) {
    return <div className={className}>{children}</div>;
  }

  const initial =
    direction === "left"
      ? { opacity: 0, x: -20 }
      : direction === "right"
        ? { opacity: 0, x: 20 }
        : direction === "scale"
          ? { opacity: 0, scale: 0.97, y: 10 }
          : { opacity: 0, y: 16 };

  return (
    <motion.div
      initial={initial}
      whileInView={{ opacity: 1, x: 0, y: 0, scale: 1 }}
      viewport={{ once: true, amount: 0.08 }}
      transition={{ duration: 0.44, delay, ease: [0.22, 1, 0.36, 1] }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

interface KineticTickerProps {
  items: Array<{ label: string; tone?: "emerald" | "lime" | "cyan" | "orange" }>;
  className?: string;
}

export const KineticTicker = memo(function KineticTicker({ items, className }: KineticTickerProps) {
  const prefersReduced = useReducedMotion();
  const dotColor = {
    emerald: "bg-emerald-400",
    lime: "bg-lime-400",
    cyan: "bg-cyan-400",
    orange: "bg-orange-400",
  };
  const textColor = {
    emerald: "text-emerald-300/90",
    lime: "text-lime-300/90",
    cyan: "text-cyan-300/90",
    orange: "text-orange-300/90",
  };

  if (prefersReduced) {
    return (
      <div className={cn("flex flex-wrap items-center gap-5 py-2", className)}>
        {items.map((item) => (
          <span
            key={item.label}
            className="inline-flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-slate-300"
          >
            <span className={cn("h-1.5 w-1.5 rounded-full", dotColor[item.tone ?? "emerald"])} />
            <span className={textColor[item.tone ?? "emerald"]}>{item.label}</span>
          </span>
        ))}
      </div>
    );
  }

  return (
    <div className={cn("st-marquee-container relative overflow-hidden", className)}>
      <div className="pointer-events-none absolute inset-y-0 left-0 z-10 w-12 bg-gradient-to-r from-[var(--st-bg)] to-transparent" />
      <div className="pointer-events-none absolute inset-y-0 right-0 z-10 w-12 bg-gradient-to-l from-[var(--st-bg)] to-transparent" />
      <div className="st-marquee-track gap-8 py-2">
        {[0, 1].map((dup) => (
          <div key={dup} className="flex shrink-0 items-center gap-8">
            {items.map((item) => (
              <span
                key={`${dup}-${item.label}`}
                className="inline-flex items-center gap-2.5 font-mono text-[11px] uppercase tracking-widest"
              >
                <span
                  className={cn("h-1.5 w-1.5 rounded-full", dotColor[item.tone ?? "emerald"])}
                />
                <span className={textColor[item.tone ?? "emerald"]}>{item.label}</span>
              </span>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
});
