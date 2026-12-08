import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { useEffect, useState, type ReactNode } from "react";
import { cn } from "../../lib/cn";

interface TextRevealProps {
  text: string;
  className?: string;
  as?: "h1" | "h2" | "h3" | "p" | "span";
  staggerMs?: number;
  gradient?: boolean;
  splitWords?: boolean;
}

export function TextReveal({
  text,
  className,
  as = "h1",
  staggerMs = 45,
  gradient = false,
  splitWords = false,
}: TextRevealProps) {
  const prefersReduced = useReducedMotion();
  const Tag = as;

  if (prefersReduced) {
    return <Tag className={cn(gradient && "st-gradient-text", className)}>{text}</Tag>;
  }

  if (!splitWords) {
    const revealProps = {
      initial: { opacity: 0, y: 14, rotateX: -20, filter: "brightness(0.55)" },
      animate: { opacity: 1, y: 0, rotateX: 0, filter: "brightness(1)" },
      transition: { duration: 0.48, ease: [0.22, 1, 0.36, 1] as const },
      className: cn("inline-block will-change-transform", gradient && "st-gradient-text", className),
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
  }

  const words = text.split(" ");

  return (
    <Tag className={cn("st-perspective inline-block", className)} aria-label={text}>
      {words.map((word, idx) => (
        <span key={`${word}-${idx}`}>
          <span className="inline-block overflow-hidden align-bottom">
            <motion.span
              initial={{ opacity: 0, y: 18, rotateX: -28, filter: "brightness(0.55)" }}
              animate={{ opacity: 1, y: 0, rotateX: 0, filter: "brightness(1)" }}
              transition={{
                duration: 0.48,
                delay: idx * (staggerMs / 1000),
                ease: [0.22, 1, 0.36, 1],
              }}
              className={cn("inline-block will-change-transform", gradient && "st-gradient-text")}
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

interface AnimatedCounterProps {
  value: number;
  durationMs?: number;
  className?: string;
  suffix?: string;
}

export function AnimatedCounter({
  value,
  durationMs = 500,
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
      initial={prefersReduced ? false : { opacity: 0.4, y: 6, scale: 0.94 }}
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
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -10 }}
          transition={{ duration: 0.28, ease: "easeOut" }}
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
  className?: string;
}

export function ScrollReveal({ children, delay = 0, className }: ScrollRevealProps) {
  const prefersReduced = useReducedMotion();

  if (prefersReduced) {
    return <div className={className}>{children}</div>;
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 16 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.08 }}
      transition={{ duration: 0.42, delay, ease: [0.22, 1, 0.36, 1] }}
      className={className}
    >
      {children}
    </motion.div>
  );
}
