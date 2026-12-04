import type { ReactNode } from "react";
import { cn } from "../../lib/cn";

interface CardProps {
  children: ReactNode;
  className?: string;
  elevated?: boolean;
}

export function Card({ children, className, elevated = false }: CardProps) {
  return (
    <div
      className={cn(
        "rounded-2xl border border-slate-800/80 p-5 transition-colors duration-200",
        elevated
          ? "bg-[#11151d]/90 backdrop-blur-md shadow-[0_12px_36px_-18px_rgba(0,0,0,0.85)]"
          : "bg-[#0d1017]/95",
        className,
      )}
    >
      {children}
    </div>
  );
}
