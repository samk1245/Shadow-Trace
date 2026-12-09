import { motion, useReducedMotion, useScroll, useTransform } from "framer-motion";
import { memo } from "react";

interface AmbientBackdropProps {
  intensity?: "hero" | "workspace";
}

export const AmbientBackdrop = memo(function AmbientBackdrop({
  intensity = "workspace",
}: AmbientBackdropProps) {
  const prefersReduced = useReducedMotion();
  const { scrollY } = useScroll();
  const orbY = useTransform(scrollY, [0, 900], [0, intensity === "hero" ? -70 : -32]);
  const orbY2 = useTransform(scrollY, [0, 900], [0, intensity === "hero" ? 55 : 24]);

  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 overflow-hidden">
      <div className="st-cyber-grid absolute inset-0 opacity-75" />
      <motion.div
        style={{ y: prefersReduced ? 0 : orbY }}
        className="absolute -top-36 left-[-8%] h-[420px] w-[420px] rounded-full bg-emerald-500/[0.065] blur-[120px]"
      />
      <motion.div
        style={{ y: prefersReduced ? 0 : orbY2 }}
        className="absolute top-[16%] right-[-10%] h-[360px] w-[360px] rounded-full bg-cyan-400/[0.055] blur-[120px]"
      />
      {intensity === "hero" ? (
        <div className="absolute bottom-[-12%] left-[35%] h-[280px] w-[360px] rounded-full bg-orange-500/[0.035] blur-[130px]" />
      ) : null}
    </div>
  );
});
