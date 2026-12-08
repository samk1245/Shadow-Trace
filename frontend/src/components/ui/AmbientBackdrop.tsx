import { motion, useReducedMotion, useScroll, useTransform } from "framer-motion";
import { useEffect, useRef } from "react";

interface AmbientBackdropProps {
  intensity?: "hero" | "workspace";
}

interface Particle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  tone: "emerald" | "cyan";
}

export function AmbientBackdrop({ intensity = "workspace" }: AmbientBackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const prefersReduced = useReducedMotion();
  const { scrollY } = useScroll();
  const orbY = useTransform(scrollY, [0, 900], [0, intensity === "hero" ? -65 : -35]);
  const orbY2 = useTransform(scrollY, [0, 900], [0, intensity === "hero" ? 50 : 28]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || prefersReduced) {
      return;
    }

    let ctx: CanvasRenderingContext2D | null = null;
    try {
      ctx = canvas.getContext("2d");
    } catch {
      ctx = null;
    }
    if (!ctx) {
      return;
    }

    let animId = 0;
    let width = window.innerWidth;
    let height = window.innerHeight;

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.75);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx?.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();

    const count = intensity === "hero" ? 32 : 20;
    const particles: Particle[] = Array.from({ length: count }, (_, idx) => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.28,
      vy: (Math.random() - 0.5) * 0.28,
      r: 1.2 + (idx % 3) * 0.5,
      tone: idx % 2 === 0 ? "emerald" : "cyan",
    }));

    const linkDist = intensity === "hero" ? 135 : 110;
    const draw = () => {
      if (document.hidden) {
        animId = window.requestAnimationFrame(draw);
        return;
      }
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0 || p.x > width) p.vx *= -1;
        if (p.y < 0 || p.y > height) p.vy *= -1;

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle =
          p.tone === "emerald" ? "rgba(16, 185, 129, 0.36)" : "rgba(34, 211, 238, 0.32)";
        ctx.fill();

        for (let j = i + 1; j < particles.length; j++) {
          const q = particles[j];
          const dx = p.x - q.x;
          const dy = p.y - q.y;
          const distSq = dx * dx + dy * dy;
          if (distSq < linkDist * linkDist) {
            const alpha = (1 - Math.sqrt(distSq) / linkDist) * (intensity === "hero" ? 0.14 : 0.08);
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(q.x, q.y);
            ctx.strokeStyle = `rgba(56, 189, 248, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 0.8;
            ctx.stroke();
          }
        }
      }

      animId = window.requestAnimationFrame(draw);
    };

    animId = window.requestAnimationFrame(draw);
    window.addEventListener("resize", resize);
    return () => {
      window.removeEventListener("resize", resize);
      window.cancelAnimationFrame(animId);
    };
  }, [intensity, prefersReduced]);

  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 overflow-hidden">
      <div className="st-cyber-grid absolute inset-0 opacity-80" />
      <motion.div
        style={{ y: prefersReduced ? 0 : orbY }}
        className="absolute -top-32 left-[-8%] h-[420px] w-[420px] rounded-full bg-emerald-500/[0.08] blur-[110px]"
      />
      <motion.div
        style={{ y: prefersReduced ? 0 : orbY2 }}
        className="absolute top-[18%] right-[-10%] h-[380px] w-[380px] rounded-full bg-cyan-400/[0.07] blur-[110px]"
      />
      {!prefersReduced ? <canvas ref={canvasRef} className="absolute inset-0 opacity-80" /> : null}
    </div>
  );
}
