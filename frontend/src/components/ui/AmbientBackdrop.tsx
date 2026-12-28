import { memo } from "react";

interface AmbientBackdropProps {
  intensity?: "hero" | "workspace";
}

export const AmbientBackdrop = memo(function AmbientBackdrop({
  intensity = "workspace",
}: AmbientBackdropProps) {
  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 overflow-hidden">
      <div
        className={
          intensity === "hero"
            ? "st-cyber-grid absolute inset-0 opacity-45"
            : "st-cyber-grid absolute inset-0 opacity-25"
        }
      />
    </div>
  );
});
