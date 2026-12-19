import { AlertTriangle } from "lucide-react";
import { ModalDialog } from "./MotionPrimitives";

interface ConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  busy?: boolean;
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  destructive = false,
  busy = false,
}: ConfirmDialogProps) {
  return (
    <ModalDialog open={open} onClose={busy ? () => undefined : onClose} title={title} maxWidthClass="max-w-md">
      <div className="space-y-5">
        <div className="flex items-start gap-3">
          {destructive ? (
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-rose-500/30 bg-rose-500/10 text-rose-400">
              <AlertTriangle className="h-4 w-4" />
            </div>
          ) : null}
          <p className="text-xs leading-relaxed text-[var(--st-text-secondary)]">{description}</p>
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[var(--st-border)] pt-4">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="rounded-lg border border-[var(--st-border-strong)] bg-[var(--st-surface-inset)] px-3.5 py-2 text-xs font-medium text-[var(--st-text-secondary)] transition hover:text-[var(--st-text-primary)] disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            className={
              destructive
                ? "rounded-lg border border-rose-500/45 bg-rose-500/15 px-3.5 py-2 text-xs font-semibold text-rose-400 transition hover:bg-rose-500/25 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-rose-500/40"
                : "rounded-lg border border-emerald-500/45 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-400 transition hover:bg-emerald-500/25 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
            }
          >
            {busy ? "Processing..." : confirmLabel}
          </button>
        </div>
      </div>
    </ModalDialog>
  );
}
