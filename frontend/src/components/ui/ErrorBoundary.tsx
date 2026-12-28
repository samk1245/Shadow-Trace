import { AlertTriangle, Check, Copy, RotateCcw } from "lucide-react";
import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
  scope?: string;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
  timestamp: string;
  copied: boolean;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    hasError: false,
    message: "",
    timestamp: "",
    copied: false,
  };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return {
      hasError: true,
      message: error.message || "An unexpected rendering error occurred.",
      timestamp: new Date().toISOString(),
      copied: false,
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    if (import.meta.env.DEV) {
      console.error(`[ErrorBoundary:${this.props.scope ?? "app"}]`, error, info.componentStack);
    }
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, message: "", timestamp: "", copied: false });
    this.props.onReset?.();
  };

  private handleCopyDiagnostics = (): void => {
    const payload = JSON.stringify(
      {
        scope: this.props.scope ?? "application",
        error: this.state.message,
        timestamp: this.state.timestamp || new Date().toISOString(),
        path: typeof window !== "undefined" ? window.location.pathname : "",
      },
      null,
      2,
    );
    void navigator.clipboard?.writeText(payload).then(() => {
      this.setState({ copied: true });
      window.setTimeout(() => this.setState({ copied: false }), 2000);
    });
  };

  render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div
        role="alert"
        className="st-panel mx-auto my-8 max-w-xl rounded-xl border border-rose-500/30 p-6"
      >
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-rose-500/30 bg-rose-500/10 text-rose-400">
            <AlertTriangle className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1 space-y-2">
            <h2 className="font-[var(--font-display)] text-base font-semibold text-[var(--st-text-primary)]">
              {this.props.scope ? `${this.props.scope} encountered an error` : "Something went wrong"}
            </h2>
            <p className="text-xs leading-relaxed text-[var(--st-text-secondary)]">
              {this.state.message}
            </p>
            {this.state.timestamp ? (
              <p className="font-mono text-[10px] text-[var(--st-text-muted)]">
                Captured at {this.state.timestamp}
              </p>
            ) : null}
            <div className="flex flex-wrap gap-2 pt-2">
              <button
                type="button"
                onClick={this.handleReset}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/12 px-3 py-1.5 text-xs font-medium text-emerald-400 transition hover:bg-emerald-500/20 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>Try again</span>
              </button>
              <button
                type="button"
                onClick={this.handleCopyDiagnostics}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--st-border-strong)] bg-[var(--st-surface-inset)] px-3 py-1.5 text-xs font-medium text-[var(--st-text-secondary)] transition hover:text-[var(--st-text-primary)] focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
              >
                {this.state.copied ? (
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                <span>{this.state.copied ? "Diagnostics Copied" : "Copy Diagnostics"}</span>
              </button>
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--st-border-strong)] bg-[var(--st-surface-inset)] px-3 py-1.5 text-xs font-medium text-[var(--st-text-secondary)] transition hover:text-[var(--st-text-primary)] focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
              >
                <span>Reload page</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }
}
