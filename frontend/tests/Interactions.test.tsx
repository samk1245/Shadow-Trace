import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Topbar } from "../src/components/layout/Topbar";
import { ExpandableCard } from "../src/components/ui/Card";
import { ErrorBoundary } from "../src/components/ui/ErrorBoundary";
import { ThemeToggle } from "../src/components/ui/ThemeToggle";
import { AiAssistantWorkspace } from "../src/features/ai-assistant/AiAssistantWorkspace";
import { authApi } from "../src/lib/api";
import { sanitizeCsvCell } from "../src/lib/csv";
import { ThemeProvider } from "../src/lib/theme";
import { NAV_SECTIONS } from "../src/types/navigation";

describe("ShadowTrace Interactive UI Primitives", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("opens and closes ExpandableCard cleanly with aria-expanded state", async () => {
    const user = userEvent.setup();
    render(
      <ExpandableCard title="SSRF Redirect Indicator" subtitle="Inspect hop evidence">
        <p>Blocked metadata IP 169.254.169.254</p>
      </ExpandableCard>,
    );

    const toggle = screen.getByRole("button", { name: /SSRF Redirect Indicator/i });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText(/Blocked metadata IP/i)).not.toBeInTheDocument();

    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(await screen.findByText(/Blocked metadata IP/i)).toBeInTheDocument();

    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    await waitFor(() => {
      expect(screen.queryByText(/Blocked metadata IP/i)).not.toBeInTheDocument();
    });
  });

  it("opens Topbar command palette modal and triggers navigation or IOC pivot", async () => {
    const user = userEvent.setup();
    const onSelectSection = vi.fn();
    const onPivotLookup = vi.fn();

    render(
      <Topbar
        currentSection={NAV_SECTIONS[0]}
        onSelectSection={onSelectSection}
        onPivotLookup={onPivotLookup}
        backendHealthy={true}
        isLoading={false}
        onRefresh={vi.fn()}
        onOpenMobileMenu={vi.fn()}
        onOpenVault={vi.fn()}
        activeWorkspace={{
          id: "ws-1",
          name: "Acme SecOps",
          slug: "acme-secops",
          account_type: "business",
          posture_score: 92,
          created_at: "2026-12-05T12:00:00Z",
        }}
        activeRole="owner"
        workspaces={[]}
        onSwitchWorkspace={vi.fn()}
        onSignOut={vi.fn()}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Quick command and IOC search/i }));
    const searchInput = await screen.findByPlaceholderText(/Type a module name or an IOC/i);
    await user.type(searchInput, "evil-domain.tk");

    await user.click(screen.getByRole("button", { name: /Pivot.*evil-domain\.tk/i }));
    expect(onPivotLookup).toHaveBeenCalledWith("evil-domain.tk");

    // Re-open command palette and verify recent search history chip is persisted and clickable
    await user.click(screen.getByRole("button", { name: /Quick command and IOC search/i }));
    const historyChip = await screen.findByRole("button", { name: "evil-domain.tk" });
    await user.click(historyChip);
    expect(onPivotLookup).toHaveBeenCalledTimes(2);
  });

  it("surfaces 422 field validation details and formats AI assistant markdown cleanly", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/auth/login")) {
        return new Response(
          JSON.stringify({
            error: {
              code: "validation_error",
              message: "Request payload validation failed.",
              details: [{ loc: ["body", "email"], msg: "value is not a valid email address" }],
            },
          }),
          { status: 422, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/assistant/chat")) {
        return new Response(
          JSON.stringify({
            reply: "**Posture Summary**: Check `verify-account.tk` immediately.",
            mode: "deterministic_fallback",
            model: "shadowtrace-rule-engine-v1",
            grounded_context_type: "workspace",
            grounded_context_id: null,
            citations: [],
            recommended_steps: [],
            created_at: "2026-12-09T12:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ items: [], batches: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    await expect(
      authApi.login({ email: "bad@host.local", password: "pw" }),
    ).rejects.toThrow(/email: value is not a valid email address/i);

    render(<AiAssistantWorkspace />);
    await user.type(await screen.findByLabelText(/Ask AI Security Assistant/i), "Status?");
    await user.click(screen.getByRole("button", { name: /^Send$/i }));

    const boldNode = await screen.findByText("Posture Summary");
    expect(boldNode.tagName).toBe("STRONG");
    expect(screen.getByText("verify-account.tk").tagName).toBe("CODE");
  });

  it("toggles between dark and light themes on documentElement", async () => {
    const user = userEvent.setup();
    render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );

    expect(document.documentElement.classList.contains("dark")).toBe(true);
    await user.click(screen.getByRole("button", { name: /Switch to light theme/i }));
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    await user.click(screen.getByRole("button", { name: /Switch to dark theme/i }));
    expect(document.documentElement.classList.contains("dark")).toBe(true);
  });

  it("catches rendering errors inside ErrorBoundary and renders recovery UI", () => {
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    function BrokenWidget(): JSX.Element {
      throw new Error("Simulated panel crash");
    }

    render(
      <ErrorBoundary scope="Threat Graph">
        <BrokenWidget />
      </ErrorBoundary>,
    );

    expect(screen.getByRole("alert")).toHaveTextContent(/Threat Graph encountered an error/i);
    expect(screen.getByRole("alert")).toHaveTextContent(/Simulated panel crash/i);
    expect(screen.getByRole("button", { name: /Try again/i })).toBeInTheDocument();
    consoleSpy.mockRestore();
  });

  it("neutralizes spreadsheet formula injection in CSV export cells", () => {
    expect(sanitizeCsvCell("=cmd|' /C calc'!A0")).toBe("'=cmd|' /C calc'!A0");
    expect(sanitizeCsvCell("+1+1")).toBe("'+1+1");
    expect(sanitizeCsvCell("-2+3")).toBe("'-2+3");
    expect(sanitizeCsvCell("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)");
    expect(sanitizeCsvCell('phishing, "urgent"')).toBe('"phishing, ""urgent"""');
  });
});
