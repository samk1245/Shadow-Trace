import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";

function mockBackendFetch(options?: { fail?: boolean }) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    if (options?.fail) {
      throw new TypeError("Network unreachable");
    }

    const url = String(input);
    if (url.endsWith("/health")) {
      return new Response(
        JSON.stringify({
          status: "ok",
          app: "ShadowTrace",
          version: "0.1.0",
          environment: "test",
          phase: "Phase 1: Project Architecture & Setup",
          timestamp: "2026-12-04T12:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/ready")) {
      return new Response(
        JSON.stringify({
          status: "ready",
          database: { status: "healthy", driver: "sqlite+aiosqlite", detail: null },
          redis: { status: "not_configured", driver: null, detail: "In-memory fallback" },
          timestamp: "2026-12-04T12:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    return new Response(
      JSON.stringify({
        platform: "ShadowTrace",
        version: "0.1.0",
        current_phase: 1,
        phase_name: "Project Architecture & Setup",
        security_controls: ["Strict Pydantic environment validation"],
        modules: [
          {
            id: "url-analyzer",
            name: "Intelligent URL Threat Analyzer",
            route_prefix: "/api/analyze/url",
            target_phase: 3,
            status: "planned",
            summary: "URL phishing inspection",
          },
        ],
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ShadowTrace Phase 1 App Shell", () => {
  it("renders live backend health telemetry and all 9 navigation sections", async () => {
    mockBackendFetch();
    render(<App />);

    expect(await screen.findByText("Platform Foundation & Runtime Telemetry")).toBeInTheDocument();
    expect(screen.getByText("API Ready")).toBeInTheDocument();
    expect(screen.getByText("Operational")).toBeInTheDocument();

    for (const label of [
      "Overview",
      "URL Analyzer",
      "File Analyzer",
      "Email Intelligence",
      "Login Monitoring",
      "Threat Intelligence",
      "AI Security Assistant",
      "Incident Reports",
      "Settings",
    ]) {
      expect(screen.getByRole("button", { name: new RegExp(label, "i") })).toBeInTheDocument();
    }
  });

  it("navigates to module blueprint specs and returns to overview", async () => {
    mockBackendFetch();
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("Platform Foundation & Runtime Telemetry");
    await user.click(screen.getByRole("button", { name: /URL Analyzer/i }));

    expect(await screen.findByText("POST /api/analyze/url")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Back to Overview/i }));

    await waitFor(() => {
      expect(screen.getByText("Platform Foundation & Runtime Telemetry")).toBeInTheDocument();
    });
  });

  it("displays an actionable error banner when the backend is unreachable", async () => {
    mockBackendFetch({ fail: true });
    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent("Backend Connection Unavailable");
    expect(screen.getByRole("button", { name: /Retry Connection/i })).toBeInTheDocument();
  });
});
