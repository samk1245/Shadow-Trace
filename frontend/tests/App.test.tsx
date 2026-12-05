import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";
import { tokenStorage } from "../src/lib/api";

const SAMPLE_AUTH_RESPONSE = {
  user: {
    id: "11111111-1111-1111-1111-111111111111",
    email: "olivia@acme.sec",
    full_name: "Olivia Owner",
    is_active: true,
    is_verified: false,
    last_login_at: "2026-12-05T12:00:00Z",
    created_at: "2026-12-05T12:00:00Z",
  },
  active_workspace: {
    id: "22222222-2222-2222-2222-222222222222",
    name: "Acme SecOps",
    slug: "acme-secops",
    account_type: "business" as const,
    posture_score: null,
    created_at: "2026-12-05T12:00:00Z",
  },
  active_role: "owner" as const,
  workspaces: [
    {
      workspace: {
        id: "22222222-2222-2222-2222-222222222222",
        name: "Acme SecOps",
        slug: "acme-secops",
        account_type: "business" as const,
        posture_score: null,
        created_at: "2026-12-05T12:00:00Z",
      },
      role: "owner" as const,
      joined_at: "2026-12-05T12:00:00Z",
    },
  ],
  tokens: {
    access_token: "access.jwt.token",
    refresh_token: "refresh.jwt.token",
    token_type: "bearer" as const,
    expires_in: 900,
  },
};

function mockBackendFetch(options?: { failSystem?: boolean; role?: "owner" | "analyst" }) {
  const role = options?.role ?? "owner";
  const authPayload = {
    ...SAMPLE_AUTH_RESPONSE,
    active_role: role,
    workspaces: [
      {
        ...SAMPLE_AUTH_RESPONSE.workspaces[0],
        role,
      },
    ],
  };

  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);

    if (options?.failSystem && (url.endsWith("/health") || url.endsWith("/ready") || url.endsWith("/system/architecture"))) {
      throw new TypeError("Network unreachable");
    }

    if (url.endsWith("/health")) {
      return new Response(
        JSON.stringify({
          status: "ok",
          app: "ShadowTrace",
          version: "0.1.0",
          environment: "test",
          phase: "Phase 2: Authentication & Database",
          timestamp: "2026-12-05T12:00:00Z",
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
          timestamp: "2026-12-05T12:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/system/architecture")) {
      return new Response(
        JSON.stringify({
          platform: "ShadowTrace",
          version: "0.1.0",
          current_phase: 2,
          phase_name: "Authentication & Database",
          security_controls: ["Argon2id credential hashing & JWT refresh rotation"],
          modules: [
            {
              id: "auth",
              name: "Authentication & Workspace RBAC",
              route_prefix: "/api/auth",
              target_phase: 2,
              status: "active",
              summary: "Auth active",
            },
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
    }

    if (url.endsWith("/auth/login") || url.endsWith("/auth/register")) {
      return new Response(JSON.stringify(authPayload), {
        status: url.endsWith("/auth/register") ? 201 : 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.endsWith("/auth/me")) {
      return new Response(
        JSON.stringify({
          user: authPayload.user,
          active_workspace: authPayload.active_workspace,
          active_role: authPayload.active_role,
          workspaces: authPayload.workspaces,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/auth/logout")) {
      return new Response(JSON.stringify({ message: "Signed out" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.endsWith("/auth/sessions")) {
      return new Response(
        JSON.stringify({
          sessions: [
            {
              id: "33333333-3333-3333-3333-333333333333",
              ip_address: "127.0.0.1",
              user_agent: "Vitest",
              device_label: "Chrome on Windows",
              is_current: true,
              is_active: true,
              created_at: "2026-12-05T12:00:00Z",
              expires_at: "2026-12-12T12:00:00Z",
              revoked_at: null,
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/settings")) {
      return new Response(
        JSON.stringify({
          workspace: authPayload.active_workspace,
          current_role: role,
          member_count: 1,
          active_session_count: 1,
          integrations: {
            virustotal_configured: false,
            urlhaus_configured: false,
            llm_configured: false,
            redis_configured: false,
          },
          rbac_roles: [
            {
              role: "owner",
              level: 4,
              summary: "Full workspace authority",
              permissions: ["Inspect append-only security audit logs"],
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/settings/members")) {
      return new Response(
        JSON.stringify([
          {
            id: "44444444-4444-4444-4444-444444444444",
            user_id: authPayload.user.id,
            email: authPayload.user.email,
            full_name: authPayload.user.full_name,
            role,
            is_active: true,
            joined_at: "2026-12-05T12:00:00Z",
            last_login_at: "2026-12-05T12:00:00Z",
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/analyze/url/history?page=1&page_size=8")) {
      return new Response(
        JSON.stringify({
          items: [],
          pagination: { page: 1, page_size: 8, total_items: 0, total_pages: 0 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/analyze/url")) {
      return new Response(
        JSON.stringify({
          id: "66666666-6666-6666-6666-666666666666",
          workspace_id: authPayload.active_workspace.id,
          submitted_url: "http://paypal.com.verify-account.tk/login",
          normalized_url: "http://paypal.com.verify-account.tk/login",
          registered_domain: "verify-account.tk",
          risk_score: 72,
          classification: "malicious",
          has_https: false,
          is_shortener: false,
          domain_age_days: null,
          domain_registrar: null,
          rdap_status: "unavailable",
          network_status: "skipped",
          lexical_features: {
            url_length: 41,
            host_length: 28,
            path_length: 6,
            query_length: 0,
            subdomain_count: 2,
            hyphen_count: 1,
            digit_count: 0,
            special_char_count: 0,
            domain_entropy: 3.4,
            path_entropy: 2.5,
            has_https: false,
            has_ip_literal: false,
            has_punycode: false,
            has_userinfo: false,
            has_non_standard_port: false,
            is_shortener: false,
            has_suspicious_tld: true,
            has_executable_extension: false,
            phishing_keyword_hits: ["login", "verify"],
            brand_impersonation_hits: ["paypal"],
          },
          indicators: [
            {
              code: "brand_impersonation",
              label: "Potential Brand Impersonation",
              category: "lexical",
              severity: "high",
              weight: 28,
              evidence: "paypal",
              detail: "References protected brand outside official domain.",
            },
          ],
          redirect_chain: [],
          ml_prediction: {
            status: "pending_phase_6",
            probability: null,
            model_version: null,
            summary: "Supervised URL ML classifier activates in Phase 6.",
          },
          intel_verification: {
            verdict: "unavailable",
            confirmed_malicious: false,
            detections: 0,
            summary: "External threat intel keys not configured.",
            providers: [],
          },
          explanation: "Flagged phishing patterns.",
          recommended_action: "Do not open this URL.",
          created_at: "2026-12-05T12:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/settings/audit-logs")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "55555555-5555-5555-5555-555555555555",
              workspace_id: authPayload.active_workspace.id,
              actor_user_id: authPayload.user.id,
              actor_email: "olivia@acme.sec",
              action: "auth.login",
              resource_type: "user_session",
              resource_id: "33333333-3333-3333-3333-333333333333",
              ip_address: "127.0.0.1",
              user_agent: "Vitest",
              status: "success",
              details: {},
              created_at: "2026-12-05T12:00:00Z",
            },
          ],
          pagination: { page: 1, page_size: 15, total_items: 1, total_pages: 1 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    return new Response(JSON.stringify({}), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });
}

beforeEach(() => {
  tokenStorage.clear();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ShadowTrace Phase 2 Auth & Workspace Shell", () => {
  it("renders sign-in screen when unauthenticated and handles backend outage", async () => {
    mockBackendFetch({ failSystem: true });
    render(<App />);

    expect(await screen.findByText("Sign in to ShadowTrace")).toBeInTheDocument();
    expect(await screen.findByRole("alert")).toHaveTextContent("Backend Connection Unavailable");
    expect(screen.getByRole("button", { name: /Retry Connection/i })).toBeInTheDocument();
  });

  it("authenticates user, renders all 9 navigation sections, and supports sign out", async () => {
    mockBackendFetch();
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("Sign in to ShadowTrace");
    await user.type(screen.getByLabelText(/Email Address/i), "olivia@acme.sec");
    await user.type(screen.getByLabelText(/^Password$/i), "ShadowTrace#2026");
    await user.click(screen.getByRole("button", { name: /^Sign In$/i }));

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

    await user.click(screen.getByRole("button", { name: /File Analyzer/i }));
    expect(await screen.findByText("POST /api/analyze/file")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Back to Overview/i }));
    await waitFor(() => {
      expect(screen.getByText("Platform Foundation & Runtime Telemetry")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /URL Analyzer/i }));
    const urlInput = await screen.findByLabelText(/URL to analyze/i);
    await user.type(urlInput, "http://paypal.com.verify-account.tk/login");
    await user.click(screen.getByRole("button", { name: /Analyze URL/i }));
    expect(await screen.findByText(/MALICIOUS · 72\/100/i)).toBeInTheDocument();
    expect(screen.getByText("Potential Brand Impersonation")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Sign out/i }));
    expect(await screen.findByText("Sign in to ShadowTrace")).toBeInTheDocument();
  });

  it("renders Settings RBAC, sessions, and audit logs for owner and restricts audit logs for analyst", async () => {
    mockBackendFetch({ role: "owner" });
    tokenStorage.setSession("access.jwt.token", "refresh.jwt.token", SAMPLE_AUTH_RESPONSE.active_workspace.id);
    const user = userEvent.setup();
    const { unmount } = render(<App />);

    await screen.findByText("Platform Foundation & Runtime Telemetry");
    await user.click(screen.getByRole("button", { name: /^Settings$/i }));

    expect(await screen.findByText("Workspace, RBAC & Session Security")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Sessions/i }));
    expect(await screen.findByText("Chrome on Windows")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Audit Logs/i }));
    expect(await screen.findByText("auth.login")).toBeInTheDocument();

    unmount();
    vi.restoreAllMocks();

    mockBackendFetch({ role: "analyst" });
    tokenStorage.setSession("access.jwt.token", "refresh.jwt.token", SAMPLE_AUTH_RESPONSE.active_workspace.id);
    render(<App />);

    await screen.findByText("Platform Foundation & Runtime Telemetry");
    await user.click(screen.getByRole("button", { name: /^Settings$/i }));
    await user.click(await screen.findByRole("button", { name: /Audit Logs/i }));
    expect(await screen.findByText("Owner or Admin Role Required")).toBeInTheDocument();
  });
});
