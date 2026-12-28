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
    posture_score: 88,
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
        posture_score: 88,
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

    if (
      options?.failSystem &&
      (url.endsWith("/health") || url.endsWith("/ready") || url.endsWith("/system/architecture"))
    ) {
      throw new TypeError("Network unreachable");
    }

    if (url.endsWith("/health")) {
      return new Response(
        JSON.stringify({
          status: "ok",
          app: "ShadowTrace",
          version: "0.1.0",
          environment: "test",
          phase: "Phase 10: Complete Threat Intelligence Platform",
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
          current_phase: 10,
          phase_name: "Full Platform Operational",
          security_controls: ["Argon2id credential hashing & JWT refresh rotation"],
          modules: [
            {
              id: "overview",
              name: "Overview & Posture Console",
              route_prefix: "/api/dashboard/overview",
              target_phase: 7,
              status: "active",
              summary: "Overview active",
            },
            {
              id: "url-analyzer",
              name: "Intelligent URL Threat Analyzer",
              route_prefix: "/api/analyze/url",
              target_phase: 3,
              status: "active",
              summary: "URL phishing inspection",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/dashboard/overview")) {
      return new Response(
        JSON.stringify({
          workspace_id: authPayload.active_workspace.id,
          window_start: "2026-11-22",
          window_end: "2026-12-05",
          posture_score: 88,
          posture_grade: "Strong",
          posture_factors: ["-12 pts: 1 open high-severity incident"],
          module_counts: {
            url_scans: 2,
            file_scans: 1,
            email_scans: 1,
            login_events: 21,
            anomalous_logins: 8,
            total_iocs: 4,
            confirmed_malicious_iocs: 1,
            open_incidents: 1,
            unread_notifications: 1,
          },
          classification_totals: { benign: 2, suspicious: 1, malicious: 1 },
          severity_distribution: { low: 0, medium: 1, high: 2, critical: 1 },
          activity_trend: [
            { date: "2026-12-05", url: 2, file: 1, email: 1, login_anomalies: 8 },
          ],
          event_distribution: [
            { category: "url", label: "URL Scans", count: 2 },
            { category: "file", label: "File Scans", count: 1 },
            { category: "email", label: "Email Scans", count: 1 },
            { category: "login_anomalies", label: "Login Anomalies", count: 8 },
            { category: "ioc", label: "Active IOCs", count: 4 },
            { category: "incident", label: "Incidents", count: 1 },
          ],
          engagement_metrics: {
            total_scans_in_window: 4,
            previous_window_scans: 2,
            activity_delta_pct: 100.0,
            active_operators_in_window: 1,
            total_workspace_members: 2,
            avg_risk_score: 54.5,
            flagged_verdict_rate_pct: 50.0,
            resolution_rate_pct: 50.0,
            scans_per_operator: [
              {
                user_id: authPayload.user.id,
                full_name: authPayload.user.full_name,
                email: authPayload.user.email,
                scan_count: 4,
              },
            ],
          },
          recent_incidents: [],
          recent_iocs: [],
          ml_models: {
            url_classifier: {
              status: "active",
              feature_count: 20,
              metrics: { model_version: "url-xgb-v1.0.0" },
            },
            login_anomaly_detector: {
              status: "active",
              metrics: { model_version: "login-iforest-v1.0.0" },
            },
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/system/health-metrics")) {
      return new Response(
        JSON.stringify({
          status: "healthy",
          environment: "test",
          version: "0.1.0",
          database: { status: "healthy", driver: "sqlite+aiosqlite", latency_ms: 1.4, detail: null },
          redis: { status: "not_configured", detail: "In-memory fallback" },
          ml_models: {},
          worker: { enabled: false, running: false, sweeps_completed: 0, last_error: null },
          telemetry: {
            started_at: "2026-12-05T10:00:00Z",
            uptime_seconds: 3665,
            total_requests: 142,
            status_breakdown: { "2xx": 139, "3xx": 0, "4xx": 3, "5xx": 0 },
            error_rate_pct: 2.11,
            server_error_rate_pct: 0,
            latency_ms: { avg: 14.2, p50: 9.8, p95: 38.5, sample_count: 142 },
            recent_errors_accessible: role === "owner",
            recent_errors:
              role === "owner"
                ? [
                    {
                      timestamp: "2026-12-05T11:55:00Z",
                      request_id: "req-test-404",
                      method: "GET",
                      path: "/api/incidents/missing",
                      status_code: 404,
                      latency_ms: 4.2,
                    },
                  ]
                : [],
          },
          timestamp: "2026-12-05T12:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/auth/preferences")) {
      return new Response(
        JSON.stringify({
          job_title: "Lead Security Analyst",
          timezone: "UTC",
          theme: "dark",
          default_dashboard_days: 14,
          live_telemetry_enabled: true,
          notify_min_severity: "info",
          compact_tables: false,
          dashboard_widgets: [
            { id: "kpi_strip", label: "Security Telemetry KPIs", enabled: true },
            { id: "activity_trends", label: "Activity Trends & Severity", enabled: true },
            {
              id: "engagement_distribution",
              label: "Engagement & Event Distribution",
              enabled: true,
            },
            { id: "verdict_launchpad", label: "Verdict Breakdown & Quick Triage", enabled: true },
            { id: "recent_activity", label: "Recent Incidents & IOCs", enabled: true },
            { id: "recent_records", label: "Recently Accessed Records", enabled: true },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/activity/recent-records")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "rec-1",
              entity_type: "incident",
              entity_id: "88888888-8888-8888-8888-888888888888",
              title: "Cross-Module Phishing Infrastructure: verify-account.tk",
              subtitle: "Status open · Risk 82/100",
              verdict_or_severity: "high",
              accessed_at: "2026-12-05T12:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/activity?")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "incident:88888888-8888-8888-8888-888888888888",
              entity_type: "incident",
              entity_id: "88888888-8888-8888-8888-888888888888",
              title: "Cross-Module Phishing Infrastructure: verify-account.tk",
              detail: "Status open · Risk 82/100 · 2 linked IOC(s)",
              verdict_or_severity: "high",
              risk_level: "high",
              actor_email: "olivia@acme.sec",
              timestamp: "2026-12-05T12:00:00Z",
            },
          ],
          counts_by_category: {
            url: 0,
            file: 0,
            email: 0,
            login: 0,
            ioc: 0,
            incident: 1,
            audit: 0,
          },
          pagination: { page: 1, page_size: 20, total_items: 1, total_pages: 1 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/search/history")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "sh-1",
              query: "verify-account.tk",
              scope: "global",
              result_count: 2,
              created_at: "2026-12-05T12:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/search?")) {
      return new Response(
        JSON.stringify({
          query: "verify-account",
          total_matches: 1,
          matches_by_module: { ioc: 1, incident: 0, url: 0, file: 0, email: 0, login: 0 },
          matches: [
            {
              module: "ioc",
              record_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
              title: "[DOMAIN] verify-account.tk",
              subtitle: "phishing_infrastructure · source=static_heuristic",
              verdict_or_severity: "critical",
              timestamp: "2026-12-05T12:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/notifications") && !url.includes("/read")) {
      return new Response(
        JSON.stringify({
          unread_count: 1,
          items: [
            {
              id: "99999999-9999-9999-9999-999999999999",
              workspace_id: authPayload.active_workspace.id,
              incident_id: "88888888-8888-8888-8888-888888888888",
              title: "New HIGH Incident: Phishing Infrastructure",
              message: "Correlated malicious activity on verify-account.tk",
              severity: "high",
              category: "incident_correlation",
              is_read: false,
              read_at: null,
              created_at: "2026-12-05T12:00:00Z",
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

    if (url.endsWith("/analyze/url/batch")) {
      return new Response(
        JSON.stringify({
          total_submitted: 2,
          analyzed_count: 2,
          benign_count: 1,
          suspicious_count: 0,
          malicious_count: 1,
          results: [
            {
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
              indicators: [],
              redirect_chain: [],
              ml_prediction: {
                status: "active",
                probability: 0.94,
                model_version: "url-xgb-v1.0.0",
                summary: "Model url-xgb-v1.0.0 predicted 94.00% phishing probability.",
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
            },
          ],
          errors: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/analyze/url/history")) {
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
            status: "active",
            probability: 0.94,
            model_version: "url-xgb-v1.0.0",
            summary: "Model url-xgb-v1.0.0 predicted 94.00% phishing probability.",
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

    if (url.includes("/analyze/file/history")) {
      return new Response(
        JSON.stringify({
          items: [],
          pagination: { page: 1, page_size: 8, total_items: 0, total_pages: 0 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/analyze/file")) {
      return new Response(
        JSON.stringify({
          id: "77777777-7777-7777-7777-777777777771",
          workspace_id: authPayload.active_workspace.id,
          original_filename: "invoice.pdf.exe",
          sanitized_filename: "invoice.pdf.exe",
          declared_extension: ".exe",
          detected_mime: "application/vnd.microsoft.portable-executable",
          magic_type: "PE/COFF Windows Executable (MZ)",
          file_size_bytes: 58,
          sha256_hash: "a".repeat(64),
          md5_hash: "b".repeat(32),
          risk_score: 88,
          classification: "malicious",
          metadata_summary: {
            shannon_entropy: 4.5,
            extension_magic_mismatch: false,
            double_extension_detected: true,
            has_unicode_bidi_override: false,
            executable_format: true,
            script_indicators: ["powershell_encoded"],
            embedded_urls: [],
            archive_entry_count: null,
            archive_suspicious_entries: [],
            archive_encrypted: false,
            macro_indicators: [],
            extra: {},
          },
          indicators: [
            {
              code: "double_extension_spoof",
              label: "Double-Extension Filename Masquerading",
              category: "spoofing",
              severity: "high",
              weight: 32,
              evidence: "declared=.exe",
              detail: "Filename chains a benign document extension before an executable.",
            },
          ],
          intel_verification: {
            verdict: "unavailable",
            confirmed_malicious: false,
            detections: 0,
            summary: "Hash intel unconfigured.",
            providers: [],
          },
          explanation: "Spoofed executable detected.",
          recommended_action: "Quarantine immediately.",
          created_at: "2026-12-05T12:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/analyze/email/history")) {
      return new Response(
        JSON.stringify({
          items: [],
          pagination: { page: 1, page_size: 8, total_items: 0, total_pages: 0 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/analyze/email")) {
      return new Response(
        JSON.stringify({
          id: "77777777-7777-7777-7777-777777777772",
          workspace_id: authPayload.active_workspace.id,
          source_type: "paste",
          sender_display_name: "PayPal Security Center",
          sender_email: "alerts@mail-verify-portal.tk",
          reply_to_email: "billing-recovery@proton.me",
          return_path: "bounce@untrusted-relay.xyz",
          subject: "URGENT: Your PayPal account is suspended",
          spf_status: "fail",
          dkim_status: "fail",
          dmarc_status: "fail",
          extracted_urls: ["http://paypal.com.verify-account.tk/login/confirm"],
          url_findings: [
            {
              url: "http://paypal.com.verify-account.tk/login/confirm",
              registered_domain: "verify-account.tk",
              risk_hint: "malicious",
              deceptive_anchor_text: "https://www.paypal.com/security/verify",
              reasons: ["Deceptive link text"],
            },
          ],
          attachment_mentions: ["invoice_statement.pdf.exe"],
          risk_score: 95,
          classification: "malicious",
          indicators: [
            {
              code: "deceptive_anchor_links",
              label: "Deceptive Hyperlink Text vs Destination",
              category: "links",
              severity: "critical",
              weight: 35,
              evidence: "http://paypal.com.verify-account.tk/login/confirm",
              detail: "Displays paypal.com while routing elsewhere.",
            },
          ],
          explanation: "High-confidence email spoofing lure.",
          recommended_action: "Quarantine message and block sender.",
          created_at: "2026-12-05T12:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/analyze/login-logs/events")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "77777777-7777-7777-7777-777777777774",
              import_batch_id: "77777777-7777-7777-7777-777777777773",
              event_timestamp: "2026-12-05T02:14:01Z",
              username: "alice.morgan@acme.sec",
              source_ip: "185.220.101.45",
              country_code: "RU",
              city: "Moscow",
              user_agent: "python-requests/2.32",
              status: "failed",
              failure_reason: "invalid_password",
              anomaly_score: 0.91,
              is_anomalous: true,
              model_version: "login-iforest-v1.0.0",
              anomaly_reasons: ["Impossible travel: Moscow to Tokyo within 6 hours"],
              created_at: "2026-12-05T12:00:00Z",
            },
          ],
          pagination: { page: 1, page_size: 10, total_items: 1, total_pages: 1 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/analyze/login-logs/batches")) {
      return new Response(JSON.stringify({ batches: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.endsWith("/analyze/login-logs")) {
      return new Response(
        JSON.stringify({
          batch: {
            import_batch_id: "77777777-7777-7777-7777-777777777773",
            total_events: 13,
            anomalous_events: 9,
            failed_events: 10,
            unique_users: 5,
            unique_ips: 5,
            model_version: "login-iforest-v1.0.0",
            max_anomaly_score: 0.91,
            created_at: "2026-12-05T12:00:00Z",
          },
          events: [
            {
              id: "77777777-7777-7777-7777-777777777774",
              import_batch_id: "77777777-7777-7777-7777-777777777773",
              event_timestamp: "2026-12-05T02:14:01Z",
              username: "alice.morgan@acme.sec",
              source_ip: "185.220.101.45",
              country_code: "RU",
              city: "Moscow",
              user_agent: "python-requests/2.32",
              status: "failed",
              failure_reason: "invalid_password",
              anomaly_score: 0.91,
              is_anomalous: true,
              model_version: "login-iforest-v1.0.0",
              anomaly_reasons: ["Brute-force burst: 6 attempts from 185.220.101.45 within 15 minutes"],
              created_at: "2026-12-05T12:00:00Z",
            },
          ],
          explanation: "Detected 9 anomalous login events.",
          recommended_action: "Reset passwords and block abusive IPs.",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/threats/lookup")) {
      return new Response(
        JSON.stringify({
          query: "verify-account.tk",
          total_matches: 2,
          matches_by_module: { ioc: 1, incident: 1, url: 0, file: 0, email: 0, login: 0 },
          matches: [
            {
              module: "ioc",
              record_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
              title: "[DOMAIN] verify-account.tk",
              subtitle: "phishing_infrastructure · source=static_heuristic",
              severity_or_verdict: "critical",
              timestamp: "2026-12-05T12:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/threats/import")) {
      return new Response(
        JSON.stringify({
          imported_count: 3,
          skipped_count: 0,
          skipped_values: [],
          indicators: [],
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/threats/graph")) {
      return new Response(
        JSON.stringify({
          nodes: [
            {
              id: `ws:${authPayload.active_workspace.id}`,
              label: "Acme SecOps",
              node_type: "workspace",
              subtype: "business",
              severity: "info",
              risk_score: 88,
            },
            {
              id: "ioc:1",
              label: "verify-account.tk",
              node_type: "ioc",
              subtype: "domain",
              severity: "critical",
              risk_score: 92,
            },
          ],
          edges: [
            {
              source: `ws:${authPayload.active_workspace.id}`,
              target: "ioc:1",
              relation: "workspace_ioc",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/threats?") || url.endsWith("/threats")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
              workspace_id: authPayload.active_workspace.id,
              ioc_type: "domain",
              ioc_value: "verify-account.tk",
              category: "phishing_infrastructure",
              severity: "critical",
              confidence: 0.92,
              source: "static_heuristic",
              is_confirmed_malicious: false,
              tags: ["phishing"],
              notes: null,
              first_seen_at: "2026-12-05T12:00:00Z",
              last_seen_at: "2026-12-05T12:00:00Z",
            },
          ],
          pagination: { page: 1, page_size: 12, total_items: 1, total_pages: 1 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.match(/\/incidents\/[^/?]+\/iocs/) || url.match(/\/incidents\/[^/?]+$/)) {
      return new Response(
        JSON.stringify({
          id: "88888888-8888-8888-8888-888888888888",
          workspace_id: authPayload.active_workspace.id,
          title: "Cross-Module Phishing Infrastructure: verify-account.tk",
          description: "Correlated URL and Email phishing activity.",
          severity: "high",
          status: "open",
          correlation_key: "domain:verify-account.tk",
          risk_score: 82,
          linked_ioc_count: 1,
          recommendations: ["Block verify-account.tk across DNS and email gateway."],
          created_at: "2026-12-05T12:00:00Z",
          updated_at: "2026-12-05T12:00:00Z",
          resolved_at: null,
          evidence: { domain: "verify-account.tk" },
          linked_iocs: [
            {
              indicator_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
              ioc_type: "domain",
              ioc_value: "verify-account.tk",
              severity: "critical",
              is_confirmed_malicious: true,
              link_reason: "Linked during analyst investigation",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/incidents")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "88888888-8888-8888-8888-888888888888",
              workspace_id: authPayload.active_workspace.id,
              title: "Cross-Module Phishing Infrastructure: verify-account.tk",
              description: "Correlated URL and Email phishing activity.",
              severity: "high",
              status: "open",
              correlation_key: "domain:verify-account.tk",
              risk_score: 82,
              linked_ioc_count: 2,
              recommendations: ["Block verify-account.tk across DNS and email gateway."],
              created_at: "2026-12-05T12:00:00Z",
              updated_at: "2026-12-05T12:00:00Z",
              resolved_at: null,
            },
          ],
          pagination: { page: 1, page_size: 15, total_items: 1, total_pages: 1 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/assistant/chat")) {
      return new Response(
        JSON.stringify({
          reply: "Grounded Workspace Assessment: 1 open high-severity incident on verify-account.tk.",
          mode: "deterministic_fallback",
          model: "shadowtrace-rule-engine-v1",
          grounded_context_type: "workspace",
          grounded_context_id: authPayload.active_workspace.id,
          citations: [
            {
              record_type: "security_incident",
              record_id: "88888888-8888-8888-8888-888888888888",
              label: "Cross-Module Phishing Infrastructure",
              detail: "Correlated URL and Email phishing activity.",
            },
          ],
          recommended_steps: ["Block domain verify-account.tk"],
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

describe("ShadowTrace Full Platform Integration UI", () => {
  it("renders sign-in screen when unauthenticated and handles backend outage", async () => {
    mockBackendFetch({ failSystem: true });
    render(<App />);

    expect(await screen.findByText("Sign in to ShadowTrace")).toBeInTheDocument();
    expect(await screen.findByRole("alert")).toHaveTextContent("Backend Connection Unavailable");
    expect(screen.getByRole("button", { name: /Retry Connection/i })).toBeInTheDocument();
  });

  it("authenticates user and exercises all 9 active workspaces cleanly", async () => {
    mockBackendFetch();
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("Sign in to ShadowTrace");
    await user.type(screen.getByLabelText(/Email Address/i), "olivia@acme.sec");
    await user.type(screen.getByLabelText(/^Password$/i), "ShadowTrace#2026");
    await user.click(screen.getByRole("button", { name: /^Sign In$/i }));

    expect(await screen.findByText("Platform Foundation & Runtime Telemetry")).toBeInTheDocument();
    expect(screen.getByText("API Ready")).toBeInTheDocument();
    expect(screen.getByText("88")).toBeInTheDocument();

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

    // Notification Center popover
    await user.click(screen.getByRole("button", { name: /Notifications/i }));
    expect(await screen.findByText("New HIGH Incident: Phishing Infrastructure")).toBeInTheDocument();

    // URL Analyzer
    await user.click(screen.getByRole("button", { name: /URL Analyzer/i }));
    const urlInput = await screen.findByLabelText(/URL to analyze/i);
    await user.type(urlInput, "http://paypal.com.verify-account.tk/login");
    await user.click(screen.getByRole("button", { name: /Analyze URL/i }));
    expect(await screen.findByText(/MALICIOUS · 72\/100/i)).toBeInTheDocument();

    // File Analyzer
    await user.click(screen.getByRole("button", { name: /File Analyzer/i }));
    await user.click(await screen.findByRole("button", { name: /Test Spoofed MZ/i }));
    expect(await screen.findByText(/Double-Extension Filename Masquerading/i)).toBeInTheDocument();

    // Email Intelligence
    await user.click(screen.getByRole("button", { name: /Email Intelligence/i }));
    await user.click(await screen.findByRole("button", { name: /Phishing Spoof Lure/i }));
    await user.click(screen.getByRole("button", { name: /Analyze Email/i }));
    expect(await screen.findByText(/Deceptive Hyperlink Text vs Destination/i)).toBeInTheDocument();

    // Login Monitoring
    await user.click(screen.getByRole("button", { name: /Login Monitoring/i }));
    await user.click(await screen.findByRole("button", { name: /Run Sample Attack CSV/i }));
    expect(
      await screen.findByText(/Brute-force burst: 6 attempts from 185\.220\.101\.45/i),
    ).toBeInTheDocument();

    // Threat Intelligence
    await user.click(screen.getByRole("button", { name: /Threat Intelligence/i }));
    expect(await screen.findByText("verify-account.tk")).toBeInTheDocument();

    // AI Security Assistant
    await user.click(screen.getByRole("button", { name: /AI Security Assistant/i }));
    await user.type(await screen.findByLabelText(/Ask AI Security Assistant/i), "Explain risk");
    await user.click(screen.getByRole("button", { name: /^Send$/i }));
    expect(
      await screen.findByText(/Grounded Workspace Assessment: 1 open high-severity incident/i),
    ).toBeInTheDocument();

    // Incident Reports
    await user.click(screen.getByRole("button", { name: /Incident Reports/i }));
    expect(
      await screen.findByText("Cross-Module Phishing Infrastructure: verify-account.tk"),
    ).toBeInTheDocument();

    // Sign out
    await user.click(screen.getByRole("button", { name: /Sign out/i }));
    expect(await screen.findByText("Sign in to ShadowTrace")).toBeInTheDocument();
  });

  it("renders Settings RBAC, sessions, and audit logs for owner and restricts audit logs for analyst", async () => {
    mockBackendFetch({ role: "owner" });
    tokenStorage.setSession(
      "access.jwt.token",
      "refresh.jwt.token",
      SAMPLE_AUTH_RESPONSE.active_workspace.id,
    );
    const user = userEvent.setup();
    const { unmount } = render(<App />);

    await screen.findByText("Platform Foundation & Runtime Telemetry");
    await user.click(screen.getByRole("button", { name: /^Settings$/i }));

    expect(await screen.findByText("Workspace, RBAC & Session Security")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Sessions/i }));
    expect(await screen.findByText("Chrome on Windows")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Audit Logs/i }));
    await waitFor(() => {
      expect(screen.getByText("auth.login")).toBeInTheDocument();
    });

    unmount();
    vi.restoreAllMocks();

    mockBackendFetch({ role: "analyst" });
    tokenStorage.setSession(
      "access.jwt.token",
      "refresh.jwt.token",
      SAMPLE_AUTH_RESPONSE.active_workspace.id,
    );
    render(<App />);

    await screen.findByText("Platform Foundation & Runtime Telemetry");
    await user.click(screen.getByRole("button", { name: /^Settings$/i }));
    await user.click(await screen.findByRole("button", { name: /Audit Logs/i }));
    expect(await screen.findByText("Owner or Admin Role Required")).toBeInTheDocument();
  });

  it("supports batch URL scan, threat pivot lookup, bulk IOC import, and Ask AI deep-linking", async () => {
    mockBackendFetch({ role: "owner" });
    tokenStorage.setSession(
      "access.jwt.token",
      "refresh.jwt.token",
      SAMPLE_AUTH_RESPONSE.active_workspace.id,
    );
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("Platform Foundation & Runtime Telemetry");

    // Batch URL Scan
    await user.click(screen.getByRole("button", { name: /URL Analyzer/i }));
    await user.click(await screen.findByRole("button", { name: /Batch Scan/i }));
    await user.click(screen.getByRole("button", { name: /Load Sample Batch/i }));
    await user.click(screen.getByRole("button", { name: /Run Batch Scan/i }));
    expect(await screen.findByText(/Batch Inspection Summary/i)).toBeInTheDocument();

    // Threat Intelligence: Bulk Import & Cross-Module Pivot Lookup
    await user.click(screen.getByRole("button", { name: /Threat Intelligence/i }));
    await user.click(await screen.findByRole("button", { name: /Bulk Import/i }));
    await user.click(screen.getByRole("button", { name: /Load Sample Feed/i }));
    await user.click(screen.getByRole("button", { name: /Import IOCs/i }));
    expect(await screen.findByText(/Bulk import complete: 3 indicator/i)).toBeInTheDocument();

    const lookupBox = screen.getByLabelText(/Cross-module lookup query/i);
    await user.type(lookupBox, "verify-account.tk");
    await user.click(screen.getByRole("button", { name: /Run Lookup/i }));
    expect(await screen.findByText(/\[DOMAIN\] verify-account\.tk/i)).toBeInTheDocument();

    // Incident Reports: inspect details and pivot via Ask AI
    await user.click(screen.getByRole("button", { name: /Incident Reports/i }));
    await user.click(await screen.findByRole("button", { name: /^Details$/i }));
    expect(await screen.findByText(/Linked Threat Indicators \(1\)/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Ask AI/i }));
    expect(await screen.findByLabelText(/Grounding context type/i)).toHaveValue("incident");
  });

  it("renders Investigation Timeline and manages Evidence Vault bookmarks and case notes", async () => {
    mockBackendFetch({ role: "owner" });
    tokenStorage.setSession(
      "access.jwt.token",
      "refresh.jwt.token",
      SAMPLE_AUTH_RESPONSE.active_workspace.id,
    );
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("Platform Foundation & Runtime Telemetry");

    // Switch Overview tab to Investigation Timeline
    await user.click(screen.getByRole("tab", { name: /Investigation Timeline/i }));
    expect(await screen.findByText("Digital Investigation Timeline")).toBeInTheDocument();
    expect(
      await screen.findByText("Cross-Module Phishing Infrastructure: verify-account.tk"),
    ).toBeInTheDocument();

    // Bookmark an incident from Incident Reports and inspect in Evidence Vault Drawer
    await user.click(screen.getByRole("button", { name: /Incident Reports/i }));
    await user.click(await screen.findByRole("button", { name: /^Details$/i }));
    await user.click(await screen.findByRole("button", { name: /^Bookmark$/i }));
    expect(await screen.findByRole("button", { name: /^Bookmarked$/i })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Evidence Vault/i }));
    expect(await screen.findByText("Evidence Management Vault")).toBeInTheDocument();
    const noteBox = await screen.findByPlaceholderText(/Record analyst observations/i);
    await user.type(noteBox, "Confirmed phishing redirect cluster");
    expect(noteBox).toHaveValue("Confirmed phishing redirect cluster");
  });

  it("supports customizable dashboard widgets, system health telemetry, global search, and confirmation dialogs", async () => {
    mockBackendFetch({ role: "owner" });
    tokenStorage.setSession(
      "access.jwt.token",
      "refresh.jwt.token",
      SAMPLE_AUTH_RESPONSE.active_workspace.id,
    );
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("Platform Foundation & Runtime Telemetry");

    // Engagement & Event Distribution widgets render real metrics
    expect(await screen.findByText("Operator Engagement & Resolution Metrics")).toBeInTheDocument();
    expect(screen.getByText("Event Distribution by Pipeline")).toBeInTheDocument();
    expect(screen.getByText("Recently Accessed Records")).toBeInTheDocument();

    // Customize dashboard widgets toggle
    await user.click(screen.getByRole("button", { name: /Customize Widgets/i }));
    expect(await screen.findByText("Dashboard Widget Layout")).toBeInTheDocument();

    // System Health & Diagnostics tab shows live p95 latency and sanitized API errors for owner
    await user.click(screen.getByRole("tab", { name: /System & Architecture/i }));
    expect(await screen.findByText(/38\.5ms p95/i)).toBeInTheDocument();
    expect(await screen.findByText(/GET \/api\/incidents\/missing/i)).toBeInTheDocument();

    // Global Search inside Command Palette surfaces live workspace matches
    await user.click(screen.getByRole("button", { name: /Quick command and IOC search/i }));
    const searchInput = await screen.findByPlaceholderText(/Type a module name or an IOC/i);
    await user.type(searchInput, "verify-account");
    expect(await screen.findByText(/\[DOMAIN\] verify-account\.tk/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Close modal/i }));

    // Confirmation dialog guards destructive IOC deletion
    await user.click(screen.getByRole("button", { name: /^Threat Intelligence$/i }));
    await user.click(await screen.findByRole("button", { name: /Delete IOC verify-account\.tk/i }));
    expect(await screen.findByText("Delete Threat Indicator")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Cancel$/i }));
  });
});
