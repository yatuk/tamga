import { beforeEach, describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { createElement } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { server } from "@/__mocks__/server";
import { ADMIN_KEY_STORAGE } from "@/hooks/useAdminKey";
import { byFamily, Overview, percent } from "./overview";

/**
 * The Overview opens with the figure and, beside it, the latest stopped
 * requests, each a way into the queue. What was found is grouped by the
 * scanner family it belongs to, and the proxy's own state sits lower down.
 */

const STATS = {
  total_requests: 48_906,
  blocked_requests: 312,
  redacted_requests: 1_284,
  routed_requests: 57,
  warned_requests: 0,
  passed_requests: 47_253,
  top_providers: {},
  top_finding_types: {},
  top_categories: { instruction_override: 214, tc_kimlik: 486, tainted_tool_call: 9, credit_card: 371, jailbreak: 61 },
  scanner_latency_avg_ms: 7,
};

const STOPPED = {
  request_id: "7f3a9c2e-1b4d-4c8a-9e21-5d0b6a3f8e17",
  action: "BLOCK",
  provider: "anthropic",
  model: "claude-sonnet-5-6",
  event_type: "request_blocked",
  findings: [{ type: "tool_provenance", category: "tainted_tool_call", severity: "critical", confidence: 0.96, match: "remote_exec", role: "tool" }],
  findings_count: 3,
  timestamp: new Date(Date.UTC(2026, 11, 23, 11, 2, 11)).toISOString(),
};

function show(stats: object = STATS, stopped: object = STOPPED) {
  localStorage.setItem(ADMIN_KEY_STORAGE, "test-key");
  server.use(
    http.get("*/api/v1/stats", () => HttpResponse.json(stats)),
    http.get("*/api/v1/events", () => HttpResponse.json({ events: [stopped], total: 312 })),
  );
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(createElement(QueryClientProvider, { client: qc }, createElement(Overview)));
}

beforeEach(() => {
  localStorage.clear();
});

describe("percent", () => {
  it("keeps one decimal below 10%, so a small share is not rounded up to a whole one", () => {
    expect(percent(312, 48_906)).toBe("0.6%");
    expect(percent(1_341, 48_906)).toBe("2.7%");
    expect(percent(47_253, 48_906)).toBe("97%");
    expect(percent(0, 10)).toBe("0%");
    expect(percent(5, 0)).toBe("0%");
  });
});

describe("byFamily", () => {
  it("groups the categories by scanner family, attacks first, each group largest first", () => {
    const groups = byFamily(STATS.top_categories);
    expect(groups.map((g) => [g.family, g.total])).toEqual([
      ["injection", 275],
      ["tool_provenance", 9],
      ["pii", 857],
    ]);
    expect(groups[2].rows.map(([c]) => c)).toEqual(["tc_kimlik", "credit_card"]);
  });
});

describe("the Overview", { timeout: 20_000 }, () => {
  it("lists the latest stopped requests beside the figure, each one opening the request in Incidents", async () => {
    show();
    const link = await screen.findByRole("link", { name: /^High-risk tool call after untrusted tool content, stopped at/ });
    expect(link).toHaveAttribute("href", "/dashboard/security?request_id=7f3a9c2e-1b4d-4c8a-9e21-5d0b6a3f8e17");
    expect(within(link).getByText("and 2 more")).toBeInTheDocument();
    expect(screen.getByText(/^The latest 1 of 312 stopped in the last 7 days\./)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the queue" })).toHaveAttribute("href", "/dashboard/security?action=BLOCK");
  });

  it("says a small stopped share with its decimal", async () => {
    show();
    expect(await screen.findByText("Stopped, 0.6%")).toBeInTheDocument();
    expect(screen.getByText("Redacted or routed, 2.7%")).toBeInTheDocument();
  });

  it("says how many were stopped at the answer, and does not call those stopped before a provider", async () => {
    const { container } = show({ ...STATS, answer_blocked_requests: 12 });
    await screen.findByText("Stopped, 0.6%");
    expect(container.querySelector(".t-statement")).toHaveTextContent("of 48,906 requests were stopped: 300 before reaching a provider, 12 at the answer.");
    expect(screen.queryByText(/stopped before they reached a provider/)).toBeNull();
  });

  it("says it too when every one was stopped at the answer", async () => {
    const { container } = show({ ...STATS, blocked_requests: 1, answer_blocked_requests: 1 });
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    await screen.findByText(/^Stopped, /);
    expect(container.querySelector(".t-statement")).toHaveTextContent("of 48,906 requests was stopped at the answer, after it reached a provider.");
  });

  it("does not call a stripped, warned or logged request passed", async () => {
    const { container } = show({ ...STATS, total_requests: 100, blocked_requests: 10, redacted_requests: 20, routed_requests: 5, stripped_requests: 15, warned_requests: 13, logged_requests: 7, passed_requests: 30 });
    expect(await screen.findByText("Redacted, stripped or routed, 40%")).toBeInTheDocument();
    expect(screen.getByText("Recorded, 20%")).toBeInTheDocument();
    expect(screen.getByText("Passed, 30%")).toBeInTheDocument();
    const statement = container.querySelector(".t-statement");
    expect(statement).toHaveTextContent("15 had a whole text stripped out.");
    expect(statement).toHaveTextContent("20 were let through and recorded.");
    expect(statement).toHaveTextContent("30 passed untouched.");
  });

  it("names a stopped answer by what was found in the answer", async () => {
    show(STATS, {
      ...STOPPED,
      action: "PASS",
      output_action: "BLOCK",
      outcome: "BLOCK",
      event_type: "request_scanned",
      findings: [],
      findings_count: 0,
      output_findings: [{ type: "tool_provenance", category: "tainted_tool_call", severity: "critical", confidence: 0.9, match: "remote_exec" }],
    });
    const link = await screen.findByRole("link", { name: /^High-risk tool call after untrusted tool content, answer stopped at/ });
    expect(within(link).getByText("in the answer")).toBeInTheDocument();
  });

  it("groups what was found by scanner family, each with its total", async () => {
    show();
    expect(await screen.findByRole("heading", { level: 3, name: "Prompt injection, 275" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 3, name: "Personal data, 857" })).toBeInTheDocument();
    const pii = screen.getByRole("table", { name: "Personal data" });
    expect(within(pii).getAllByRole("row").slice(1).map((r) => r.querySelector("td")?.textContent)).toEqual(["TC identity number", "Card number"]);
  });

  it("keeps the proxy's state as facts in a section of its own", async () => {
    show();
    expect(await screen.findByRole("heading", { level: 2, name: "The proxy now" })).toBeInTheDocument();
    const facts = document.querySelector("#proxy")!.closest("section")!.querySelector(".t-facts");
    expect(facts).not.toBeNull();
    expect(within(facts as HTMLElement).getByText("Scan time, median")).toBeInTheDocument();
  });
});
