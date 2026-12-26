import { beforeEach, describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createElement } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { server } from "@/__mocks__/server";
import { ADMIN_KEY_STORAGE } from "@/hooks/useAdminKey";
import { Incidents } from "./incidents";

/**
 * Every figure on the queue is the proxy's count of the whole window. The
 * rows are a page of at most 200, and the page says so when there are more:
 * it never counts its own rows and calls that the number of incidents.
 */

type Row = { request_id: string; action: string; provider: string; model: string; event_type: string; findings: unknown[]; findings_count: number; timestamp: string };

const row = (i: number, action: string): Row => ({
  request_id: `req-${action.toLowerCase()}-${String(i).padStart(4, "0")}`,
  action,
  provider: i % 2 ? "openai" : "anthropic",
  model: "m",
  event_type: action === "BLOCK" ? "request_blocked" : "request_scanned",
  findings: [],
  findings_count: 0,
  timestamp: new Date(Date.UTC(2026, 9, 11, 9, 0, 0) - i * 60_000).toISOString(),
});

/** What the proxy holds: far more than a page, of three kinds. */
const HELD = { BLOCK: 1_203, REDACT: 4_518, WARN: 31 };

/** The proxy's answer: the latest `limit` rows of the asked kinds, and its counts of all of them. */
function proxy(asked: string[] = []) {
  server.use(
    http.get("*/api/v1/events", ({ request }) => {
      const url = new URL(request.url);
      asked.push(url.search);
      const wanted = (url.searchParams.get("action") ?? "").split(",").filter(Boolean);
      const limit = Number(url.searchParams.get("limit") ?? "50");
      const kinds = (Object.keys(HELD) as (keyof typeof HELD)[]).filter((k) => wanted.includes(k));
      const action_counts = Object.fromEntries(kinds.map((k) => [k, HELD[k]]));
      const total = kinds.reduce((sum, k) => sum + HELD[k], 0);
      // The newest rows, the kinds mixed as they would arrive.
      const events = Array.from({ length: Math.min(limit, total) }, (_, i) => row(i, kinds[i % kinds.length]));
      return HttpResponse.json({ events, total, action_counts });
    }),
  );
  return asked;
}

function show() {
  localStorage.setItem(ADMIN_KEY_STORAGE, "test-key");
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(createElement(QueryClientProvider, { client: qc }, createElement(Incidents)));
}

beforeEach(() => {
  localStorage.clear();
});

describe("the incident queue", { timeout: 20_000 }, () => {
  it("asks the proxy for the requests it acted on, in a window it names", async () => {
    const asked = proxy();
    show();
    await screen.findByRole("table");
    const query = new URLSearchParams(asked[0]);
    // Not a page of every request, with the incidents picked out of it afterwards.
    expect(query.get("action")).toBe("BLOCK,ROUTE,REDACT,STRIP,WARN");
    expect(query.get("range")).toBe("7d");
    expect(query.get("limit")).toBe("200");
  });

  it("states the proxy's counts of the whole window on the switches, and that the rows are the latest of them", async () => {
    proxy();
    show();
    // The counts moved out of the sentence and into the switch that filters by them.
    expect(await screen.findByRole("tab", { name: "All 5,752" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Stopped 1,203" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Redacted 4,518" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Warned 31" })).toBeInTheDocument();
    // A kind the window holds none of is not offered.
    expect(screen.queryByRole("tab", { name: /^Routed/ })).toBeNull();
    expect(screen.getByText(/^Requests the proxy stopped, redacted, routed or warned about in the last 7 days, newest first\./)).toBeInTheDocument();
    expect(await screen.findByText("Latest 200 of 5,752")).toBeInTheDocument();
    // 200 rows are on the page; nothing calls that the number of incidents.
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(201);
    expect(screen.queryByText(/200 most recent|of 200 shown|67 of them/)).toBeNull();
  });

  it("asks again for one kind alone, so its list is the latest of that kind", async () => {
    const asked = proxy();
    show();
    await userEvent.click(await screen.findByRole("tab", { name: "Stopped 1,203" }));
    expect(await screen.findByText("Latest 200 of 1,203")).toBeInTheDocument();
    expect(asked.map((search) => new URLSearchParams(search).get("action")).sort()).toEqual(["BLOCK", "BLOCK,ROUTE,REDACT,STRIP,WARN"]);
    // The switches still count the whole queue.
    expect(screen.getByRole("tab", { name: "All 5,752" })).toBeInTheDocument();
  });

  it("lets a kind the old switch did not offer be picked alone: warned", async () => {
    const asked = proxy();
    show();
    await userEvent.click(await screen.findByRole("tab", { name: "Warned 31" }));
    expect(await screen.findByText("31 listed")).toBeInTheDocument();
    expect(asked.map((search) => new URLSearchParams(search).get("action"))).toContain("WARN");
  });

  it("says a search looks through the listed rows only, when there are more than are listed", async () => {
    proxy();
    show();
    await screen.findByRole("table");
    await userEvent.type(screen.getByRole("searchbox", { name: "Search incidents" }), "req-warn-0002");
    expect(await screen.findByText("1 of the latest 200 listed match")).toBeInTheDocument();
    await userEvent.clear(screen.getByRole("searchbox", { name: "Search incidents" }));
    await userEvent.type(screen.getByRole("searchbox", { name: "Search incidents" }), "no such request");
    expect(await screen.findByText(/^No incident among the latest 200 matches these filters\. Older ones are not searched here/)).toBeInTheDocument();
  });

  it("says the queue is complete when the proxy holds no more than is listed", async () => {
    server.use(
      http.get("*/api/v1/events", () =>
        HttpResponse.json({ events: [row(0, "BLOCK"), row(1, "REDACT"), row(2, "REDACT")], total: 3, action_counts: { BLOCK: 1, REDACT: 2 } }),
      ),
    );
    show();
    expect(await screen.findByRole("tab", { name: "All 3" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Stopped 1" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Redacted 2" })).toBeInTheDocument();
    expect(await screen.findByText("3 listed")).toBeInTheDocument();
  });

  it("shows a request whose answer was stopped as that, and finds it by what the answer held", async () => {
    const answered = {
      ...row(0, "PASS"),
      request_id: "req-answer-0000",
      output_action: "BLOCK",
      outcome: "BLOCK",
      output_findings: [{ type: "tool_provenance", category: "tainted_tool_call", severity: "critical", confidence: 0.9, match: "remote_exec" }],
    };
    server.use(http.get("*/api/v1/events", () => HttpResponse.json({ events: [answered, row(1, "REDACT")], total: 2, action_counts: { BLOCK: 1, REDACT: 1 } })));
    show();
    expect(await screen.findByText("Answer stopped")).toHaveAttribute("data-action", "BLOCK");
    expect(within(screen.getByRole("table")).queryByText("Passed")).toBeNull();
    await userEvent.type(screen.getByRole("searchbox", { name: "Search incidents" }), "tainted_tool_call");
    expect(await screen.findByText("1 of the 2 listed match")).toBeInTheDocument();
  });

  it("says when a kind lists requests that are counted under a stronger one", async () => {
    const both = { ...row(0, "REDACT"), output_action: "BLOCK", outcome: "BLOCK" };
    server.use(http.get("*/api/v1/events", () => HttpResponse.json({ events: [both, row(1, "REDACT")], total: 2, action_counts: { BLOCK: 1, REDACT: 1 } })));
    show();
    await userEvent.click(await screen.findByRole("tab", { name: "Redacted 1" }));
    expect(await screen.findByText(/^1 of these is counted under a stronger action/)).toBeInTheDocument();
    expect(within(screen.getByRole("table")).getByText(", request redacted")).toBeInTheDocument();
  });

  it("counts nothing itself when the proxy sends no counts by action", async () => {
    // A proxy older than the field: the total is still its own.
    server.use(http.get("*/api/v1/events", () => HttpResponse.json({ events: [row(0, "BLOCK"), row(1, "REDACT")], total: 2 })));
    show();
    // The total is the proxy's; no kind is given a count it did not send.
    expect(await screen.findByRole("tab", { name: "All 2" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Stopped" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Redacted" })).toBeInTheDocument();
  });

  it("says the window is empty, not that nothing was ever stopped", async () => {
    server.use(http.get("*/api/v1/events", () => HttpResponse.json({ events: [], total: 0, action_counts: {} })));
    show();
    expect(await screen.findByText("Nothing was stopped or redacted in the last 7 days. Requests that pass do not appear here.")).toBeInTheDocument();
    expect(screen.getByText("The queue is empty.")).toBeInTheDocument();
  });
});
