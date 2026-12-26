import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createElement } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { server } from "@/__mocks__/server";
import { ADMIN_KEY_STORAGE } from "@/hooks/useAdminKey";
import { EventsView } from "./events-view";

/**
 * The explorer's filters are toggles that carry the window's count of each
 * kind; requests that arrive while the list is read are said above the rows,
 * and the foot of the table says how many of the match are loaded.
 */

const live = vi.hoisted(() => ({ count: 0, reset: vi.fn() }));
vi.mock("./useLiveEventsStream", () => ({
  useLiveEventsStream: () => ({ liveCount: live.count, status: "open", resetCounter: live.reset }),
}));

const POINTS = [
  { t: "2026-12-22T10:00:00Z", total: 1_000, blocked: 12, redacted: 40, routed: 3, warned: 2 },
  { t: "2026-12-22T11:00:00Z", total: 500, blocked: 8, redacted: 10, routed: 0, warned: 1 },
];

const event = (i: number) => ({
  request_id: `req-${String(i).padStart(4, "0")}`,
  action: i % 2 ? "BLOCK" : "PASS",
  provider: "openai",
  model: "gpt-5.2",
  event_type: "request_scanned",
  findings: [],
  findings_count: 0,
  timestamp: new Date(Date.UTC(2026, 11, 22, 11, 0, 0) - i * 60_000).toISOString(),
});

function show(points: object[] = POINTS) {
  localStorage.setItem(ADMIN_KEY_STORAGE, "test-key");
  server.use(
    http.get("*/api/v1/timeseries", () => HttpResponse.json({ range: "24h", bucket: "hour", points })),
    http.get("*/api/v1/events", () => HttpResponse.json({ events: Array.from({ length: 3 }, (_, i) => event(i)), total: 1_500 })),
  );
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(createElement(QueryClientProvider, { client: qc }, createElement(EventsView)));
}

beforeEach(() => {
  localStorage.clear();
  live.count = 0;
  live.reset.mockClear();
});

describe("the event explorer", { timeout: 20_000 }, () => {
  it("offers each kind as a toggle with the window's count of it", async () => {
    show();
    const group = await screen.findByRole("group", { name: "Only show (none picked shows all)" });
    // Counted from the series, not from the rows loaded so far: 1,500 in all, 20 stopped, 50 redacted, 3 routed, 3 warned.
    expect(await within(group).findByRole("button", { name: "Stopped 20" })).toHaveAttribute("aria-pressed", "false");
    expect(within(group).getAllByRole("button").map((b) => b.textContent)).toEqual(["Stopped 20", "Redacted 50", "Routed 3", "Warned 3", "Passed 1,424"]);
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.getByText(/^Every request the proxy scanned in the last 24 hours, newest first: 1,500 in all\.$/)).toBeInTheDocument();
  });

  it("counts stripped and logged requests as their own kinds, not as passed", async () => {
    show([{ t: "2026-12-22T10:00:00Z", total: 100, blocked: 5, redacted: 4, routed: 0, warned: 3, stripped: 2, logged: 6 }]);
    const group = await screen.findByRole("group", { name: "Only show (none picked shows all)" });
    await within(group).findByRole("button", { name: "Stripped 2" });
    expect(within(group).getAllByRole("button").map((b) => b.textContent)).toEqual([
      "Stopped 5", "Redacted 4", "Stripped 2", "Routed 0", "Warned 3", "Logged 6", "Passed 80",
    ]);
    expect(screen.getByText(/counted once, by the stronger of what was done about it and about its answer/)).toBeInTheDocument();
  });

  it("says in the foot of the table how many of the requests are loaded", async () => {
    show();
    expect(await screen.findByText("3 of 1,500 requests loaded.")).toBeInTheDocument();
  });

  it("says new requests above the rows, with one button to show them", async () => {
    live.count = 3;
    show();
    const line = await screen.findByText(/arrived since this list was read\./);
    expect(line.closest(".t-arrivals")).toHaveAttribute("role", "status");
    expect(within(line.closest(".t-arrivals") as HTMLElement).getByText("3 new requests")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Show them" }));
    expect(live.reset).toHaveBeenCalled();
  });
});
