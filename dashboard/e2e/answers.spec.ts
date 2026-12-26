import { expect, test } from "@playwright/test";
import { eventsPage, mockProxy, withAdminKey } from "./fixtures";

/**
 * What was done about an answer, against fixed answers (e2e/fixtures.ts): a
 * request that passed and had its answer stopped is a stopped request on
 * every page, and each page says that it was the answer.
 */

const at = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
const f = (category: string, type = "pii") => [{ type, category, severity: "high", confidence: 0.97, match: "***" }];
const base = { provider: "openai", model: "gpt-4o", event_type: "request_scanned", endpoint: "/v1/chat/completions", findings: [] as object[], findings_count: 0, scan_latency_ms: 3 };
const EVENTS = [
  { ...base, request_id: "aaaaaaaa-0001", action: "PASS", output_action: "BLOCK", outcome: "BLOCK", output_findings: f("instruction_override", "injection"), timestamp: at(2) },
  { ...base, request_id: "aaaaaaaa-0002", action: "REDACT", output_action: "BLOCK", outcome: "BLOCK", findings: f("email"), findings_count: 1, output_findings: f("iban"), timestamp: at(5) },
  { ...base, request_id: "aaaaaaaa-0003", action: "BLOCK", outcome: "BLOCK", event_type: "request_blocked", findings: f("jailbreak", "injection"), findings_count: 1, timestamp: at(9) },
  { ...base, request_id: "aaaaaaaa-0004", action: "PASS", output_action: "WARN", outcome: "WARN", output_findings: f("email"), timestamp: at(12) },
  { ...base, request_id: "aaaaaaaa-0005", action: "STRIP", output_action: "PASS", outcome: "STRIP", findings: f("email"), findings_count: 1, timestamp: at(15) },
];
const day = new Date(Math.floor(Date.now() / 864e5) * 864e5).toISOString();
/** The proxy counts and filters by the outcome; `action` on a row is what was done about the request. */
const answers = {
  "/stats": () => ({ json: { total_requests: 40, blocked_requests: 3, answer_blocked_requests: 2, redacted_requests: 4, stripped_requests: 1, warned_requests: 2, logged_requests: 3, passed_requests: 27, top_providers: {}, top_finding_types: {}, top_categories: { email: 4 } } }),
  "/events": (url: URL) => {
    const answer = eventsPage(EVENTS.map((e) => ({ ...e, was: e.action, action: e.outcome })), url);
    return { json: { ...answer, events: answer.events.map(({ was, ...e }) => ({ ...e, action: was })) } };
  },
  "/timeseries": () => ({ json: { range: "7d", bucket: "day", points: [{ t: day, total: 40, blocked: 3, redacted: 4, stripped: 1, warned: 2, logged: 3, routed: 0, scan_p95: 5 }] } }),
};
test.describe.configure({ timeout: 180_000 });
test("a stopped answer is counted and shown as one on the Overview, in Incidents and in the explorer", async ({ page }) => {
  await withAdminKey(page);
  await mockProxy(page, answers);
  await page.goto("/dashboard", { timeout: 120_000 });
  await expect(page.getByText(/of 40 requests were stopped: 1 before reaching a provider, 2 at the answer\./)).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText("Recorded, 13%")).toBeVisible();
  await page.goto("/dashboard/security", { timeout: 120_000 });
  await expect(page.getByText("Answer stopped", { exact: true })).toHaveCount(2, { timeout: 60_000 });
  await expect(page.getByRole("tab", { name: "Stopped 3", exact: true })).toBeVisible();
  // A row drawn by the server takes a click only once the page has woken up.
  await expect(async () => {
    await page.getByRole("table").locator("tbody tr").nth(1).click();
    await expect(page.getByRole("complementary", { name: "Request detail" })).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 30_000 });
  await expect(page.getByRole("heading", { name: "Triage" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "What was found in the answer" })).toBeVisible();
  await page.goto("/dashboard/events", { timeout: 120_000 });
  await expect(page.getByRole("button", { name: "Logged 3" })).toBeVisible({ timeout: 60_000 });
});
