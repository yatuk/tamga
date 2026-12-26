import type { SecurityEvent, SecurityFinding } from "@/lib/api/types-core";
import { leadFinding } from "./names";

/**
 * A request is judged on the way in, and its answer on the way back. What is
 * said of the request as a whole is its outcome, the stronger of the two, and
 * the proxy works it out (`outcome`). These say which of the two it was, so a
 * request whose answer was stopped is not shown as one that passed, nor as
 * one that was stopped before it was sent.
 */

const upper = (action?: string) => (action || "PASS").toUpperCase();

/** What was done about a request over both directions. A proxy older than the field judged by the request alone. */
export const outcomeOf = (e: SecurityEvent) => upper(e.outcome ?? e.action);

/** The proxy only looked at the request and its answer: there is nothing to triage. */
export const untouched = (e: SecurityEvent) => ["PASS", "LOG"].includes(outcomeOf(e));

const same = (a: SecurityFinding[], b: SecurityFinding[]) => {
  const key = (list: SecurityFinding[]) => JSON.stringify(list.map((f) => [f.type, f.category, f.match, f.path]));
  return a.length > 0 && a.length === b.length && key(a) === key(b);
};

/**
 * The event is an answer's alone: one LiteLLM handed over. It carries the
 * answer's verdict and findings as the request's too. A request that was
 * itself stopped never has an answer, so two stops are one, of the answer.
 */
function answerAlone(e: SecurityEvent) {
  if (!e.output_action || upper(e.output_action) !== upper(e.action)) return false;
  return upper(e.action) === "BLOCK" || same(e.findings ?? [], e.output_findings ?? []);
}

/** The outcome was decided on the answer, not on the request. */
export const decidedOnAnswer = (e: SecurityEvent) => !!e.output_action && (outcomeOf(e) !== upper(e.action) || answerAlone(e));

/** What was found in the request and what in its answer, each finding once. The proxy sends null for a request with none. */
export function foundIn(e: SecurityEvent) {
  return { request: answerAlone(e) ? [] : (e.findings ?? []), answer: e.output_findings ?? [] };
}

/** The finding a row is named after, from the direction that decided, and whether it was in the answer. */
export function leadOf(e: SecurityEvent) {
  const { request, answer } = foundIn(e);
  // Nothing in the request and something in an answer that went on: that is still what was found.
  const inAnswer = decidedOnAnswer(e) || (request.length === 0 && answer.length > 0);
  const total = answer.length + (answerAlone(e) ? 0 : e.findings_count);
  return { finding: leadFinding({ ...e, findings: inAnswer ? answer : request }), inAnswer, total };
}

/** Requests stopped at the answer, and those stopped before they reached a provider: a stopped request has no answer to stop. */
export function stoppedWhere(s?: { blocked_requests?: number; answer_blocked_requests?: number }) {
  const all = s?.blocked_requests ?? 0;
  const atAnswer = Math.min(all, s?.answer_blocked_requests ?? 0);
  return { before: all - atAnswer, atAnswer };
}

/** The other direction's action, when something was done there as well. */
export function alsoDone(e: SecurityEvent): { action: string; answer: boolean } | undefined {
  if (!e.output_action || answerAlone(e)) return undefined;
  const answer = !decidedOnAnswer(e);
  const action = upper(answer ? e.output_action : e.action);
  return action === "PASS" ? undefined : { action, answer };
}
