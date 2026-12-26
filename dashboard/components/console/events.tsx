"use client";

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AnimatePresence, motion } from "motion/react";
import {
  Button,
  CodeSnippet,
  IconButton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@carbon/react";
import { ScrollTable } from "./page";
import { Close } from "@carbon/icons-react";
import { api } from "@/lib/api";
import type { IncidentStatus, SecurityEvent, SecurityEventDetail, SecurityEventDetailFinding, SecurityFinding } from "@/lib/api/types-core";
import { useStringParam } from "@/hooks/useUrlState";
import { EXPRESSIVE, PRODUCTIVE } from "./motion";
import { useEscape, usePanelFocus, useRows, useSwap } from "./rows";
import { ACTION_WORDS, clockTime, dayLabel, kindName, providerName, roleName, typeName } from "./names";
import { alsoDone, decidedOnAnswer, foundIn, leadOf, outcomeOf, untouched } from "./outcome";

function fromDetail(d: SecurityEventDetail): SecurityEvent {
  const flat = (list?: SecurityEventDetailFinding[] | null) =>
    (list ?? []).map((f) => ({ ...f, start_pos: f.position.start, end_pos: f.position.end }));
  const findings = flat(d.findings);
  return { ...d, event_type: d.event_type ?? "", findings, findings_count: findings.length, output_findings: flat(d.output_findings) };
}

/**
 * Which request is open in the side panel. It is kept in the URL as
 * `?request_id=`, so an open request can be linked to; one that is not among
 * the rows on screen is fetched on its own.
 */
export function useOpenEvent(events: SecurityEvent[], adminKey: string) {
  const [openId, setOpenId] = useStringParam("request_id");
  const listed = events.find((e) => e.request_id === openId);

  const fetched = useQuery({
    queryKey: ["tamga-open-event", adminKey, openId],
    queryFn: () => api.getEventDetail(adminKey, openId).then(fromDetail),
    enabled: !!adminKey && !!openId && !listed,
    retry: false,
  });

  useEscape(!!openId, () => setOpenId(""));

  return {
    openId,
    open: listed ?? (openId ? fetched.data : undefined),
    /** The URL names a request the proxy no longer has. */
    missing: !!openId && !listed && fetched.isError,
    toggle: (id: string) => setOpenId(openId === id ? "" : id),
    close: () => setOpenId(""),
  };
}

/**
 * The rows that arrived on top since the list was last read. They show
 * themselves once. The first load is not news, and neither are older rows
 * loaded below the ones already there, nor the rows another filter brings.
 *
 * `question` names what `events` answers: the filters, the window and the
 * page the caller asked for. Rows are news only when the same question gets
 * a newer answer. Pass null while `events` is not the answer to the question
 * on screen: nothing has been read yet, or the query client is still showing
 * the rows of the previous question (`isPlaceholderData`).
 */
export function useFresh(events: SecurityEvent[], question: string | null) {
  const known = useRef<{ question: string; ids: string[] } | null>(null);
  const fresh = useMemo(() => {
    const ids = new Set<string>();
    // Another question's rows may well be these with others on top (a filter
    // cleared, a longer window). That is a different list, not new requests.
    if (question === null || known.current?.question !== question) return ids;
    const before = known.current.ids;
    if (before.length === 0) return ids;
    const at = events.findIndex((e) => e.request_id === before[0]);
    // News sits on top of the rows that were there, in the order they were
    // in. Anything else is a different list, not new requests.
    for (let i = at; i >= 0 && i < events.length && i - at < before.length; i++) {
      if (events[i].request_id !== before[i - at]) return ids;
    }
    for (let i = 0; i < at; i++) ids.add(events[i].request_id);
    return ids;
  }, [events, question]);
  useEffect(() => {
    // Rows that do not answer the question on screen are forgotten: the
    // answer, when it comes, is read for the first time.
    known.current = question === null ? null : { question, ids: events.map((e) => e.request_id) };
  }, [events, question]);
  return fresh;
}

export function ActionMark({ action }: { action?: string }) {
  return (
    <span className="t-action" data-action={action || "PASS"}>
      {ACTION_WORDS[action ?? "PASS"] ?? action}
    </span>
  );
}

/** What was done about an answer. ACTION_WORDS are said of the request. */
const ANSWER_WORDS: Record<string, string> = {
  BLOCK: "Answer stopped",
  REDACT: "Answer redacted",
  STRIP: "Answer stripped",
  WARN: "Answer warned about",
  LOG: "Answer logged",
};

/**
 * The mark of a request over both directions: what was done, said of the
 * answer when it was the answer it was done about, and what was done the
 * other way when something was.
 */
export function EventMark({ event }: { event: SecurityEvent }) {
  const outcome = outcomeOf(event);
  const also = alsoDone(event);
  return (
    <>
      <span className="t-action" data-action={outcome}>
        {(decidedOnAnswer(event) ? ANSWER_WORDS[outcome] : undefined) ?? ACTION_WORDS[outcome] ?? outcome}
      </span>
      {also ? (
        <span className="t-note">
          , {also.answer ? "answer" : "request"} {(ACTION_WORDS[also.action] ?? also.action).toLowerCase()}
        </span>
      ) : null}
    </>
  );
}

/**
 * Requests as rows, with the open one shown beside them. The panel's track
 * widens in CSS and the panel slides into it; the table drops the columns the
 * panel repeats, to make room.
 */
export function EventTable({
  events,
  label,
  swapKey,
  fresh,
  openId,
  open,
  missing,
  onToggle,
  onClose,
  adminKey,
  empty,
  after,
}: {
  events: SecurityEvent[];
  label: string;
  /** Changes when the rows are a different set: they then fade in as one. The first set does not. */
  swapKey: string;
  fresh?: Set<string>;
  openId: string;
  open?: SecurityEvent;
  /** The request named in the URL could not be read. */
  missing?: boolean;
  onToggle: (id: string) => void;
  onClose: () => void;
  adminKey: string;
  empty: string;
  /** Under the table: paging. */
  after?: ReactNode;
}) {
  const shown = !!open || !!missing;
  const row = useRows(
    events.map((e) => e.request_id),
    openId,
  );
  const panel = usePanelFocus<HTMLElement>(openId, shown);
  const swap = useSwap(swapKey);

  return (
    <div className="t-work" data-open={shown}>
      <ScrollTable>
        <Table size="sm" aria-label={`${label}. Arrow keys move between requests, Enter opens one.`}>
          <TableHead>
            <TableRow>
              <TableHeader>Time</TableHeader>
              <TableHeader>Action</TableHeader>
              <TableHeader>Finding</TableHeader>
              {shown ? null : <TableHeader>Found in</TableHeader>}
              {shown ? null : <TableHeader>Provider and model</TableHeader>}
              {shown ? null : <TableHeader>Request</TableHeader>}
            </TableRow>
          </TableHead>
          <TableBody key={swapKey} data-swap={swap}>
            {events.map((e) => {
              const { finding: f, inAnswer, total } = leadOf(e);
              const selected = e.request_id === openId;
              return (
                <TableRow
                  key={e.request_id}
                  data-selected={selected}
                  data-new={fresh?.has(e.request_id)}
                  aria-current={selected ? "true" : undefined}
                  {...row(e.request_id, () => onToggle(e.request_id))}
                >
                  <TableCell style={{ fontVariantNumeric: "tabular-nums" }}>
                    {clockTime(e.timestamp)} <span className="t-note">{dayLabel(e.timestamp)}</span>
                  </TableCell>
                  <TableCell>
                    <EventMark event={e} />
                  </TableCell>
                  <TableCell className="t-clip">
                    {f ? kindName(f.category) : <span className="t-note">Nothing found</span>}
                    {f && total > 1 ? <span className="t-note"> and {total - 1} more</span> : null}
                  </TableCell>
                  {shown ? null : <TableCell>{f ? (inAnswer ? "Answer" : roleName(f.role)) : ""}</TableCell>}
                  {shown ? null : (
                    <TableCell>
                      {providerName(e.provider)}
                      {e.model ? <span className="t-note">, {e.model}</span> : null}
                    </TableCell>
                  )}
                  {shown ? null : (
                    <TableCell>
                      <span className="t-data">{e.request_id.slice(0, 13)}</span>
                    </TableCell>
                  )}
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {events.length === 0 ? <p className="t-empty">{empty}</p> : null}
        {after}
      </ScrollTable>

      <AnimatePresence initial={false}>
        {shown ? (
          <motion.aside
            key="detail"
            ref={panel}
            tabIndex={-1}
            className="t-detail"
            aria-label="Request detail"
            initial={{ x: 40, opacity: 0 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: 40, opacity: 0, transition: { duration: 0.16, ease: PRODUCTIVE } }}
            transition={{ duration: 0.28, ease: EXPRESSIVE }}
          >
            {open ? (
              <EventDetail event={open} adminKey={adminKey} onClose={onClose} />
            ) : (
              <header>
                <div>
                  <h2>This request is no longer stored</h2>
                  <p className="t-note" style={{ marginTop: "0.25rem" }}>
                    The link names request <span className="t-data">{openId}</span>, which the proxy does not have. It may be older than the
                    retention window.
                  </p>
                </div>
                <IconButton kind="ghost" size="sm" label="Close" align="left" onClick={onClose}>
                  <Close />
                </IconButton>
              </header>
            )}
          </motion.aside>
        ) : null}
      </AnimatePresence>
    </div>
  );
}

function EventDetail({ event, adminKey, onClose }: { event: SecurityEvent; adminKey: string; onClose: () => void }) {
  const detail = useQuery({
    queryKey: ["tamga-incident-event", adminKey, event.request_id],
    queryFn: () => api.getEventDetail(adminKey, event.request_id),
    enabled: !!adminKey,
  });
  const { finding: lead } = leadOf(event);
  const found = foundIn(event);
  const findings = found.request.length + found.answer.length;
  const tokens = !!detail.data && (detail.data.input_tokens ?? 0) + (detail.data.output_tokens ?? 0) > 0;
  // The internal pool a ROUTE verdict named. On a stopped request it is the
  // pool that could not take it.
  const routePool = event.route_pool ?? detail.data?.route_pool;
  const routed = event.action === "ROUTE";
  const [raw, setRaw] = useState(false);

  return (
    // Keyed by request: choosing another row replaces the content with a short
    // rise, so it is plain that the panel now shows something else.
    <motion.div
      key={event.request_id}
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2, ease: PRODUCTIVE }}
    >
      <header>
        <div>
          <EventMark event={event} />
          <h2>{lead ? kindName(lead.category) : "Nothing was found"}</h2>
          <p className="t-note" style={{ marginTop: "0.25rem" }}>
            {dayLabel(event.timestamp)}, {clockTime(event.timestamp)}. {providerName(event.provider)}
            {event.model ? `, ${event.model}` : ""}.{findings > 1 ? ` ${findings} findings.` : ""}
          </p>
        </div>
        <IconButton kind="ghost" size="sm" label="Close" align="left" onClick={onClose}>
          <Close />
        </IconButton>
      </header>

      {/* What the analyst does with it comes first, above the evidence, so it is never below the fold. */}
      {untouched(event) ? null : <Triage requestId={event.request_id} adminKey={adminKey} />}

      <Found title="What was found" findings={found.request} />
      <Found title="What was found in the answer" findings={found.answer} answer />

      <section>
        <h3>Request</h3>
        <div className="t-finding">
          <dl>
            <dt>Request ID</dt>
            <dd className="t-data">{event.request_id}</dd>
            {/* Said only when the answer was judged: which way each thing was done. */}
            {event.output_action ? (
              <>
                <dt>On the way in</dt>
                <dd>{ACTION_WORDS[(event.action || "PASS").toUpperCase()] ?? event.action}</dd>
                <dt>Answer</dt>
                <dd>{ACTION_WORDS[event.output_action.toUpperCase()] ?? event.output_action}</dd>
              </>
            ) : null}
            <dt>Endpoint</dt>
            <dd className="t-data">{event.endpoint ?? detail.data?.endpoint ?? "Not recorded"}</dd>
            <dt>Policy</dt>
            <dd>
              {detail.data ? `${detail.data.policy_name || "Unnamed"}, version ${detail.data.policy_version || "?"}` : "Reading"}
            </dd>
            {routePool ? (
              <>
                <dt>{routed ? "Answered by" : "Was to be routed to"}</dt>
                <dd>
                  The internal pool <span className="t-data">{routePool}</span>
                  {routed ? ", not the provider." : ". It could not take the request, which was stopped and not sent to the provider."}
                </dd>
              </>
            ) : null}
            <dt>Scan time</dt>
            <dd>{scanTime(detail.data?.scan_latency_ms ?? event.scan_latency_ms)}</dd>
            {tokens ? (
              <>
                <dt>Tokens</dt>
                <dd>
                  {(detail.data?.input_tokens ?? 0).toLocaleString("en")} in, {(detail.data?.output_tokens ?? 0).toLocaleString("en")} out
                </dd>
              </>
            ) : null}
          </dl>
        </div>
      </section>

      {/* The raw record is for when the summary above is not enough: it waits behind a button. */}
      <section style={{ borderBottom: 0 }}>
        <h3 id={`recorded-${event.request_id}`}>Event as recorded</h3>
        <Button
          kind="tertiary"
          size="md"
          aria-expanded={raw}
          aria-controls={raw ? `recorded-body-${event.request_id}` : undefined}
          onClick={() => setRaw((r) => !r)}
        >
          {raw ? "Hide the event as recorded" : "Show the event as recorded (JSON)"}
        </Button>
        {raw ? (
          <div id={`recorded-body-${event.request_id}`} style={{ marginTop: "0.75rem" }}>
            <CodeSnippet type="multi" feedback="Copied" maxCollapsedNumberOfRows={8} wrapText>
              {JSON.stringify(detail.data ?? event, null, 2)}
            </CodeSnippet>
          </div>
        ) : null}
      </section>
    </motion.div>
  );
}

/** The findings of one direction, each with where it was and what matched. */
function Found({ title, findings, answer }: { title: string; findings: SecurityFinding[]; answer?: boolean }) {
  if (findings.length === 0) return null;
  return (
    <section>
      <h3>{findings.length === 1 ? title : `${title} (${findings.length})`}</h3>
      {findings.map((f, i) => (
        <div className="t-finding" key={i}>
          <strong>{kindName(f.category)}</strong> <span className="t-note">{typeName(f.type)}</span>
          <dl>
            <dt>Found in</dt>
            <dd>{answer ? "Answer" : roleName(f.role)}</dd>
            {f.path ? (
              <>
                <dt>Location</dt>
                <dd className="t-data">{f.path}</dd>
              </>
            ) : null}
            <dt>Matched</dt>
            <dd className="t-data">{f.match || "Not recorded"}</dd>
            <dt>Confidence</dt>
            <dd>
              {Math.round(f.confidence * 100)}%
              {f.confidence_score?.reasoning ? <span className="t-note"> ({reasons(f.confidence_score.reasoning)})</span> : null}
            </dd>
          </dl>
        </div>
      ))}
    </section>
  );
}

function Triage({ requestId, adminKey }: { requestId: string; adminKey: string }) {
  const queryClient = useQueryClient();
  const stateKey = ["tamga-incident-state", adminKey, requestId];
  // An incident nobody has touched has no record yet, and the proxy answers
  // that it is open. A read that fails is not that answer: nothing is said
  // about the state then, and no button is offered on a guess.
  const state = useQuery({
    queryKey: stateKey,
    queryFn: () => api.getIncident(adminKey, requestId),
    enabled: !!adminKey,
    retry: 1,
  });
  const unread = state.isError && !state.data;
  const status: IncidentStatus = state.data?.status ?? "Open";
  const triage = useMutation({
    mutationFn: (next: IncidentStatus) => api.patchIncident(adminKey, requestId, { status: next }),
    onSuccess: (saved) => queryClient.setQueryData(stateKey, saved),
  });
  const isOpen = status === "Open" || status === "In Progress";

  if (state.isLoading || unread) {
    return (
      <section>
        <h3>Triage</h3>
        <p className="t-status">{unread ? "The triage state could not be read from the proxy." : "Reading the triage state."}</p>
      </section>
    );
  }

  return (
    <section>
      <h3>Triage</h3>
      <AnimatePresence mode="wait" initial={false}>
        <motion.div
          key={status}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -6 }}
          transition={{ duration: 0.16, ease: PRODUCTIVE }}
        >
          <p className="t-status" style={{ marginBottom: "0.75rem" }}>
            {status === "Open"
              ? "Open, nobody has looked at this yet."
              : status === "Closed"
                ? "Closed."
                : status === "False Positive"
                  ? "Marked as a false positive."
                  : "In progress."}
          </p>
          <div className="t-buttons">
            {isOpen ? (
              <>
                <Button kind="primary" size="md" disabled={triage.isPending} onClick={() => triage.mutate("Closed")}>
                  Close as handled
                </Button>
                <Button kind="tertiary" size="md" disabled={triage.isPending} onClick={() => triage.mutate("False Positive")}>
                  False positive
                </Button>
              </>
            ) : (
              <Button kind="tertiary" size="md" disabled={triage.isPending} onClick={() => triage.mutate("Open")}>
                Reopen
              </Button>
            )}
          </div>
        </motion.div>
      </AnimatePresence>
      {triage.isError ? (
        <p className="t-failed" role="alert">
          That did not save. The proxy refused the change. Try again.
        </p>
      ) : null}
    </section>
  );
}

/** The list does not carry the scan time; the full record does. */
function scanTime(ms?: number) {
  return ms === undefined ? "Not recorded" : `${Number(ms.toFixed(1))} ms`;
}

/** "score=100 action=BLOCK factors=[a (+30), b (+30)]" → "a, b". */
function reasons(reasoning: string) {
  const inside = reasoning.match(/factors=\[(.*)\]/)?.[1];
  if (!inside) return reasoning;
  return inside.replace(/\s*\(\+\d+\)/g, "");
}

/** Previous and next, for a list read a page at a time. */
export function Pager({ page, pages, onPage }: { page: number; pages: number; onPage: (page: number) => void }) {
  if (pages <= 1) return null;
  return (
    <div className="t-pager">
      <span className="t-note">
        Page {page} of {pages}
      </span>
      <Button kind="ghost" size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
        Previous
      </Button>
      <Button kind="ghost" size="sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
        Next
      </Button>
    </div>
  );
}
