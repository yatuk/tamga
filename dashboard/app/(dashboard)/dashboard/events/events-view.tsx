"use client";

import { AnimatePresence, motion } from "motion/react";
import { Button, DataTableSkeleton, Dropdown } from "@carbon/react";
import { EventTable, useFresh, useOpenEvent } from "@/components/console/events";
import { PRODUCTIVE } from "@/components/console/motion";
import { counted, providerName, RANGE_WORDS } from "@/components/console/names";
import { DataNotice, NoData, PageHead, RangeSwitch } from "@/components/console/page";
import { type ActionFilter, useEventsPage } from "./useEventsPage";
import type { SSEStatus } from "./useLiveEventsStream";

/** Each filter, its word, the mark it carries, and which of the window's totals counts it. */
const ACTIONS: [ActionFilter, string, string, "blocked" | "redacted" | "stripped" | "routed" | "warned" | "logged" | "passed"][] = [
  ["block", "Stopped", "BLOCK", "blocked"],
  ["redact", "Redacted", "REDACT", "redacted"],
  ["strip", "Stripped", "STRIP", "stripped"],
  ["route", "Routed", "ROUTE", "routed"],
  ["warn", "Warned", "WARN", "warned"],
  ["log", "Logged", "LOG", "logged"],
  ["pass", "Passed", "PASS", "passed"],
];
const ANY_PROVIDER = "Any provider";
const PROVIDERS = ["anthropic", "openai", "gemini", "azure", "bedrock", "mistral", "local", "litellm"];

const LIVE: Record<SSEStatus, string> = {
  connecting: "Connecting to the live feed",
  open: "Live",
  error: "Live feed dropped, reconnecting",
  "no-key": "Live feed needs an admin key",
  refused: "Live feed off: the proxy did not accept the admin key",
  forbidden: "Live feed off: this key's role cannot read it",
  closed: "Live feed off",
};
/** The states in which the feed is not coming back by itself. */
const LIVE_STOPPED: SSEStatus[] = ["no-key", "refused", "forbidden", "closed"];

/** Where the live feed stands, in words, beside the page's controls. */
function LiveState({ status }: { status: SSEStatus }) {
  return (
    <span className="t-live" role="status">
      <span className="t-dot" data-state={status === "open" ? "up" : LIVE_STOPPED.includes(status) ? "down" : "checking"} />
      {LIVE[status]}
    </span>
  );
}

export function EventsView() {
  const p = useEventsPage();
  const { filters, events, total, windowTotals } = p;
  const filtered = filters.actions.length > 0 || filters.provider !== "";
  // The filters and the window are the question; the rows answer it once they are read.
  const question = `${filters.actions.join(",")}|${filters.provider}|${filters.range}`;
  const fresh = useFresh(events, p.isLoading || p.isPlaceholderData ? null : question);
  const { openId, open, missing, toggle, close } = useOpenEvent(events, p.adminKey);
  const left = total - events.length;

  if (!p.adminKey || (p.hasError && events.length === 0)) {
    return (
      <NoData
        title="Event explorer"
        lede={`Every request the proxy scanned in ${RANGE_WORDS[filters.range]}, newest first.`}
        adminKey={p.adminKey}
        error={p.error}
        what="the scanned requests"
      >
        <LiveState status={p.sseStatus} />
      </NoData>
    );
  }

  return (
    <>
      <PageHead
        title="Event explorer"
        lede={
          windowTotals.all === 0
            ? `Every request the proxy scanned in ${RANGE_WORDS[filters.range]}, newest first. There are none yet.`
            : `Every request the proxy scanned in ${RANGE_WORDS[filters.range]}, newest first: ${windowTotals.all.toLocaleString("en")} in all.`
        }
      >
        <LiveState status={p.sseStatus} />
        <RangeSwitch value={filters.range} onChange={(range) => p.updateFilters({ range })} />
      </PageHead>

      <DataNotice adminKey={p.adminKey} failed={p.hasError} error={p.error} what="the scanned requests" />

      <div className="t-filters">
        {/* One button per kind, with the window's count of it: the counts are the filters. */}
        <div className="t-toggles">
          <span className="t-togglelabel" id="only-show">
            Only show (none picked shows all)
          </span>
          <div role="group" aria-labelledby="only-show">
            {ACTIONS.map(([action, word, mark, key]) => {
              const on = filters.actions.includes(action);
              // The rare kinds are offered once the window holds one, as the incident queue does.
              if ((key === "stripped" || key === "logged") && !on && windowTotals[key] === 0) return null;
              return (
                <button key={action} type="button" aria-pressed={on} onClick={() => p.toggleAction(action)}>
                  <span className="t-action" data-action={mark}>
                    {word}
                  </span>
                  {windowTotals.known ? " " : null}
                  {windowTotals.known ? <span className="t-togglecount">{windowTotals[key].toLocaleString("en")}</span> : null}
                </button>
              );
            })}
          </div>
        </div>
        <Dropdown
          id="provider"
          titleText="Sent to"
          label={ANY_PROVIDER}
          size="md"
          items={[ANY_PROVIDER, ...PROVIDERS]}
          itemToString={(item) => (item && item !== ANY_PROVIDER ? providerName(item) : ANY_PROVIDER)}
          selectedItem={filters.provider || ANY_PROVIDER}
          onChange={({ selectedItem }) => p.updateFilters({ provider: !selectedItem || selectedItem === ANY_PROVIDER ? "" : selectedItem })}
        />
        {filtered ? (
          <Button kind="ghost" size="md" onClick={() => p.updateFilters({ actions: [], provider: "" })}>
            Clear filters
          </Button>
        ) : null}
      </div>
      {windowTotals.known ? (
        <p className="t-footnote">
          Each count is the proxy&apos;s count of the whole window. A request is counted once, by the stronger of what was done about it and about its answer;
          the filters match either.
        </p>
      ) : null}

      {/* What arrived since the list was read is said above the rows, not pushed into the filters while you aim at them. */}
      <AnimatePresence initial={false}>
        {p.liveCount > 0 ? (
          <motion.div
            key="new"
            className="t-arrivals"
            role="status"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2, ease: PRODUCTIVE }}
          >
            <span>
              <b>{counted(p.liveCount, "new request")}</b> arrived since this list was read.
            </span>
            <Button kind="tertiary" size="sm" onClick={p.showNew}>
              Show {p.liveCount === 1 ? "it" : "them"}
            </Button>
          </motion.div>
        ) : null}
      </AnimatePresence>

      {p.isLoading ? (
        <div style={{ marginTop: "1.5rem" }}>
          <DataTableSkeleton columnCount={6} rowCount={12} showHeader={false} showToolbar={false} />
        </div>
      ) : (
        <EventTable
          label="Events"
          events={events}
          swapKey={question}
          fresh={fresh}
          openId={openId}
          open={open}
          missing={missing}
          onToggle={toggle}
          onClose={close}
          adminKey={p.adminKey}
          empty={filtered ? "No request matches these filters." : "No request went through in this window."}
          after={
            events.length > 0 ? (
              <div className="t-pager">
                <span className="t-note">
                  {filtered
                    ? `${events.length.toLocaleString("en")} of the ${counted(total, "request")} that match ${total === 1 ? "is" : "are"} loaded.`
                    : `${events.length.toLocaleString("en")} of ${counted(total, "request")} loaded.`}
                </span>
                {p.hasNextPage ? (
                  <Button kind="tertiary" size="sm" onClick={p.loadMore} disabled={p.isFetchingNextPage}>
                    {p.isFetchingNextPage ? "Loading" : `Load the next ${Math.min(100, left)}`}
                  </Button>
                ) : null}
              </div>
            ) : null
          }
        />
      )}
    </>
  );
}
