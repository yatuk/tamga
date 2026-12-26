"use client";

import { useMemo, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ContentSwitcher, DataTableSkeleton, Dropdown, InlineNotification, Search, Switch } from "@carbon/react";
import { NoData } from "@/components/console/page";
import { api } from "@/lib/api";
import { useAdminKey } from "@/hooks/useAdminKey";
import { useEnumParam } from "@/hooks/useUrlState";
import { EventTable, useFresh, useOpenEvent } from "@/components/console/events";
import { ACTION_WORDS, kindName, providerName, RANGE_WORDS } from "@/components/console/names";
import { leadOf } from "@/components/console/outcome";

/** What puts a request in the queue: the proxy did something about it. */
const ACTED = ["BLOCK", "ROUTE", "REDACT", "STRIP", "WARN"] as const;
/** What the queue can be narrowed to: everything, or one kind of action. */
const ACTIONS = ["All", ...ACTED] as const;
/** The kinds offered when the proxy does not count by action: an older proxy. */
const OFFERED_WITHOUT_COUNTS = ["All", "BLOCK", "REDACT"];
/** The queue covers this window, and lists at most this many requests of it. */
const WINDOW = "7d";
const LISTED = 200;

/**
 * The switches the queue offers: All, and each kind of action the proxy
 * counted in the window, with its count. The kind asked for in the URL is
 * kept even when the window holds none of it, so the switch never loses it.
 */
export function offered(total: number | undefined, counts: Record<string, number> | undefined, current: string) {
  const known = (n?: number) => (n === undefined ? "" : ` ${n.toLocaleString("en")}`);
  const kinds = counts ? ["All", ...ACTED.filter((a) => (counts[a] ?? 0) > 0 || a === current)] : OFFERED_WITHOUT_COUNTS.concat(OFFERED_WITHOUT_COUNTS.includes(current) ? [] : [current]);
  return kinds.map((a) => ({
    action: a,
    text: a === "All" ? `All${known(total)}` : `${ACTION_WORDS[a]}${known(counts?.[a] ?? (counts ? 0 : undefined))}`,
  }));
}

export function Incidents() {
  const [adminKey] = useAdminKey();
  // The action filter is kept in the URL, so a filtered queue can be linked to.
  const [action, setAction] = useEnumParam("action", ACTIONS, "All");
  const [provider, setProvider] = useState("All providers");
  const [query, setQuery] = useState("");

  // The proxy is asked for the requests it acted on, and counts them over the
  // whole window. Picked out of a page of all requests, they went missing once
  // enough others had passed, and every count here was of that one page.
  const all = useQuery({
    queryKey: ["tamga-incident-queue", adminKey, "All"],
    queryFn: () => api.getEvents(adminKey, { action: ACTED.join(","), limit: LISTED, range: WINDOW }),
    enabled: !!adminKey,
    refetchInterval: 15_000,
  });
  // One kind alone is its own question, so that its list is the latest of
  // that kind and not what is left of the latest of all kinds.
  const only = useQuery({
    queryKey: ["tamga-incident-queue", adminKey, action],
    queryFn: () => api.getEvents(adminKey, { action, limit: LISTED, range: WINDOW }),
    enabled: !!adminKey && action !== "All",
    refetchInterval: 15_000,
    placeholderData: keepPreviousData,
  });
  const list = action === "All" ? all : only;

  const incidents = useMemo(() => list.data?.events ?? [], [list.data]);
  /** How many requests the proxy counted for this list; `incidents` is the newest of them. */
  const listTotal = list.data?.total ?? 0;
  const capped = incidents.length < listTotal;
  /** Listed under this kind for one direction, and counted under a stronger one for what was done the other way. */
  const stronger = action === "All" || list.isPlaceholderData ? 0 : listTotal - (list.data?.action_counts?.[action] ?? listTotal);
  const queueTotal = all.data?.total ?? 0;
  const counts = all.data?.action_counts;
  const switches = offered(all.data ? queueTotal : undefined, counts, action);
  const providers = useMemo(
    () => ["All providers", ...Array.from(new Set(incidents.map((e) => providerName(e.provider)))).sort()],
    [incidents],
  );

  // The question is the kind asked for. The filters below only hide rows of its answer.
  const fresh = useFresh(incidents, list.data && !list.isPlaceholderData ? `queue|${action}` : null);

  const narrowed = provider !== "All providers" || !!query.trim();
  const rows = incidents.filter((e) => {
    if (provider !== "All providers" && providerName(e.provider) !== provider) return false;
    if (!query.trim()) return true;
    const q = query.trim().toLowerCase();
    const f = leadOf(e).finding;
    return [e.request_id, e.model, e.provider, f?.category, f ? kindName(f.category) : ""].some((v) => v?.toLowerCase().includes(q));
  });

  const { openId, open, missing, toggle, close } = useOpenEvent(incidents, adminKey);

  if (!adminKey) {
    return <NoData title="Incidents" lede="The requests that were stopped or redacted, newest first." adminKey={adminKey} />;
  }

  return (
    <>
      <div className="t-pagehead">
        <div>
          <h1>Incidents</h1>
          <p className="t-lede">
            {all.isLoading
              ? "Reading the queue."
              : !all.isError && queueTotal === 0 && all.data
                ? `Nothing was stopped or redacted in ${RANGE_WORDS[WINDOW]}. Requests that pass do not appear here.`
                : `Requests the proxy stopped, redacted, routed or warned about in ${RANGE_WORDS[WINDOW]}, newest first. Open one to see what was found and to triage it.`}
          </p>
        </div>
      </div>

      {list.isError ? (
        <InlineNotification
          kind="error"
          lowContrast
          hideCloseButton
          title="The queue could not be read."
          subtitle="Check that the proxy is running and that the admin key is the right one."
          style={{ marginTop: "1.5rem", maxWidth: "none" }}
        />
      ) : null}

      <div className="t-filters">
        {/* Each kind with the proxy's count of it over the whole window; the counts are the switch. */}
        <ContentSwitcher
          size="md"
          selectedIndex={Math.max(0, switches.findIndex((w) => w.action === action))}
          onChange={({ name }) => setAction(ACTIONS.find((a) => a === String(name)) ?? "All")}
        >
          {switches.map((w) => (
            <Switch key={w.action} name={w.action} text={w.text} />
          ))}
        </ContentSwitcher>
        <Dropdown
          id="provider"
          titleText="Provider"
          hideLabel
          label="Provider"
          size="md"
          items={providers}
          selectedItem={provider}
          onChange={({ selectedItem }) => setProvider(selectedItem ?? "All providers")}
        />
        <div style={{ flex: 1, maxWidth: "28rem" }}>
          <Search
            size="md"
            labelText="Search incidents"
            placeholder="Request ID, model or finding"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        {/* The filters above search the rows that are listed, which may not be every request of the window. */}
        <span className="t-note t-count">
          {narrowed
            ? `${rows.length.toLocaleString("en")} of the ${capped ? "latest " : ""}${incidents.length.toLocaleString("en")} listed match`
            : capped
              ? `Latest ${incidents.length.toLocaleString("en")} of ${listTotal.toLocaleString("en")}`
              : `${listTotal.toLocaleString("en")} listed`}
        </span>
      </div>

      {stronger > 0 ? (
        <p className="t-footnote">
          {stronger.toLocaleString("en")} of these {stronger === 1 ? "is" : "are"} counted under a stronger action, taken on the other side of the same request.
        </p>
      ) : null}

      {list.isLoading ? (
        <div style={{ marginTop: "1.5rem" }}>
          <DataTableSkeleton columnCount={6} rowCount={12} showHeader={false} showToolbar={false} />
        </div>
      ) : (
        <EventTable
          label="Incidents"
          events={rows}
          // The key changes with the filters, so a new set of rows fades in as one.
          swapKey={`${action}|${provider}`}
          fresh={fresh}
          openId={openId}
          open={open}
          missing={missing}
          onToggle={toggle}
          onClose={close}
          adminKey={adminKey}
          empty={
            list.isError && !list.data
              ? "The queue could not be read, so there is nothing to show."
              : incidents.length === 0
                ? action === "All"
                  ? "The queue is empty."
                  : `No request was ${ACTION_WORDS[action].toLowerCase()} in ${RANGE_WORDS[WINDOW]}.`
                : capped
                  ? `No incident among the latest ${incidents.length.toLocaleString("en")} matches these filters. Older ones are not searched here; the event explorer searches the whole window.`
                  : "No incident matches these filters."
          }
        />
      )}
    </>
  );
}
