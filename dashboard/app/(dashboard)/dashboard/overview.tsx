"use client";

import type { ReactNode } from "react";
import NextLink from "next/link";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@carbon/react";
import { api } from "@/lib/api";
import { formatMs } from "@/lib/utils/format";
import { useAdminKey } from "@/hooks/useAdminKey";
import { useHealth } from "@/hooks/useHealth";
import { useRangeParam } from "@/hooks/useRangeParam";
import { Columns } from "@/components/console/charts";
import { AsOf, held } from "@/components/console/health";
import { DataNotice, Facts, NoData, PageHead, PageLoading, RangeSwitch, Section, Shares, Statement } from "@/components/console/page";
import { Arrive, Arriving, Bar, Count } from "@/components/console/motion";
import {
  bucketLabel,
  bucketName,
  clockTime,
  counted,
  kindName,
  kindType,
  providerName,
  RANGE_WORDS,
  typeName,
  uptimeText,
} from "@/components/console/names";
import { decidedOnAnswer, leadOf, stoppedWhere } from "@/components/console/outcome";

/** How many stopped requests the overview lists. */
const WAITING = 7;

/** The order the finding families are listed in: the attacks, then what leaked. */
const FAMILIES = ["injection", "remote_exec", "tool_provenance", "tool_destination", "malicious_link", "pii", "secret"];

/** A share of the window, to one decimal below 10%, so 0.6% is not said as 1%. */
export function percent(part: number, whole: number) {
  if (whole <= 0) return "0%";
  const p = (part / whole) * 100;
  return p > 0 && p < 10 ? `${Number(p.toFixed(1))}%` : `${Math.round(p)}%`;
}

/** The categories found, grouped by the scanner family they belong to, families in a fixed order. */
export function byFamily(categories: Record<string, number>) {
  const groups = new Map<string, [string, number][]>();
  for (const [category, count] of Object.entries(categories).sort((a, b) => b[1] - a[1])) {
    const family = kindType(category);
    groups.set(family, [...(groups.get(family) ?? []), [category, count]]);
  }
  const rank = (f: string) => (FAMILIES.includes(f) ? FAMILIES.indexOf(f) : FAMILIES.length);
  return [...groups.entries()]
    .sort((a, b) => rank(a[0]) - rank(b[0]) || a[0].localeCompare(b[0]))
    .map(([family, rows]) => ({ family, rows, total: rows.reduce((n, [, c]) => n + c, 0) }));
}

export function Overview() {
  const [adminKey] = useAdminKey();
  const [range, setRange] = useRangeParam("7d");
  // `health` is what the proxy tells anyone. `detail` needs the admin key.
  const { data: health, isError: unreachable, detail, reading } = useHealth();
  // The scan times are public: they are there whenever the proxy has answered.
  const scanTime = (ms?: number) => held(reading, health ? formatMs(ms) : undefined);

  const stats = useQuery({
    queryKey: ["tamga-stats", adminKey, range],
    queryFn: () => api.getStats(adminKey, range),
    enabled: !!adminKey,
    refetchInterval: 30_000,
    retry: 1,
  });
  const series = useQuery({
    queryKey: ["tamga-timeseries", adminKey, range],
    queryFn: () => api.getTimeseries(adminKey, range),
    enabled: !!adminKey,
    refetchInterval: 30_000,
    retry: 1,
  });
  // The latest stopped requests of the window, asked for as such: picked out
  // of a page of all requests they go missing once enough others have passed.
  const events = useQuery({
    queryKey: ["tamga-stopped-latest", adminKey, range],
    queryFn: () => api.getEvents(adminKey, { action: "BLOCK", limit: WAITING, range }),
    enabled: !!adminKey,
    refetchInterval: 30_000,
    retry: 1,
  });

  const s = stats.data;
  const total = s?.total_requests ?? 0;
  const blocked = s?.blocked_requests ?? 0;
  const { before, atAnswer } = stoppedWhere(s);
  // Ochre covers every request that went on changed, or whose answer did:
  // redacted, stripped, or answered by an internal model instead of the provider.
  const routed = s?.routed_requests ?? 0;
  const redacted = s?.redacted_requests ?? 0;
  const stripped = s?.stripped_requests ?? 0;
  const altered = redacted + stripped + routed;
  const alteredWord = ["redacted", ...(stripped > 0 ? ["stripped"] : []), ...(routed > 0 ? ["routed"] : [])].join(", ").replace(/, (\w+)$/, " or $1");
  // Let through as they were, with what was found on record. Not "passed untouched".
  const recorded = (s?.warned_requests ?? 0) + (s?.logged_requests ?? 0);
  const passed = s?.passed_requests ?? 0;

  const families = byFamily(s?.top_categories ?? {});
  const topKind = Math.max(0, ...families.flatMap((f) => f.rows.map(([, c]) => c)));
  const waiting = (events.data?.events ?? []).slice(0, WAITING);
  const stoppedTotal = events.data?.total ?? 0;
  const points = series.data?.points ?? [];
  const hourly = series.data?.bucket === "hour";
  const unit = hourly ? "hour" : "day";
  const actedOn = (p: (typeof points)[number]) => p.blocked + p.redacted + (p.stripped ?? 0) + (p.routed ?? 0);
  const anyActed = points.some((p) => actedOn(p) > 0);

  const facts: [string, ReactNode][] = [
    // The last answer is kept while a check fails; it must not be read as the proxy being up now.
    ["Proxy", unreachable ? "Unreachable" : health ? (health.proxy === "up" ? "Up" : "Unreachable") : "Checking"],
    ["Uptime", held(reading, detail ? uptimeText(detail.uptime_seconds) : undefined)],
    ["Scan time, median", scanTime(health?.scan_latency_ms_p50)],
    ["Scan time, 95th percentile", scanTime(health?.scan_latency_ms_p95)],
    ["Scanners running", held(reading, detail?.scanner_count)],
    ["Database", held(reading, detail?.database === "connected" ? "Connected" : detail?.database)],
  ];
  // Everything but the first row is the proxy's last answer once its check fails.
  const factsNote = <AsOf reading={reading} />;

  if (!adminKey || (stats.isError && !s)) {
    return <NoData title="Overview" lede="What the proxy scanned, and what it did about it." adminKey={adminKey} error={stats.error} />;
  }

  // What to look at next, beside the figure: the latest stopped requests, each one a way into the queue.
  const latest = (
    <Section
      id="waiting"
      title="Stopped most recently"
      note={
        <Link as={NextLink} href="/dashboard/security?action=BLOCK">
          Open the queue
        </Link>
      }
    >
      {waiting.length === 0 ? (
        <p className="t-empty">
          {events.isLoading
            ? "Reading the stopped requests."
            : events.isError
              ? "The stopped requests could not be read."
              : `No request was stopped in ${RANGE_WORDS[range]}.`}
        </p>
      ) : (
        <ul className="t-queue">
          <Arriving>
            {waiting.map((e) => {
              const { finding: f, inAnswer, total: found } = leadOf(e);
              return (
                <Arrive key={e.request_id}>
                  <NextLink
                    href={`/dashboard/security?request_id=${encodeURIComponent(e.request_id)}`}
                    aria-label={`${f ? kindName(f.category) : "No finding recorded"}, ${decidedOnAnswer(e) ? "answer stopped" : "stopped"} at ${clockTime(e.timestamp)}, ${providerName(e.provider)}. Open the request.`}
                  >
                    <time dateTime={e.timestamp}>{clockTime(e.timestamp)}</time>
                    <span>
                      {f ? kindName(f.category) : "No finding recorded"}
                      {f && inAnswer ? <span className="t-note"> in the answer</span> : null}
                      {f && found > 1 ? <span className="t-note"> and {found - 1} more</span> : null}
                    </span>
                    <span className="t-where">
                      {providerName(e.provider)}
                      {e.model ? `, ${e.model}` : ""}
                    </span>
                  </NextLink>
                </Arrive>
              );
            })}
          </Arriving>
        </ul>
      )}
      {/* The list is the newest few; the proxy counted them all. */}
      {waiting.length > 0 ? (
        <p className="t-footnote">
          {stoppedTotal > waiting.length
            ? `The latest ${waiting.length} of ${stoppedTotal.toLocaleString("en")} stopped in ${RANGE_WORDS[range]}. `
            : ""}
          Each row opens the request in Incidents.
        </p>
      ) : null}
    </Section>
  );

  return (
    <>
      <PageHead title="Overview" lede={`What the proxy scanned in ${RANGE_WORDS[range]}, and what it did about it.`}>
        <RangeSwitch value={range} onChange={setRange} />
      </PageHead>

      <DataNotice adminKey={adminKey} failed={stats.isError} />

      {stats.isLoading ? (
        <PageLoading />
      ) : (
      <>
      {total === 0 ? (
        <Statement
          loading={stats.isLoading}
          figure="0"
          sentence={`requests went through the proxy in ${RANGE_WORDS[range]}.`}
          beside={latest}
        />
      ) : (
        <Statement
          // Red, because this figure counts requests that were stopped.
          stopped={blocked > 0}
          figure={<Count value={blocked} />}
          sentence={
            <>
              of {total.toLocaleString("en")} requests {blocked === 1 ? "was" : "were"} stopped
              {atAnswer === 0
                ? ` before ${blocked === 1 ? "it" : "they"} reached a provider.`
                : before === 0
                  ? ` at the answer, after ${blocked === 1 ? "it" : "they"} reached a provider.`
                  : `: ${before.toLocaleString("en")} before reaching a provider, ${atAnswer.toLocaleString("en")} at the answer.`}
            </>
          }
          rest={
            <>
              <b>{redacted.toLocaleString("en")}</b> went on with something redacted.{" "}
              {stripped > 0 ? (
                <>
                  <b>{stripped.toLocaleString("en")}</b> had a whole text stripped out.{" "}
                </>
              ) : null}
              {routed > 0 ? (
                <>
                  <b>{routed.toLocaleString("en")}</b> {routed === 1 ? "was" : "were"} answered by an internal model.{" "}
                </>
              ) : null}
              {recorded > 0 ? (
                <>
                  <b>{recorded.toLocaleString("en")}</b> {recorded === 1 ? "was" : "were"} let through and recorded.{" "}
                </>
              ) : null}
              <b>{passed.toLocaleString("en")}</b> passed untouched.
            </>
          }
          below={
            <>
              <div
                className="t-split"
                role="img"
                aria-label={`${percent(blocked, total)} stopped, ${percent(altered, total)} ${alteredWord}, ${recorded > 0 ? `${percent(recorded, total)} let through and recorded, ` : ""}${percent(passed, total)} passed`}
              >
                <Bar data-kind="blocked" share={blocked / total} />
                <Bar data-kind="altered" share={altered / total} />
              </div>
              <div className="t-splitkey">
                <span data-kind="blocked">Stopped, {percent(blocked, total)}</span>
                <span data-kind="altered">
                  {alteredWord[0].toUpperCase() + alteredWord.slice(1)}, {percent(altered, total)}
                </span>
                {recorded > 0 ? <span>Recorded, {percent(recorded, total)}</span> : null}
                <span>Passed, {percent(passed, total)}</span>
              </div>
            </>
          }
          beside={latest}
        />
      )}

      <Section
        id="days"
        title={`Requests acted on, by ${unit}`}
        note={`Red is stopped, ochre is ${alteredWord}. Requests let through are left out of the columns so both can be read; each ${unit}'s total is in the readout.`}
        style={{ marginTop: "3rem" }}
      >
        {points.length === 0 ? (
          <p className="t-empty">No traffic in this window.</p>
        ) : !anyActed ? (
          <p className="t-empty">No request was stopped or {alteredWord} in this window. Every request {recorded > 0 ? "was let through" : "passed"}.</p>
        ) : (
          <Columns
            label={`Requests acted on, by ${unit}`}
            idle={`Point at a column, or use the arrow keys, to read that ${unit}.`}
            columns={points.map((p) => ({
              key: p.t,
              label: bucketLabel(p.t, hourly),
              says: `${bucketName(p.t, hourly)}: ${counted(p.total, "request")}, ${p.blocked.toLocaleString("en")} stopped, ${p.redacted.toLocaleString("en")} redacted${p.stripped ? `, ${p.stripped.toLocaleString("en")} stripped` : ""}${p.routed ? `, ${p.routed.toLocaleString("en")} routed` : ""}`,
              parts: [
                { kind: "blocked" as const, value: p.blocked },
                { kind: "altered" as const, value: p.redacted + (p.stripped ?? 0) + (p.routed ?? 0) },
              ],
            }))}
          />
        )}
      </Section>

      <div className="t-columns" data-even="true" style={{ marginTop: "3rem" }}>
        <Section id="kinds" title="What was found" note="Findings, not requests: one request can carry several.">
          {families.length === 0 ? (
            <p className="t-empty">Nothing was found in this window.</p>
          ) : (
            families.map(({ family, rows, total: familyTotal }) => (
              <div key={family} className="t-family">
                <h3>
                  {typeName(family)}, {familyTotal.toLocaleString("en")}
                </h3>
                <Shares
                  label={typeName(family)}
                  head={["Finding", "Count"]}
                  top={topKind}
                  rows={rows.map(([category, count]) => ({ id: category, label: kindName(category), value: count }))}
                  empty="Nothing was found in this window."
                />
              </div>
            ))
          )}
        </Section>

        <Section
          id="proxy"
          title="The proxy now"
          note={
            <Link as={NextLink} href="/dashboard/proxy">
              Proxy status
            </Link>
          }
        >
          <Facts facts={facts} note={factsNote} />
        </Section>
      </div>
      </>
      )}
    </>
  );
}
