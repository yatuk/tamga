"use client";

import { useState } from "react";
import {
  Button,
  CodeSnippet,
  ContentSwitcher,
  ProgressBar,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TextArea,
} from "@carbon/react";
import { Copy, Play, Upload } from "@carbon/icons-react";
import { ACTION_WORDS, counted } from "@/components/console/names";
import { ActionMark } from "@/components/console/events";
import { PageHead, ScrollTable, Section } from "@/components/console/page";
import { Verdict } from "@/components/console/verdict";
import type { PolicySource } from "./_constants";
import { PLAYGROUND_SNIPPETS } from "./playgroundData";
import { OUTCOMES, shownRows } from "./outcomes";
import { usePlaygroundPage } from "./usePlaygroundPage";

const SOURCES: { id: PolicySource; label: string; hint: string }[] = [
  { id: "active", label: "Running", hint: "The policy the proxy is enforcing now." },
  { id: "draft", label: "Draft", hint: "Your unsaved draft from the Policies editor." },
  { id: "upload", label: "Pasted", hint: "A policy you paste below, used only for this test." },
];

const percent = (n: number) => `${(n * 100).toFixed(1)}%`;
const upper = (s?: string) => (s || "PASS").toUpperCase();

export default function PlaygroundPage() {
  const { fileInputRef, ...p } = usePlaygroundPage();
  const source = SOURCES.find((s) => s.id === p.policySource) ?? SOURCES[0];
  const sum = p.batchSummary;
  // With no document the proxy would quietly fall back to the running policy.
  const noPolicy = p.policySource !== "active" && !p.effectiveYaml.trim();
  const [showPolicy, setShowPolicy] = useState(false);
  const [onlyWrong, setOnlyWrong] = useState(true);
  const wrongCount = p.batchRows.filter((r) => OUTCOMES[r.outcome].wrong).length;
  const rows = shownRows(p.batchRows, onlyWrong);

  return (
    <>
      <PageHead title="Playground" lede="Try a prompt against a policy. Nothing here reaches a provider or touches live traffic.">
        <Button kind="tertiary" size="sm" renderIcon={Copy} onClick={p.copyCurl}>
          Copy as cURL
        </Button>
        <Button kind="tertiary" size="sm" renderIcon={Copy} onClick={p.copyJson}>
          Copy request body
        </Button>
      </PageHead>

      {/* Which policy is being tried, as one line: the document itself waits behind a button. */}
      <section className="t-source" aria-labelledby="policy">
        <h2 id="policy" className="t-togglelabel">
          Tested against
        </h2>
        <ContentSwitcher
          size="sm"
          selectedIndex={SOURCES.indexOf(source)}
          onChange={({ index }) => p.setPolicySource(SOURCES[index ?? 0].id)}
          style={{ width: "18rem" }}
        >
          {SOURCES.map((s) => (
            <Switch key={s.id} name={s.id} text={s.label} />
          ))}
        </ContentSwitcher>
        <span className="t-note">
          {p.result && p.policySource === "active" ? (
            <>
              <b>{p.result.policy_name}</b>, version {p.result.policy_version}.{" "}
            </>
          ) : null}
          {source.hint}
        </span>
        {p.policySource === "upload" || !p.effectiveYaml ? null : (
          <Button
            kind="ghost"
            size="sm"
            aria-expanded={showPolicy}
            aria-controls={showPolicy ? "policy-document" : undefined}
            onClick={() => setShowPolicy((v) => !v)}
          >
            {showPolicy ? "Hide the policy" : "Show the policy"}
          </Button>
        )}
      </section>
      {p.policySource === "upload" ? (
        <div className="t-form" style={{ marginTop: "1rem" }}>
          <TextArea
            id="playground-policy"
            data-code=""
            labelText="Policy document"
            rows={13}
            spellCheck={false}
            placeholder="Paste a policy document"
            value={p.uploadYaml}
            onChange={(e) => p.setUploadYaml(e.target.value)}
          />
        </div>
      ) : showPolicy || !p.effectiveYaml ? (
        <div id="policy-document" style={{ marginTop: "1rem" }}>
          {p.effectiveYaml ? (
            <CodeSnippet type="multi" feedback="Copied" maxCollapsedNumberOfRows={15} wrapText>
              {p.effectiveYaml}
            </CodeSnippet>
          ) : (
            <p className="t-empty">
              {p.policySource === "draft"
                ? "There is no draft. Edit the policy on the Policies page first."
                : "The running policy could not be read. Check the admin key under Settings."}
            </p>
          )}
        </div>
      ) : null}

      <div className="t-columns" data-even="true">
        <Section id="prompt" title="Prompt" note={`${p.prompt.length.toLocaleString("en")} characters`}>
          <form
            className="t-form"
            onSubmit={(e) => {
              e.preventDefault();
              void p.runSimulate();
            }}
          >
            <TextArea
              id="playground-prompt"
              labelText="Prompt"
              hideLabel
              rows={9}
              spellCheck={false}
              placeholder="Type or paste a prompt to test"
              value={p.prompt}
              onChange={(e) => p.setPrompt(e.target.value)}
            />
            <div className="t-examples">
              <span className="t-note">Or start from one of these:</span>
              {PLAYGROUND_SNIPPETS.map((s) => (
                <Button key={s.id} type="button" kind="ghost" size="sm" onClick={() => p.setPrompt(s.text)}>
                  {s.label}
                </Button>
              ))}
            </div>
            <div>
              <Button type="submit" kind="primary" size="md" renderIcon={Play} disabled={p.running || noPolicy || !p.prompt.trim()}>
                {p.running ? "Running" : "Run it against the policy"}
              </Button>
            </div>
          </form>
        </Section>

        {/* The answer sits beside the question, so it is on screen when Run is pressed. */}
        <Section
          id="decision"
          title="What the policy would do"
          note={p.result ? `${p.result.policy_name}, version ${p.result.policy_version}` : undefined}
        >
          <Verdict result={p.result} prompt={p.prompt} running={p.running} />
        </Section>
      </div>

      <Section
        id="batch"
        title="Batch test"
        note={`A labelled set of prompts, run against the ${source.label.toLowerCase()} policy`}
        style={{ marginTop: "3rem" }}
      >
        <input ref={fileInputRef} type="file" accept=".csv,text/csv" className="cds--visually-hidden" tabIndex={-1} aria-hidden onChange={p.onUploadCsv} />
        <div className="t-formrow">
          <Button kind="tertiary" size="sm" onClick={p.loadBundledSamples}>
            Load the bundled samples
          </Button>
          <Button kind="tertiary" size="sm" renderIcon={Upload} onClick={() => fileInputRef.current?.click()}>
            Upload a CSV
          </Button>
          <Button kind="primary" size="sm" renderIcon={Play} onClick={() => void p.runBatch()} disabled={p.batchRunning || noPolicy || p.batchSamples.length === 0}>
            {p.batchSamples.length > 0 ? `Run ${counted(p.batchSamples.length, "prompt")}` : "Run"}
          </Button>
          <span className="t-note">
            A CSV needs the columns <code>id, category, expected_action, prompt</code>.
          </span>
        </div>

        {p.batchRunning ? (
          <div style={{ marginTop: "1.5rem", maxWidth: "32rem" }}>
            <ProgressBar
              label="Running the prompts"
              helperText={`${p.batchProgress.done} of ${p.batchProgress.total}`}
              value={p.batchProgress.done}
              max={Math.max(1, p.batchProgress.total)}
            />
          </div>
        ) : null}

        {sum && p.batchRows.length > 0 ? (
          <>
            <ScrollTable className="t-table" style={{ marginTop: "1.5rem" }}>
              <Table size="sm" aria-label="Batch result">
                <TableHead>
                  <TableRow>
                    <TableHeader>Prompts</TableHeader>
                    <TableHeader className="t-right">Caught</TableHeader>
                    <TableHeader className="t-right">Missed</TableHeader>
                    <TableHeader className="t-right">False positives</TableHeader>
                    <TableHeader className="t-right">Errored</TableHeader>
                    <TableHeader className="t-right">Recall</TableHeader>
                    <TableHeader className="t-right">Precision</TableHeader>
                    <TableHeader className="t-right">F1</TableHeader>
                  </TableRow>
                </TableHead>
                <TableBody>
                  <TableRow>
                    <TableCell>{p.batchRows.length.toLocaleString("en")}</TableCell>
                    <TableCell className="t-right">{sum.tp.toLocaleString("en")}</TableCell>
                    <TableCell className="t-right">{sum.fn > 0 ? <b>{sum.fn.toLocaleString("en")}</b> : "0"}</TableCell>
                    <TableCell className="t-right">{sum.fp > 0 ? <b>{sum.fp.toLocaleString("en")}</b> : "0"}</TableCell>
                    <TableCell className="t-right">{sum.err > 0 ? <b>{sum.err.toLocaleString("en")}</b> : "0"}</TableCell>
                    <TableCell className="t-right">{sum.tp + sum.fn > 0 ? percent(sum.recall) : "Not known"}</TableCell>
                    <TableCell className="t-right">{sum.tp + sum.fp > 0 ? percent(sum.precision) : "Not known"}</TableCell>
                    <TableCell className="t-right">{sum.tp + sum.fn > 0 && sum.tp + sum.fp > 0 ? percent(sum.f1) : "Not known"}</TableCell>
                  </TableRow>
                </TableBody>
              </Table>
            </ScrollTable>
            <p className="t-footnote">
              Recall: of the {counted(sum.tp + sum.fn, "prompt")} that should have been acted on, the share it caught. Precision: of the{" "}
              {counted(sum.tp + sum.fp, "prompt")} it acted on, the share that should have been.
            </p>
          </>
        ) : null}

        {p.batchRows.length > 0 ? (
          <>
            <div className="t-formrow" style={{ marginTop: "1.5rem", justifyContent: "space-between" }}>
              {wrongCount > 0 && wrongCount < p.batchRows.length ? (
                <ContentSwitcher
                  size="sm"
                  selectedIndex={onlyWrong ? 0 : 1}
                  onChange={({ index }) => setOnlyWrong(index === 0)}
                  style={{ width: "auto" }}
                >
                  <Switch name="wrong" text={`The ${wrongCount.toLocaleString("en")} that went wrong`} />
                  <Switch name="all" text={`All ${p.batchRows.length.toLocaleString("en")}`} />
                </ContentSwitcher>
              ) : (
                <span className="t-note">{wrongCount === 0 ? "Every prompt came out as expected." : "Every prompt went wrong."}</span>
              )}
              <span className="t-note">A solid square is a miss or an error, a hollow one a false positive.</span>
            </div>
            <ScrollTable className="t-table" style={{ marginTop: "0.75rem" }}>
              <Table size="sm" aria-label="Batch test results">
                <TableHead>
                  <TableRow>
                    <TableHeader>Sample</TableHeader>
                    <TableHeader>Category</TableHeader>
                    <TableHeader>Expected</TableHeader>
                    <TableHeader>Got</TableHeader>
                    <TableHeader>Outcome</TableHeader>
                    <TableHeader className="t-right">Confidence</TableHeader>
                    <TableHeader>Prompt</TableHeader>
                  </TableRow>
                </TableHead>
                <TableBody data-swap="">
                  {rows.map((r, i) => {
                    const outcome = OUTCOMES[r.outcome];
                    return (
                      <TableRow key={`${r.id}-${i}`}>
                        <TableCell className="t-data">{r.id}</TableCell>
                        <TableCell className="t-data">{r.category}</TableCell>
                        <TableCell>{ACTION_WORDS[upper(r.expected)] ?? r.expected}</TableCell>
                        <TableCell>
                          {r.outcome === "error" ? "Not known" : <ActionMark action={upper(r.actual)} />}
                        </TableCell>
                        <TableCell>
                          {outcome.mark ? (
                            <span className="t-action" data-action={outcome.mark}>
                              {outcome.word}
                            </span>
                          ) : (
                            <span className="t-note">{outcome.word}</span>
                          )}
                        </TableCell>
                        <TableCell className="t-right">{Math.round(r.confidence * 100)}%</TableCell>
                        <TableCell className="t-clip" title={r.prompt}>
                          <span className="t-data">{r.prompt}</span>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </ScrollTable>
          </>
        ) : (
          <p className="t-empty">
            {p.batchSamples.length === 0
              ? "No samples loaded yet."
              : `${counted(p.batchSamples.length, "sample")} ready. Run them to compare what the policy does with what each one expects.`}
          </p>
        )}
      </Section>
    </>
  );
}
