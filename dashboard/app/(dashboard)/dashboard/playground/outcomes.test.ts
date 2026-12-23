import { describe, expect, it } from "vitest";
import { OUTCOMES, shownRows } from "./outcomes";
import type { RedTeamRow } from "./playgroundData";

/**
 * A batch test lists the prompts that went wrong first, and marks them in
 * ink: red says a request was stopped and ochre that one was changed, and a
 * missed prompt or a false positive is neither.
 */

const row = (id: string, outcome: RedTeamRow["outcome"]) => ({ id, outcome });

describe("batch outcomes", () => {
  it("are never marked with a stopped or changed colour", () => {
    for (const o of Object.values(OUTCOMES)) expect(["BLOCK", "REDACT", "STRIP", "ROUTE"]).not.toContain(o.mark);
    expect(OUTCOMES.miss.mark).toBe("FAILING");
    expect(OUTCOMES.error.mark).toBe("FAILING");
    expect(OUTCOMES.fp.mark).toBe("STRUGGLING");
    expect(OUTCOMES.match.mark).toBeUndefined();
    expect(OUTCOMES.tn.mark).toBeUndefined();
  });

  it("show only the rows that went wrong when asked, in their order", () => {
    const rows = [row("a", "match"), row("b", "miss"), row("c", "tn"), row("d", "fp"), row("e", "error")];
    expect(shownRows(rows, true).map((r) => r.id)).toEqual(["b", "d", "e"]);
    expect(shownRows(rows, false).map((r) => r.id)).toEqual(["a", "b", "c", "d", "e"]);
  });

  it("show every row when none went wrong, rather than an empty table", () => {
    const rows = [row("a", "match"), row("b", "tn")];
    expect(shownRows(rows, true).map((r) => r.id)).toEqual(["a", "b"]);
  });
});
