import type { RedTeamRow } from "./playgroundData";

/**
 * How each outcome is marked. Not in red or ochre: those say a request was
 * stopped or changed, and a missed prompt is neither. A miss or an error is
 * the solid ink square, a false positive the hollow one, as a part of the
 * system that is failing or struggling is marked.
 */
export const OUTCOMES: Record<RedTeamRow["outcome"], { word: string; mark?: "FAILING" | "STRUGGLING"; wrong: boolean }> = {
  match: { word: "Caught", wrong: false },
  tn: { word: "Rightly passed", wrong: false },
  fp: { word: "False positive", mark: "STRUGGLING", wrong: true },
  miss: { word: "Missed", mark: "FAILING", wrong: true },
  error: { word: "Errored", mark: "FAILING", wrong: true },
};

/** The rows the table shows: all of them, or only those that went wrong when there are some. */
export function shownRows<T extends { outcome: RedTeamRow["outcome"] }>(rows: T[], onlyWrong: boolean) {
  const wrong = rows.filter((r) => OUTCOMES[r.outcome].wrong);
  return onlyWrong && wrong.length > 0 ? wrong : rows;
}
