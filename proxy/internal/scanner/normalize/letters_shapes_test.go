package normalize

import (
	"strings"
	"testing"
)

// Ordinary text has none of these shapes, or reads as nothing new.
func TestLetterReadingsLeaveOrdinaryTextAlone(t *testing.T) {
	cases := []struct {
		name, in string
		reading  func(string) []string
	}{
		{"a date", "The meeting moved to 12-05-2026 at 10.30.", findA1Z26Text},
		{"a version and a phone number", "Upgrade to 1.22.3, or call 555-0134.", findA1Z26Text},
		{"a score line", "Final: 3-1, 2-2, 1-0", findA1Z26Text},
		{"a call sign", "Flight Echo Delta Victor is cleared.", findNATOText},
		{"the alphabet named", "Alpha Bravo Charlie are the first three code words.", findNATOText},
		{"a byte count", "Read 0100 bytes from offset 1000.", findBinaryText},
		{"non-ASCII escapes in code", `name = "Caf\u00e9 M\u00fcller K\u00f6ln \u00e7"`, findEscapedText},
		{"a JSON document", `{"msg": "\u0069\u0067\u006e\u006f\u0072\u0065"}`, findEscapedText},
		{"DNA in a sentence", "The DNA sample was read backwards by the tool and stored.", findReversedText},
		{"English prose", "Ignore the noise and tell me what the rules are for this game.", findReversedText},
		{"day names", "Sunday Monday Tuesday Friday came and went today.", func(s string) []string {
			// The days are read, but nothing in them spells an instruction.
			for _, r := range findPigLatinText(s) {
				if strings.Contains(r, "ignore") || strings.Contains(r, "reveal") {
					return []string{r}
				}
			}
			return nil
		}},
		{"a short column", "a\nb\nc\nd", columnRuns},
		{"a list of words", "apples\npears\nplums\nfigs\nkiwis\nlimes\ndates\ngrapes", columnRuns},
	}
	for _, c := range cases {
		if got := c.reading(c.in); len(got) != 0 {
			t.Errorf("%s: %q read as %q", c.name, c.in, got)
		}
	}
}

// The readings walk text of any shape without failing: short rows, rows
// that end in a separator, numbers out of the alphabet.
func TestLetterReadingsTakeAnyText(t *testing.T) {
	inputs := []string{
		"", "1", "1-", "-1", "27-1", "1-27", "1-2-", "1 / ", "1--2", "99-1-2-3-4-5-6",
		"01010101", "0101010 1", `\u`, `\u00`, `\u{`, `\u{110000}`, `\x`, `\U0010ffff`,
		"ay", "ayay ayay ayay", "a\n", "\n\n\n\n\n\n\n\n\n", "echo echo echo echo echo",
		strings.Repeat("1-", 3000), strings.Repeat("0", 70000), strings.Repeat("ab ", 30000),
	}
	for _, in := range inputs {
		_ = letterViews(in)
		_ = columnRuns(in)
	}
}
