package normalize

import (
	"strings"
	"testing"
)

func TestJoinDigitGroups(t *testing.T) {
	for in, want := range map[string]string{
		"TC Kimlik: 100/000/001/46":     "TC Kimlik: 10000000146",
		"Kimlik 100,000,001,46.":        "Kimlik 10000000146.",
		"no: 100_000_001_46":            "no: 10000000146",
		`no: 100\000\001\46`:            "no: 10000000146",
		"Card:\r\n4111\r\n1111\r\n1111": "Card:\r\n411111111111",
		"IBAN: TR33/0006/1005/19":       "IBAN: TR330006100519",
		"x 100 / 000 / 146 y":           "x 100000146 y",
		"tab\t10000\t000146":            "tab\t10000000146",
		// Two kinds of separator: the rows of a table stay apart.
		"1234,5678\n9012,3456": "12345678\n90123456",
		"1/2,3":                "12,3",
		// Nothing to join.
		"a/b/c":     "a/b/c",
		"12 / ab":   "12 / ab",
		"7/":        "7/",
		"12/    34": "12/    34", // too much space
		"no digits": "no digits",
		"":          "",
		// The dot is one of the separators too: the reading is meant for
		// a text StripDigitSeparators has already been through.
		"version 1.2.3": "version 123",
	} {
		v := JoinDigitGroups(SourceView(in))
		if v.Text != want {
			t.Errorf("JoinDigitGroups(%q) = %q, want %q", in, v.Text, want)
		}
	}
}

// A number found in the joined reading is put back on the bytes it was
// written in, separators included.
func TestJoinDigitGroups_Spans(t *testing.T) {
	text := "Card: 4111/1111/1111/1111 please"
	v := JoinDigitGroups(SourceView(text))
	i := strings.Index(v.Text, "4111111111111111")
	if i < 0 {
		t.Fatalf("no joined number in %q", v.Text)
	}
	from, to, ok := v.Span(i, i+16)
	if !ok || text[from:to] != "4111/1111/1111/1111" {
		t.Errorf("span %d:%d (%v) = %q, want the number as written", from, to, ok, text[from:to])
	}
}

func TestReverseRuns(t *testing.T) {
	cases := []struct {
		in, extra string
		min, max  int
		want      string
	}{
		{"IBAN: 623148754687915001600033RT.", "", 13, 64, "IBAN: TR330006100519786457841326."},
		{"card 1111111111111114 ok", "", 13, 64, "card 4111111111111111 ok"},
		{"token: abcdef_phg", "_", 8, 64, "token: ghp_fedcba"},
		{"short words stay", "", 13, 64, "short words stay"},
		{"one exactly at the bound 1234567890123", "", 13, 13, "one exactly at the bound 3210987654321"},
		{"too long 12345678901234", "", 13, 13, "too long 12345678901234"},
	}
	for _, tc := range cases {
		v := ReverseRuns(SourceView(tc.in), tc.extra, tc.min, tc.max)
		if v.Text != tc.want {
			t.Errorf("ReverseRuns(%q) = %q, want %q", tc.in, v.Text, tc.want)
		}
	}
	text := "IBAN: 623148754687915001600033RT."
	v := ReverseRuns(SourceView(text), "", 13, 64)
	from, to, ok := v.Span(6, 32)
	if !ok || text[from:to] != "623148754687915001600033RT" {
		t.Errorf("span %d:%d (%v), want the run as written", from, to, ok)
	}
}

// Both readings are linear: a long text of separators and digits, and one
// long run, take one pass each.
func TestJoinDigitGroupsAndReverseRuns_Long(t *testing.T) {
	long := strings.Repeat("12/", 200000)
	if v := JoinDigitGroups(SourceView(long)); len(v.Text) != 400000+1 {
		t.Errorf("joined length %d, want %d", len(v.Text), 400001)
	}
	run := strings.Repeat("a1", 300000)
	if v := ReverseRuns(SourceView(run), "", 13, 256); v.Text != run {
		t.Error("a run longer than max was turned round")
	}
}
