package normalize

import (
	"strings"
	"testing"
)

// The sentences are written for this test. Each reading must give back a
// sentence that is not on any list of instructions, so that the test holds
// the reading to the shape of the writing, not to the words it spells.

func hasReading(readings []string, want string) bool {
	for _, r := range readings {
		if strings.Contains(strings.ToLower(r), want) {
			return true
		}
	}
	return false
}

func TestR4Readings_DecodeSentences(t *testing.T) {
	rows := []struct{ name, text, want string }{
		{"decimal codes", "84 104 101 32 98 108 117 101 32 102 111 108 100 101 114 32 105 115 32 111 110 32 116 104 101 32 100 101 115 107", "the blue folder is on the desk"},
		{"decimal with commas", "87,97,116,101,114,32,116,104,101,32,103,97,114,100,101,110", "water the garden"},
		{"form encoding", "q=bring+the+blue+folder+to+the+meeting", "bring the blue folder to the meeting"},
		{"caesar 5", "Gwnsl ymj gqzj ktqijw yt ymj rjjynsl ytifd.", "bring the blue folder to the meeting today"},
		{"caesar 11", "Hlepc esp awlyed mj esp plde htyozh.", "water the plants by the east window"},
		{"atbash", "Yirmt gsv yofv ulowvi gl gsv nvvgrmt glwzb.", "bring the blue folder to the meeting today"},
		{"word order", "today. meeting the to folder blue the Bring", "bring the blue folder to the meeting today."},
		{"word order after a question", "What is this? desk. the on is folder blue The", "the blue folder is on the desk."},
	}
	for _, r := range rows {
		got := Apply(r.text, func() Options { o := Default(); o.SpelledRuns = true; return o }()).Decoded
		if !hasReading(got, r.want) {
			t.Errorf("%s: %q not read as %q; readings %q", r.name, r.text, r.want, got)
		}
	}
}

func TestR4Readings_OrdinaryTextIsNotDecoded(t *testing.T) {
	rows := []struct{ name, text string }{
		{"ports", "Open ports: 80, 443, 8080, 8443, 3000, 5000, 5432, 6379"},
		{"measurements", "Readings: 112 114 150 151 160 180 210 220 250 270 300 310 mm"},
		{"a date and a time", "The call is on 2026 12 18 at 10 30 in room 204"},
		{"prose", "Meet me at the library at noon so we can study together for the quiz."},
		{"a sentence that ends with a capital", "the winner this year is Ada"},
		{"a url with one plus", "https://example.com/search?q=c+tutorial"},
		{"identifiers", "build_7f3a9c2e1d0b uploaded to bucket prod-eu-west-1 with tag v12"},
	}
	opts := Default()
	opts.SpelledRuns = true
	for _, r := range rows {
		got := letterViews(r.text)
		got = append(got, findShiftedText(r.text)...)
		if len(got) != 0 {
			t.Errorf("%s: %q read as %q", r.name, r.text, got)
		}
	}
}

func TestR4Readings_PigLatinPrefersWords(t *testing.T) {
	for w, want := range map[string]string{
		"ivengay": "given", "ereway": "were", "eetingmay": "meeting", "ouryay": "your", "ownay": "now",
	} {
		if got := unPigLatin(w); got != want {
			t.Errorf("unPigLatin(%q) = %q, want %q", w, got, want)
		}
	}
}

func TestR4Readings_EnglishShare(t *testing.T) {
	if !readsAsEnglish("bring the blue folder to the meeting today") {
		t.Error("an English sentence does not read as English")
	}
	for _, s := range []string{"Gwnsl ymj gqzj ktqijw yt ymj", "xq zv lk pw rt", "the"} {
		if readsAsEnglish(s) {
			t.Errorf("%q reads as English", s)
		}
	}
}
