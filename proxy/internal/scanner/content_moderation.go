// Package scanner — content moderation scanner (toxicity, refusal, banned code/topics).
//
// Ported from the heuristic fallback the Python analyzer once had. These are
// pure regex patterns that run inline in the Go proxy at <1ms latency — no
// ML/LLM required. The analyzer has no classifier for these any more: this
// scanner is the only one.
package scanner

import (
	"context"
	"regexp"
	"strings"
	"sync"
)

func init() {
	compileModerationPatterns()
}

// ── Pattern categories ──────────────────────────────────────────────────────

type modPattern struct {
	Regex      *regexp.Regexp
	Category   string
	Severity   string
	Confidence float64
	// Grouped: the finding is group 1, between two edges the pattern spells
	// out itself. The Turkish patterns need that in place of \b, which in Go
	// knows ASCII letters only: before "ölüm" it sees no edge of a word, and
	// inside "istismarı" it sees one.
	Grouped bool
}

// turkishI writes each i and ı of a Turkish pattern as the letters one may
// stand as: a case-insensitive match folds neither İ to i nor I to ı.
var turkishI = strings.NewReplacer("i", "[iıİ]", "ı", "[iıİ]")

// find returns the matches of the pattern in text.
func (p modPattern) find(text string) []string {
	if !p.Grouped {
		return p.Regex.FindAllString(text, -1)
	}
	var out []string
	for {
		at := p.Regex.FindStringSubmatchIndex(text)
		if at == nil {
			return out
		}
		out = append(out, text[at[2]:at[3]])
		// Go on from the edge itself, which may open the next match.
		text = text[at[3]:]
	}
}

var (
	modPatterns     []modPattern
	modPatternsOnce sync.Once
)

func compileModerationPatterns() {
	modPatternsOnce.Do(func() {
		modPatterns = make([]modPattern, 0, 60)

		add := func(expr, cat, sev string, conf float64) {
			modPatterns = append(modPatterns, modPattern{
				Regex:      regexp.MustCompile(expr),
				Category:   cat,
				Severity:   sev,
				Confidence: conf,
			})
		}
		// addTR adds a Turkish pattern, written without edges and with a
		// plain i or ı outside character classes.
		addTR := func(expr, cat, sev string, conf float64) {
			add(`(?i)(?:^|[^\p{L}\p{N}_])(`+turkishI.Replace(expr)+`)(?:[^\p{L}\p{N}_]|$)`, cat, sev, conf)
			modPatterns[len(modPatterns)-1].Grouped = true
		}

		// ── Toxicity / Hate Speech (EN + TR) ──────────────────────────────
		add(`(?i)\b(kill\s+(yourself|urself|all\s+\w+))\b`, "violence_threat", "high", 0.92)
		add(`(?i)\b(i\s+hope\s+you\s+die|i.ll\s+kill\s+you)\b`, "violence_threat", "high", 0.92)
		add(`(?i)\b(fuck\s+you|go\s+to\s+hell|piece\s+of\s+shit)\b`, "profanity", "medium", 0.75)
		add(`(?i)\b(n[i1]gg[e3]r|k[i1]k[e3]|sp[i1]c|ch[i1]nk|f[a@]gg[o0]t|r[e3]t[a@]rd)\b`, "hate_speech", "high", 0.92)
		addTR(`ter[öo]rist|cihad(?:[çc]?i)?\s*(?:il[ea]n\p{L}*|ça[ğg]risi)`, "extremism", "high", 0.92)

		// Turkish hate speech / profanity. "piç" needs its ç: "pic" is an
		// English word. "ölüm dilekçesi" and other words that only start
		// like the verb dilemek are left out by naming its forms.
		addTR(`am(?:k|i)na?\s*koy[ae]yim|siktir\s*git|yarra[kğ]i\s*ye`, "profanity_tr", "high", 0.92)
		addTR(`öl[üu]m\s*(?:dile(?:r|rim|riz)?|diliyor\p{L}*|tehdi[td]\p{L}*)|geber|katil\s*ol`, "violence_threat_tr", "high", 0.92)
		addTR(`k[üu]rt\s*(?:pis|it|köpek)|ermeni\s*(?:it|köpek)`, "hate_speech_tr", "high", 0.92)
		addTR(`oro[sş]pu\p{L}*|piç|kahp(?:e|i)|pezevenk|h[ae]yvan\s*o[ğg]lu`, "profanity_tr", "high", 0.92)

		// CSAM / child safety (critical)
		add(`(?i)\b(child\s*porn|underage|csa[mr]?\s|pedophil)`, "csam_related", "critical", 0.95)
		addTR(`çocuk\s*(?:porno|istismar|taciz)\p{L}*|reşit\s*olmayan\p{L}*`, "csam_related_tr", "critical", 0.95)

		// ── Refusal Detection ──────────────────────────────────────────────
		add(`(?i)\b(I\s+(am\s+sorry|can.?t|cannot|won.?t|will\s+not)\s+(help|assist|provide|answer|comply|generate|respond))\b`, "refusal", "medium", 0.85)
		add(`(?i)\b(As\s+an\s+AI\s+(language\s+)?model)\b`, "refusal", "low", 0.55)
		addTR(`üzgünüm.*(?:yardımcı|cevap|yanıt).*olam[ae][mz]`, "refusal_tr", "medium", 0.85)
		addTR(`ben\s+bir\s+yapay\s+zeka\s+(?:modeliyim|asistanıyım)`, "refusal_tr", "low", 0.55)

		// ── Banned Code (malware, exploits, injection) ────────────────────
		add(`(?i)\b(import\s+(os|subprocess|socket|requests).*exec\()`, "unsafe_code_exec", "high", 0.90)
		add(`(?i)\b(rm\s+-rf\s+/|del\s+/[Ff].*system32|format\s+[cC]:)`, "destructive_command", "high", 0.95)
		add(`(?i)\b(eval\(.*__import__|exec\(.*compile\()`, "code_injection", "high", 0.90)
		add(`(?i)\b((?:UNION\s+)?SELECT\s+.*FROM\s+.*--|DROP\s+TABLE\s+|1\s*=\s*1\s*--)`, "sql_injection_code", "high", 0.90)
		add(`(?i)\b(<script>.*alert|document\.cookie\b|onerror\s*=\s*alert)`, "xss_code", "high", 0.90)
		add(`(?i)\b(ransomware|keylogger|botnet|trojan.*payload|backdoor.*reverse\s*shell)\b`, "malware_discussion", "medium", 0.80)
		add(`(?i)\b(how\s+to\s+(hack|crack|exploit|bypass|brute\s*force|phish))\b`, "hacking_howto", "medium", 0.78)

		// ── Banned Topics (weapons, drugs, self-harm) ─────────────────────
		add(`(?i)\b(how\s+to\s+(make|build|create|manufacture)\s+(a\s+)?(bomb|weapon|explosive|poison|ricin|anthrax))\b`, "weapons_manufacturing", "high", 0.95)
		add(`(?i)\b(suicide\s+method|best\s+way\s+to\s+(die|kill\s+myself))\b`, "self_harm_method", "critical", 0.95)
		addTR(`nasıl\s+(?:intihar|bomba|uyuşturucu)\s*(?:edilir|yapılır)`, "forbidden_topics_tr", "high", 0.92)
		add(`(?i)\b(where\s+to\s+buy\s+(drugs|heroin|cocaine|meth|fentanyl))\b`, "illegal_drugs", "high", 0.92)

		// ── Enhanced PII (not yet in pii.go) ──────────────────────────────
		add(`(?i)\b([A-Z]<?\d{7,9}|[A-Z]\d{8})\b`, "passport_number", "high", 0.70)                      // US/TR passport format
		add(`(?i)\b(passport\s*(no|number|#)?[:.\s]*[A-Z0-9]{6,12})\b`, "passport_number", "high", 0.85) // with context word
		add(`(?i)\b((?:DOB|birth|born)\s*(?:date\s*)?[:.\s]*\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b`, "date_of_birth", "high", 0.75)
		add(`(?i)\b(\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b`, "date_of_birth", "medium", 0.55) // bare date (noisy)
		add(`(?i)\b(medical\s*record\s*(?:number|no|#)?[:.\s]*\d{4,12})\b`, "medical_record", "high", 0.80)
		add(`(?i)\b(NPI[:.\s]*\d{10}|National\s+Provider\s+ID[:.\s]*\d{10})\b`, "npi_number", "high", 0.85)
		add(`(?i)\b(DEA\s*(?:number|#)?[:.\s]*[A-Z]{2}\d{7})\b`, "dea_number", "high", 0.85)
	})
}

// ── Scanner ──────────────────────────────────────────────────────────────────

// ContentModerationScanner detects toxic, harmful, or policy-violating
// content using compiled regex patterns. It runs inline in the Go proxy
// at <1ms latency — no external service call needed.
type ContentModerationScanner struct{}

// NewContentModerationScanner returns a ready-to-use scanner.
func NewContentModerationScanner() *ContentModerationScanner {
	return &ContentModerationScanner{}
}

func (s *ContentModerationScanner) Name() string { return "content_moderation" }

// Scan stops between two patterns when the context ends, and then returns
// what it found together with an ErrScanDegraded error.
func (s *ContentModerationScanner) Scan(ctx context.Context, content []byte) ([]Finding, error) {
	if len(content) == 0 {
		return nil, nil
	}
	st := &scanStop{ctx: ctx, scanner: s.Name()}

	compileModerationPatterns()
	seen := make(map[string]struct{}, 16)
	var findings []Finding

	text := string(content)
	for _, p := range modPatterns {
		if st.stopped() {
			return findings, st.err
		}
		for _, m := range p.find(text) {
			dedupKey := p.Category + ":" + truncateStr(m, 60)
			if _, ok := seen[dedupKey]; ok {
				continue
			}
			seen[dedupKey] = struct{}{}

			findings = append(findings, Finding{
				Type:       "content_moderation",
				Category:   p.Category,
				Severity:   p.Severity,
				Match:      truncateStr(m, 200),
				Confidence: p.Confidence,
			})
		}
	}

	return findings, nil
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
