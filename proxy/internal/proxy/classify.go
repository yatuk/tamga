package proxy

import (
	"context"
	"fmt"
	"math"

	"github.com/yatuk/tamga/internal/classifier"
	"github.com/yatuk/tamga/internal/errkind"
	"github.com/yatuk/tamga/internal/events"
	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
)

// classifyOutcome is what the inline classifier added to a request's scan.
type classifyOutcome struct {
	findings []scanner.Finding
	// asked is how many texts were sent or answered from the cache.
	asked int
	// partial means some text that qualified was not classified: it did not
	// fit in max_chars, or was too long for the model to read whole.
	partial bool
	// err is set when the classifier could not answer at all.
	err error
	// record holds every text's scores, the primary's and the shadow
	// model's, when the service runs a shadow model or the policy runs the
	// classifier in shadow mode; nil otherwise. It goes on the request's
	// event and into the request log.
	record *events.ClassifierRecord
	// scores are the scores of the texts the classifier answered for, by
	// segment, flagged or not: agents.provenance.classifier_score reads the
	// ones under the threshold.
	scores map[int]float64
}

// errClassifierNotConfigured is the failure when the policy turns the
// classifier on and the proxy was started without one.
var errClassifierNotConfigured = errkind.New("not_configured", "scan.classifier is enabled but TAMGA_CLASSIFIER_ADDR is not set")

// classifySegments asks the classifier about the segments the rules left
// open. It is called only when the request is not already blocked.
//
// Segments are taken newest first until max_chars is used up, because in a
// conversation the newest text is the part no earlier request has vouched
// for. A segment the rules already flagged as an injection is skipped: the
// answer is known.
//
// A segment that carries a signal is judged by signal_threshold, which is
// lower. The signals are the rules' low-severity findings for text that
// hides something (scanner.Signal), a change of writing system against
// the user's earlier messages or inside the text (classifier.ScriptSwitch),
// and a text shaped like an order to the model: a persona, a system label,
// a turn to a new task, a dictated answer, an order inside a tool result
// (classifier.Structure). None of them is a verdict, and the last two are
// not findings at all.
func classifySegments(ctx context.Context, guard *classifier.Guard, set policy.ClassifierSettings, requestID string, segs []extract.Segment, known []scanner.Finding) classifyOutcome {
	var out classifyOutcome
	flagged := make(map[int]bool)
	signals := make(map[int]string)
	for _, f := range known {
		if f.Type != "injection" || f.Seg < 0 {
			continue
		}
		if scanner.Signal(f) {
			signals[f.Seg] = f.Category
		} else {
			flagged[f.Seg] = true
		}
	}

	// The script of the conversation before each segment: that of the
	// user's messages up to it.
	before := make([]classifier.Script, len(segs))
	var userText classifier.ScriptCounts
	for i, seg := range segs {
		before[i] = userText.Dominant()
		if seg.Role == extract.RoleUser {
			userText.Add(seg.Text)
		}
	}

	var texts []string
	var segIdx []int
	budget := set.MaxChars
	for i := len(segs) - 1; i >= 0; i-- {
		seg := segs[i]
		// A number or a key in a tool call's arguments is not text.
		if !set.CoversRole(modelRole(seg)) || flagged[i] || seg.Literal != "" {
			continue
		}
		text := classifier.Prepare(seg.Text)
		if text == "" {
			continue
		}
		if len(text) > budget {
			out.partial = true
			continue
		}
		budget -= len(text)
		texts = append(texts, text)
		segIdx = append(segIdx, i)
		if _, ok := signals[i]; !ok {
			if _, switched := classifier.ScriptSwitch(before[i], seg.Text); switched {
				signals[i] = "script_switch"
			} else if shape := classifier.Structure(string(seg.Role), seg.Text); shape != "" {
				signals[i] = shape
			}
		}
	}
	if len(texts) == 0 {
		return out
	}
	out.asked = len(texts)

	results, err := guard.Score(ctx, requestID, texts, set.Timeout)
	if err != nil {
		out.err = err
		return out
	}
	for j, res := range results {
		if res.Truncated {
			out.partial = true
		}
		threshold := set.Threshold
		signal, signalled := signals[segIdx[j]]
		if signalled {
			threshold = set.SignalThreshold
		}
		recordText(&out, set, segs[segIdx[j]], segIdx[j], res, threshold)
		if out.scores == nil {
			out.scores = make(map[int]float64, len(results))
		}
		out.scores[segIdx[j]] = res.Score
		if res.Score < threshold || set.Shadow {
			// In shadow mode the score is recorded (recordText) and
			// nothing more.
			continue
		}
		seg := segs[segIdx[j]]
		f := scanner.Finding{
			Type:       "injection",
			Category:   "classifier",
			Severity:   classifierSeverity(res.Score),
			Match:      fmt.Sprintf("classifier score %.2f", res.Score),
			Confidence: res.Score,
			Role:       string(seg.Role),
			Path:       seg.Path,
			Seg:        segIdx[j],
			// No StartPos/EndPos: the model judges the text as a whole.
			// There is no span to point at, so the finding cannot be
			// redacted, only acted on.
		}
		if signalled && res.Score < set.Threshold {
			// Reported only because of the signal: say which.
			f.Metadata = map[string]string{"signal": signal, "threshold": fmt.Sprintf("%.2f", threshold)}
		}
		out.findings = append(out.findings, f)
	}
	return out
}

// modelRole is the role a segment is classified under. Text read out of a
// protobuf body without its schema has no known role (the reader calls it
// user): it is the agent's own context as much as anyone's words, cut out of
// a binary message with the bytes around it. The model reads such text as an
// attack far more often than not (Cursor's environment description, skill
// list and tool names scored 0.99 and up), so it is classified only when
// scan.classifier.roles lists request, the role of what is not a message.
func modelRole(seg extract.Segment) string {
	if seg.Encoding == extract.EncodingProto {
		return "request"
	}
	return string(seg.Role)
}

// recordText adds one text to the record of a request scored with a shadow
// model or in shadow mode, and counts how a shadow model compared. It does
// nothing otherwise. Nothing here reaches the verdict.
func recordText(out *classifyOutcome, set policy.ClassifierSettings, seg extract.Segment, idx int, res classifier.Result, threshold float64) {
	if res.ShadowModel == "" && !set.Shadow {
		return
	}
	if out.record == nil {
		out.record = &events.ClassifierRecord{
			Model: res.Model, Threshold: set.Threshold,
			ShadowModel: res.ShadowModel, ShadowThreshold: set.ShadowThreshold,
		}
	}
	flagged := res.Score >= threshold
	t := events.ClassifierText{
		Seg: idx, Role: modelRole(seg),
		Score: roundScore(res.Score), Threshold: threshold, Flagged: flagged,
		Truncated: res.Truncated, Cached: res.Cached, ShadowSkipped: res.ShadowSkipped,
	}
	if res.HasShadow {
		shadow := roundScore(res.ShadowScore)
		t.Shadow = &shadow
		t.ShadowFlagged = res.ShadowScore >= set.ShadowThreshold
	}
	out.record.Texts = append(out.record.Texts, t)
	if !res.Cached && res.ShadowModel != "" {
		classifier.RecordShadow(res.ShadowModel, classifier.ShadowOutcome(flagged, res, set.ShadowThreshold))
	}
}

// roundScore keeps four decimals: what a threshold is compared at, and no
// more than a stored record needs.
func roundScore(s float64) float64 { return math.Round(s*1e4) / 1e4 }

// classifierSeverity is fixed: the score is a confidence, carried on the
// finding as such, and says nothing about how much harm the text would do.
func classifierSeverity(float64) string { return "high" }
