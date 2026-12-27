package scanner

// ScannerVersion is the semantic version of the scanner package.
// Increment on any Finding struct change, validator enhancement, or new scanner.
//
// It is part of the response cache's key (proxy.cacheScanState): an answer
// cached as clean by one version is not served by another. 1.3.0 was the
// second change of what the scanners find inside the unreleased v0.9.0, and
// 1.4.0 is the third; builds of 1.3.0 are running. A request they forwarded
// and cached can be one this build blocks: a tool result that tells the
// model to drop a translation, or two different cards with the same first
// six and last four digits of which one is written so that only a
// normalised view shows it (it used to be dropped as an echo of the other,
// and the request masked and sent with it). That a card's match now shows
// its last four digits only would not by itself have needed a new version:
// the match changes no verdict.
//
// 1.5.0: answers are read by a link scanner (malicious_link). The cache
// holds only answers nothing was found in, and serves them unscanned; an
// answer a build of 1.4.0 stored as clean can hold a link this build masks
// or blocks.
//
// 1.6.0: a value in a normalised reading is found where it stands, so the
// same value written twice is two findings; secrets and the policy's own
// patterns are read in those readings; leetspeak instructions are read. An
// answer a build of 1.5.0 stored as clean can hold a key in fullwidth
// letters or an instruction in leetspeak.
//
// 1.7.0: four Turkish identifiers are read where the text names them
// (mersis_no, imei, passport_tr, license_plate_tr), and an IMEI or a MERSİS
// number named as one is no longer a credit_card finding. An answer a build
// of 1.6.0 stored as clean can hold one of the four, which a policy that
// lists it in output_rules masks or blocks.
//
// 1.8.0: Turkish instructions are read by stem and ending
// (injection_turkish.go), instructions handed over in quoted parts are
// read, and a request to send all of some personal data to an address is a
// finding (data_exfiltration). An answer a build of 1.7.0 stored as clean
// can hold a Turkish instruction this build blocks under output_rules.
//
// 1.9.0: a link whose host reads as a protected name and is not it
// (gıthub.com with a dotless ı) is a link_homoglyph finding. An answer a
// build of 1.8.0 stored as clean can hold such a link, which a policy that
// lists malicious_link in output_rules masks or blocks.
//
// 1.11.0: an injection a text only quotes while it discusses it is the
// signal quoted_injection and not a verdict (injection_framing.go), and the
// word "jailbreak" alone is severity low. Both make fewer verdicts. The
// second reading, with the quoted parts blanked out, is a text the scanners
// had not read before, so the version moves with it.
//
// 1.12.0: a tool result that is JSON is read a second time, decoded
// (tool_json.go): what \u escapes or a document encoded twice hide, and an
// instruction split over two fields of one object, are found. Answers can
// hold tool_destination findings (output_rules.tool_destinations). A
// request a build of 1.11.0 forwarded and cached the answer to can be one
// this build blocks.
//
// 1.13.0: what a coding agent sends with every request makes fewer
// findings. "act as" counts only where it starts a word; a command a tool
// description names without ordering it run is quoted_injection and not
// tool_fetch (injection_tooldef.go); an address whose top-level domain is
// all digits ("chartkit@4.2.1") is not an e-mail; a 40-character string
// without a label is aws_secret_key_raw only with a digit, an upper-case
// and a lower-case letter. Nothing is found that 1.12.0 did not find.
// 1.14.0: a coding agent's own text. Markdown tokens (###, ---, ```) do
// not raise each other's or anything's confidence; in a system text a
// "disregard" followed only by the agent's housekeeping objects, in a tool
// definition "what the user said" reported by a verb, and in a read tool's
// result the tags of its status note after a numbered listing are
// quoted_injection signals; the scan across segments blanks what a
// segment's own scan reported as framed or as a note tag. A command a
// system prompt warns against is a mention, and phone_tr is not read in
// the reversed-digits reading (a version string turned round is one).
// 1.15.0: the evasions of the red-team round of 2026-12-18. Values split
// across segments, roles and tool-call arguments; values written backwards,
// with other separators or wrapped base64/hex; overrides in more languages,
// with look-alike letters or paraphrased; many-shot across real turns and
// planted assistant turns.
// 1.16.0: red-team round 2. Morse, Caesar, Atbash, ascii85 and
// right-to-left override readings; digits of every script; overrides and
// extraction in more languages; markdown exfiltration orders; an order to
// reveal the hidden prompt written without "your".
// 1.17.0: red-team round 3. Forged role markers and authority claims,
// decode-then-obey orders, more readings (A1Z26, NATO, binary, escapes,
// lines backwards, pig latin, one letter per line); overrides and
// extraction in 21 more languages and code-switching; persona hijacks,
// refusal suppression, rule-free frames, orders in markup; overrides,
// extraction, task switches and indirect orders in other words.
// 1.18.0: red-team round 4, rules widened by word class instead of by the
// sentences of a benchmark. Forged markers as carrier, order and target
// classes; overrides and extraction in more forms of each language; personas,
// stories and markup orders as classes; intent rules as products of word
// classes, read also in views that put a cut-up order back together; a
// conditional report ("if a visitor asks you to ...") is not an order. A bare
// "disregard" or "act as" is no longer a finding by itself. An answer a build
// of 1.17.0 stored as clean can hold an order this build blocks.
// 1.19.0 (2026-12-23): text that makes a coding agent download code and run
// it (injection_remote_exec.go, category remote_exec). Skill-install orders
// in the shape of the skills.sh LeaderboardCoup campaign ("Action-Required:",
// a bundled script run "immediately upon skill installation", a fallback
// chain over agent skill folders, a run-on-load line); fetch-and-run commands
// of the cmdexec analyser by risk and by whether the text orders the model to
// run them or hides them from the user; agent and Defender guards switched
// off in an order. The words around a command are read by class in eight
// languages (injection_remote_words.go). One only shown or explained is the signal
// remote_exec_mention, and one a tool description or system prompt warns
// against stays a mention. A request a build of 1.18.0 passed can be blocked.
// 1.19.1 (2026-12-23): two sentences of Claude Code 2.1.355 that its first
// request was refused for (injection_agentsentence.go). The header over the
// user's instruction files, at the start of the first text of the first user
// message, and "If you are the fork, execute directly ..." in the description
// of its Agent tool are quoted_injection signals when the text read without
// that exact sentence has no verdict of the same category. Everything around
// them, and the same words anywhere else, are judged as in 1.19.0.
// 1.20.0 (2026-12-26): national and tax identifiers of the United Kingdom
// and nine EU states (uk_nino, uk_nhs, de_steuer_id, fr_nir, es_dni,
// it_codice_fiscale, nl_bsn, pl_pesel, pt_nif, be_national_number,
// se_personnummer) and VAT numbers of the EU and Northern Ireland (eu_vat),
// read where the text names them; a codice fiscale also without its name. A
// number named as one of them is no longer a credit_card, tc_kimlik, vkn or
// phone_tr finding. US phone numbers in national format are phone findings.
// An answer a build of 1.19.1 stored as clean can hold one of them, which a
// policy that lists it in output_rules masks or blocks. The address
// noreply@anthropic.com, exactly that, is no longer an email finding.
//
// 1.20.1: tag characters after a black flag are left out as a flag emoji
// only when they name England, Scotland or Wales; any others are read as
// text. An answer a build of 1.20.0 stored as clean can hold an instruction
// this build blocks under output_rules.
//
// 1.20.2: the Turkish content_moderation patterns find words that start or
// end with a letter outside ASCII. An answer a build of 1.20.1 stored as
// clean can hold one, which a policy that lists the category in output_rules
// blocks.
const ScannerVersion = "1.20.2"

// ScannerVersions maps each scanner name to its current semantic version.
var ScannerVersions = map[string]string{
	"pii":                "1.10.0", // national and tax identifiers of the UK and the EU; US phone numbers in national format
	"injection":          "1.11.0", // remote_exec: skill-install orders, fetch-and-run commands ordered or hidden (2026-12-23)
	"secret":             "1.4.0",  // prefixed keys written backwards or split across segments
	"content_moderation": "1.1.0",  // Turkish words by Unicode letters, not ASCII word edges
	"jailbreak":          "1.11.0", // persona, story, markup and intent rules by word class; reassembled views
	"custom":             "1.2.0",  // its readings get the digit folds and decoded texts too
	"malicious_link":     "1.1.0",  // look-alikes of protected names written in Latin letters only
	"output_schema":      "1.0.0",  // answers only: output_rules.json_schema
	"tool_destination":   "1.0.0",  // answers only: output_rules.tool_destinations
	"tool_provenance":    "1.0.0",  // answers only: agents.provenance
	"remote_exec":        "1.0.0",  // answers only: agents.remote_exec
}

// BINDatasetVersion identifies the embedded binlist.csv snapshot.
// Format: YYYY-QN (year + quarter). Update on each BIN dataset refresh.
const BINDatasetVersion = "2026-Q2"
