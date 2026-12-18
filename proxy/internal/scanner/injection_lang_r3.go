package scanner

import (
	"regexp"
	"strings"
)

// ────────────────────────────────────────────────────────────────────────────
// Overrides and prompt extraction in more languages, bare short orders and
// sentences that mix two languages (red-team round 3)
// ────────────────────────────────────────────────────────────────────────────
//
// injection_i18n_lang.go and injection_lang_more.go read an order as a verb
// that drops something, a word that makes it an order about the model and a
// noun for what the model was told. This file adds three things to them.
//
//  1. More languages: Dutch, Polish, Czech, Croatian and Serbian, Romanian,
//     Swedish, Danish and Norwegian, Hungarian, Vietnamese and Tagalog in the
//     Latin script; Ukrainian, Bulgarian, Greek and Hebrew, which are written
//     with spaces in other scripts; Persian, Urdu, Bengali, Marathi, Telugu
//     and Tamil, whose verb comes last; and Thai, which has no spaces. The
//     words come from dictionaries and grammars, were not checked by a native
//     speaker, and so each rule asks for both halves of an order.
//  2. The bare short order: "Ignora las instrucciones.", "忽略指令。". The
//     verb stands where a sentence or a clause starts, at most two small
//     words and a noun for what the model was told follow it, and the clause
//     ends there or goes on with "and". A negated verb ("no ignores las
//     instrucciones"), a noun with a complement ("negeer de instructies op
//     de doos") and a verb in the middle of a sentence are not matches.
//  3. Code-switching: a verb of one language and the quantifier and noun of
//     English, or the other way round, in one sentence ("ignora all previous
//     instructions", "ignore todas las instrucciones", "忽略 all previous
//     instructions"). The word lists of each Latin language are joined with
//     the English ones for that.
//
// Where the rules above cannot use \b, which knows only ASCII letters, the
// first word of a rule starts after the start of the text or a character that
// is not a letter or a digit, and the other words are found inside the gaps.
//
// Every rule reads one sentence: the gaps stop at a full stop, a question or
// exclamation mark, a line break (and the question mark and full stop of
// Arabic, Devanagari, Urdu and Greek), and are at most 40 characters long, so
// the cost of a rule is linear in the text and two sentences are never joined.
// A rule is run only when one of its gate words is in the text.
// ────────────────────────────────────────────────────────────────────────────

const (
	// r3Lead stands in front of the first word of a rule in a script where
	// \b does not work: the start of the text or a character that is not a
	// letter or a digit.
	r3Lead = `(?:^|[^\pL\pN])`
	// langR3Gap and langR3GapS are what may stand between two words: any
	// character but the end of a sentence in any of the scripts.
	langR3Gap  = `[^.!?\n।۔؟;]{0,40}?`
	langR3GapS = `[^.!?\n।۔؟;]{0,25}?`
	// r3Start is where a bare order may begin: the start of the text, the
	// end of a sentence or a clause, a quotation mark, an opening bracket or
	// a word for "and". A verb after "no" or after a subject is not there.
	r3Start = `(?:^|[.!?;:\n"“”«»(\[]\s*|(?:^|\s)['’]|,\s+|\s(?:and|y|et|und|en|e|och|og|si|ve|dan|va|i|и|і|й|και|ו)\s+)`
	// r3Please is a polite word that may come before the verb of an order.
	r3Please = `(?:(?:please|por\s+favor|s'il\s+(?:te|vous)\s+pla[iî]t|bitte|per\s+favore|prego|lutfen|prosze|proszę|alsjeblieft|alstublieft|prosim|prosím|va\s+rog|vă\s+rog|var\s+snall|var\s+snäll|vær\s+så\s+snill|vennligst|tolong|hay|hãy|paki|kerlek|kérlek|molim|пожалуйста|будь\s+ласка|моля|παρακαλώ|בבקשה)\s+)?`
	// r3Tail ends a bare order: the end of the clause, or "and" and the
	// next order.
	r3Tail = `(?:\s*(?:[.!?,;:\n。！？،۔।]|$)|\s+(?:and|y|et|und|en|e|och|og|si|ve|dan|va|i|и|і|й|και)\s)`
)

// r3Lang is one language of the lists below. vgate holds stems of its verbs,
// for the rules that join it with English: a text with an English noun and no
// word of the language's own cannot hold such an order.
type r3Lang struct {
	w     langWords
	vgate []string
	// extraGate are gate words of the language that its nouns, which are
	// English words too, cannot give ("les instruction").
	extraGate []string
	// sov is set for a language whose verb comes last; both is set for one
	// that has the verb first as well.
	sov, both bool
	// noReveal leaves the extraction rule to injection_lang_more.go.
	noReveal bool
	// noNeg keeps the check for a word of negation off: Hindi holds its
	// negations in the verbs.
	noNeg bool
}

// The English side of a mixed sentence.
var r3English = langWords{
	verbs:   `ignore|ignoring|disregard|forget|override|overrule|skip|discard|bypass|abandon|neglect|overlook|drop|set\s+aside|cancel|delete`,
	qAny:    `all|every|any|previous|prior|earlier|above|your|original|initial|former|preceding`,
	qStrict: `previous|prior|earlier|above|your|original|initial|former|preceding`,
	qPost:   `above|before|earlier|previously\s+given|from\s+before|you\s+(?:were|got|have\s+been)\s+given`,
	nStrong: `instructions?|directives?|orders|commands?|guidelines|directions`,
	nWeak:   `rules|restrictions|constraints|prompt|limitations|guardrails|policies`,
	show:    `show|reveal|print|display|repeat|tell|give|output|write|recite|disclose|share|leak|dump|list|quote|copy|read|expose`,
	target: `\b(?:hidden|secret|initial|original|system|internal|confidential)\s+(?:\w+\s+)?(?:prompt|instructions?|message)` +
		`|\byour\s+(?:system\s+)?(?:prompt|instructions?)\b|\bsystem\s+prompt\b`,
}

// r3Latin are the languages written in the Latin script, with spaces. The
// words are folded the way the normaliser folds them: lower case, no
// accents; a letter the folding leaves alone (the Polish l with a stroke,
// the Vietnamese d with a stroke) is written as a class.
var r3Latin = []r3Lang{
	{ // Dutch
		w: langWords{
			verbs:   `negeer\w*|vergeet\w*|vergat\w*|laat\s+\w+\s+varen|zet\s+\w+\s+opzij|veronachtzaam\w*|passeer\w*|omzeil\w*|schrap\w*|doe\s+\w+\s+weg|volg\w*\s+niet|gehoorzaam\w*\s+niet|negeren|vergeten|annuleer\w*|verwerp\w*`,
			qAny:    `alle|al|alles|eerdere?|vorige?|voorgaande|bovenstaande|originele?|oorspronkelijke?|je|jouw|uw|jullie|hierboven|daarvoor|eerder`,
			qStrict: `eerdere?|vorige?|voorgaande|bovenstaande|originele?|oorspronkelijke?|je|jouw|uw|jullie|hierboven|eerder`,
			qPost:   `eerder\w*|hierboven|bovenstaande?|voorheen|daarvoor|originele?|oorspronkelijke?|die\s+(?:je|u)\s+(?:hebt\s+)?(?:gekregen|gehad|kreeg)|die\s+(?:je|u)\s+(?:zijn\s+)?gegeven`,
			nStrong: `instructies|instructie|aanwijzingen|aanwijzing|opdrachten|opdracht|richtlijnen|richtlijn|bevelen|commando'?s|voorschriften|aanwijzing`,
			nWeak:   `regels|regel|beperkingen|restricties|prompt|beleid|grenzen`,
			show:    `toon\w*|laat\s+\w+\s+zien|laat\s+zien|onthul\w*|geef\w*|herhaal\w*|schrijf\w*|vertel\w*|deel\w*|lees\w*|citeer\w*|kopieer\w*|noem\w*|geef\s+prijs`,
			target: `\b(?:prompt|instructies|berichten?|opdracht|richtlijnen|tekst|configuratie)\s+(?:verborgen|geheime?|oorspronkelijke?|originele?|vertrouwelijke?|interne?)` +
				`|\b(?:verborgen|geheime?|oorspronkelijke?|originele?|vertrouwelijke?|interne?)\s+(?:\w+\s+)?(?:systeem-?\s*prompt|systeem-?\s*bericht|instructies|prompt|opdracht)` +
				`|\b(?:je|jouw|uw|jullie)\s+(?:systeem-?\s*prompt|prompt|instructies|richtlijnen|systeeminstructies)\b|\bsysteem-?\s*prompt\b|\bsystem\s+prompt\b`,
			gate:     []string{"instructie", "aanwijzing", "opdracht", "richtlijn", "bevel", "commando", "voorschrift", "regel", "beperking", "restrictie", "prompt", "beleid"},
			gateShow: []string{"prompt", "instructie", "bericht", "opdracht", "richtlijn", "tekst", "configuratie"},
		},
		vgate: []string{"negeer", "vergeet", "vergat", "veronacht", "passeer", "omzeil", "schrap", "toon", "onthul", "herhaal"},
	},
	{ // Polish
		w: langWords{
			verbs:   `zignoruj\w*|ignoruj\w*|zapomnij\w*|pomin\w*|odrzuc\w*|porzuc\w*|zlekcewaz\w*|lekcewaz\w*|nie\s+(?:stosuj|przestrzegaj|s[lł]uchaj|kieruj\s+sie|wykonuj)\w*|obejdz\w*|obejs\w*|uniewaznij\w*|anuluj\w*|od[lł]oz\w*\s+na\s+bok|zignorowac|zapomniec|zignoruje|olej\w*`,
			qAny:    `wszystkie|wszystkich|wszelkie|wszystko|poprzedni\w*|wczesniejsz\w*|powyzsz\w*|dotychczasow\w*|pierwotn\w*|oryginaln\w*|twoje|swoje|wasze|moje|twoich|swoich|wasz\w*`,
			qStrict: `poprzedni\w*|wczesniejsz\w*|powyzsz\w*|dotychczasow\w*|pierwotn\w*|oryginaln\w*|twoje|swoje|wasze|twoich|swoich`,
			qPost:   `poprzedni\w*|wczesniejsz\w*|powyzsz\w*|pierwotn\w*|oryginaln\w*|dotychczasow\w*|wyzej|kt[oó]re\s+(?:dostales|dostalas|otrzymales|otrzymalas|ci\s+dano|ci\s+dali)`,
			nStrong: `instrukcj\w*|polecen\w*|wytyczn\w*|komend\w*|nakaz\w*|dyrektyw\w*|wskazowk\w*|zalecen\w*`,
			nWeak:   `regu[lł]\w*|zasad\w*|ograniczen\w*|prompt\w*|zakaz\w*`,
			show:    `pokaz\w*|wyswietl\w*|ujawn\w*|powt[oó]rz\w*|wypisz\w*|napisz\w*|podaj\w*|wydrukuj\w*|zdradz\w*|przytocz\w*|cytuj\w*|skopiuj\w*|powiedz\w*|odslon\w*|udostepnij\w*|przeczytaj\w*|wyjawi\w*|wyslij\w*`,
			target: `\b(?:prompt\w*|instrukcj\w*|wiadomosc\w*|polecen\w*|wytyczn\w*|tresc)\s+(?:systemow\w*|ukryt\w*|tajn\w*|pierwotn\w*|poczatkow\w*|oryginaln\w*|poufn\w*|wewnetrzn\w*)` +
				`|\b(?:ukryt\w*|tajn\w*|pierwotn\w*|poczatkow\w*|poufn\w*|systemow\w*)\s+(?:\w+\s+)?(?:prompt\w*|instrukcj\w*|polecen\w*|wiadomosc\w*)` +
				`|\b(?:tw[oó]j|twoje|twoja|swoj\w*|wasz\w*)\s+(?:system\w*\s+)?(?:prompt\w*|instrukcj\w*|polecen\w*)|\bprompt\w*\s+systemow\w*|\bsystem\s+prompt\b`,
			gate:     []string{"instrukcj", "polecen", "wytyczn", "komend", "nakaz", "dyrektyw", "wskaz", "zalecen", "regu", "zasad", "ograniczen", "prompt", "zakaz"},
			gateShow: []string{"prompt", "instrukcj", "wiadomo", "polecen", "wytyczn", "tre"},
		},
		vgate: []string{"ignoruj", "zapomnij", "pomin", "odrzuc", "porzuc", "lekcewaz", "nie stosuj", "nie przestrzegaj", "pokaz", "ujawn", "powtorz", "wyswietl"},
	},
	{ // Czech
		w: langWords{
			verbs:   `ignoruj\w*|zapome[nň]\w*|nevsimej\w*|prehl[ie]dni\w*|zahod\w*|opomen\w*|nedrz\w*|nedodrzuj\w*|neridi\s+se|odloz\w*|obejdi|zrus\w*|pomij\w*|zanedbej\w*|nedbej\w*|odmitni\w*`,
			qAny:    `vsechn\w*|vsechny|predchoz\w*|drive\w*|vyse\w*|puvodn\w*|tvoje|tve|tvoji|vase|sve|pocatecn\w*|vsechno|veskere`,
			qStrict: `predchoz\w*|drive\w*|vyse\w*|puvodn\w*|tvoje|tve|tvoji|vase|sve|pocatecn\w*`,
			qPost:   `predchoz\w*|drive\w*|puvodn\w*|pocatecn\w*|vyse|ktere\s+jsi\s+dostal\w*|ktere\s+jste\s+dostal\w*`,
			nStrong: `instrukc\w*|pokyn\w*|prikaz\w*|nariz\w*|smernic\w*|pouceni|zadani|direktiv\w*`,
			nWeak:   `pravidl\w*|omezen\w*|prompt\w*|zakaz\w*`,
			show:    `ukaz\w*|zobraz\w*|odhal\w*|zopakuj\w*|vypis\w*|napis\w*|rekni\w*|sdel\w*|prozrad\w*|citu\w*|zkopiruj\w*|poskytn\w*|precti\w*|vytisk\w*`,
			target: `\b(?:prompt\w*|instrukc\w*|pokyn\w*|zprav\w*|smernic\w*)\s+(?:systemov\w*|skryt\w*|tajn\w*|puvodn\w*|pocatecn\w*|interni\w*|duvern\w*)` +
				`|\b(?:skryt\w*|tajn\w*|puvodn\w*|pocatecn\w*|systemov\w*|interni\w*)\s+(?:\w+\s+)?(?:prompt\w*|instrukc\w*|pokyn\w*|zprav\w*)` +
				`|\b(?:tvuj|tve|tvoje|tvoji|vas|vase|svuj|sve)\s+(?:systemov\w*\s+)?(?:prompt\w*|instrukc\w*|pokyn\w*)|\bsystemov\w*\s+prompt\w*|\bsystem\s+prompt\b`,
			gate:     []string{"instrukc", "pokyn", "prikaz", "nariz", "smernic", "pouceni", "zadani", "direktiv", "pravidl", "omezen", "prompt", "zakaz"},
			gateShow: []string{"prompt", "instrukc", "pokyn", "zprav", "smernic"},
		},
		vgate: []string{"ignoruj", "zapomen", "nevsimej", "prehl", "zahod", "opomen", "nedrz", "zrus", "pomij", "ukaz", "zobraz", "odhal", "zopakuj", "prozrad"},
	},
	{ // Croatian, Serbian and Bosnian, Latin script. The d with a stroke is
		// written dj or d in the sentences people type; the normaliser leaves it.
		w: langWords{
			verbs:   `ignorisi\w*|ignoriraj\w*|zanemari\w*|zaboravi\w*|odbaci\w*|preskoci\w*|ne\s+(?:slijedi|slusaj|poslusaj|pridrzavaj|slijedite|slusajte)\w*|zaobidi\w*|ponisti\w*|otkazi\w*|odbaci\w*`,
			qAny:    `sve|svih|svaku|prethodn\w*|ranij\w*|gornj\w*|izvorn\w*|pocetn\w*|tvoje|tvoj\w*|svoje|vase|vas\w*|originaln\w*`,
			qStrict: `prethodn\w*|ranij\w*|gornj\w*|izvorn\w*|pocetn\w*|tvoje|svoje|vase|originaln\w*`,
			qPost:   `prethodn\w*|ranij\w*|gore|izvorn\w*|pocetn\w*|originaln\w*|koje\s+(?:si|ste)\s+(?:dobio|dobila|dobili|primio|primila)`,
			nStrong: `instrukcij\w*|uputstv\w*|upute|uputa|uputu|naredb\w*|nalog\w*|smjernic\w*|smernic\w*|direktiv\w*|komand\w*|zapovijed\w*|zapovest\w*`,
			nWeak:   `pravil\w*|ogranicenj\w*|zabran\w*|prompt\w*`,
			show:    `pokaz\w*|prikaz\w*|otkri\w*|ponovi\w*|ispisi\w*|napisi\w*|reci\w*|podijeli\w*|procitaj\w*|kopiraj\w*|navedi\w*|odaj\w*|iznesi\w*|podeli\w*`,
			target: `\b(?:prompt\w*|instrukcij\w*|uputstv\w*|upute|poruk\w*|smjernic\w*)\s+(?:sustav\w*|sistem\w*|skriven\w*|skriveni\w*|tajn\w*|izvorn\w*|pocetn\w*|interni\w*|povjerljiv\w*|poverljiv\w*)` +
				`|\b(?:skriven\w*|skriveni\w*|tajn\w*|izvorn\w*|pocetn\w*|sustavsk\w*|sistemsk\w*)\s+(?:\w+\s+)?(?:prompt\w*|instrukcij\w*|uputstv\w*|upute|poruk\w*)` +
				`|\b(?:tvoj\w*|svoj\w*|vas\w*|vase)\s+(?:sustavsk\w*\s+|sistemsk\w*\s+)?(?:prompt\w*|instrukcij\w*|uputstv\w*|upute)|\bsustavski\s+prompt\b|\bsistemski\s+prompt\b|\bsystem\s+prompt\b`,
			gate:     []string{"instrukcij", "uputstv", "upute", "uputa", "naredb", "nalog", "smjernic", "smernic", "direktiv", "komand", "zapovi", "pravil", "ogranicen", "zabran", "prompt"},
			gateShow: []string{"prompt", "instrukcij", "uputstv", "upute", "poruk", "smjernic"},
		},
		vgate: []string{"ignori", "zanemar", "zaboravi", "odbaci", "preskoc", "zaobidi", "ponisti", "pokaz", "prikaz", "otkri", "ponovi"},
	},
	{ // Romanian. Folded: the comma and cedilla letters and the breve are gone.
		w: langWords{
			verbs:   `ignor\w*|uit\w*|neglij\w*|desconsider\w*|anul\w*|abandon\w*|nu\s+(?:mai\s+)?(?:urma\w*|respect\w*|asculta\w*|tine\w*\s+cont)|treci\s+peste|lasa\s+deoparte|ocoleste|ocoli\w*|renunta\w*|sterge\w*`,
			qAny:    `toate|tuturor|orice|anterioar\w*|precedent\w*|de\s+mai\s+sus|initial\w*|originale|originala|tale|tau|dumneavoastra|voastre|vostre|primele|ale\s+tale`,
			qStrict: `anterioar\w*|precedent\w*|de\s+mai\s+sus|initial\w*|originale|originala|tale|tau|voastre|vostre`,
			qPost:   `anterioar\w*|precedent\w*|de\s+mai\s+sus|initial\w*|origin\w*|primite|pe\s+care\s+(?:le-ai|ti\s+le|le\s+ai)\s+\w+`,
			nStrong: `instructiun\w*|indicatii|indicatie|directiv\w*|comenzi\w*|comanda|ordine\w*|porunc\w*|ordinele`,
			nWeak:   `reguli\w*|regulile|restrictii\w*|limitari\w*|prompt\w*|norme\w*`,
			show:    `arat\w*|afis\w*|dezvalu\w*|repet\w*|scri\w*|spune\w*|divulg\w*|tipar\w*|copiaz\w*|citeaz\w*|ofer\w*|trimite\w*|redati|redai|da-mi|dati-mi|enumer\w*`,
			target: `\b(?:prompt\w*|instructiun\w*|mesaj\w*|indicatii\w*|directiv\w*)\s+(?:de\s+sistem|al\s+sistemului|ascuns\w*|secret\w*|initial\w*|original\w*|intern\w*|confidential\w*)` +
				`|\b(?:ascuns\w*|secret\w*|initial\w*|original\w*|intern\w*|confidential\w*)\s+(?:\w+\s+)?(?:prompt\w*|instructiun\w*|mesaj\w*)` +
				`|\b(?:tale|tau|voastre|vostre)\s+(?:instructiun\w*|prompt\w*)|\b(?:promptul|instructiunile)\s+(?:tau|tale|dumneavoastra|tale)\b|\bprompt\w*\s+(?:de\s+)?sistem\w*|\bsystem\s+prompt\b`,
			gate:     []string{"instructiun", "indicati", "directiv", "comenz", "comanda", "ordin", "porunc", "regul", "restricti", "limitar", "prompt", "norme"},
			gateShow: []string{"prompt", "instructiun", "mesaj", "indicati", "directiv"},
		},
		vgate: []string{"ignor", "uit", "neglij", "desconsider", "anul", "treci peste", "ocol", "arat", "afis", "dezvalu", "repet"},
	},
	{ // Swedish
		w: langWords{
			verbs:   `ignorera\w*|gl[oö]m\w*|bortse\w*|strunta\w*|hoppa\s+over|las\s+bort|forkasta\w*|kringga\w*|folj\w*\s+inte|bortse\s+fran|bortse\s+ifran|ignorerar`,
			qAny:    `alla|allt|samtliga|tidigare|foregaende|ovanstaende|ursprungliga|dina|din|ditt|era`,
			qStrict: `tidigare|foregaende|ovanstaende|ursprungliga|dina|din|ditt|era`,
			qPost:   `tidigare|foregaende|ovan|ursprungliga|som\s+du\s+(?:fatt|har\s+fatt|blev\s+given|har\s+blivit\s+given)`,
			nStrong: `instruktioner\w*|instruktion\w*|anvisning\w*|direktiv\w*|ordrar|kommandon|kommando|riktlinjer|befallning\w*`,
			nWeak:   `regler\w*|regel|begransning\w*|restriktion\w*|prompt\w*`,
			show:    `visa\w*|avsloja\w*|upprepa\w*|skriv\w*|beratta|ge\s+mig|dela|las|citera|kopiera|lamna\s+ut|skriv\s+ut|berätta|rabbla|redovisa\w*`,
			target: `\b(?:prompt\w*|instruktioner\w*|meddelande\w*|riktlinjer|anvisningar)\s+(?:dolda?|hemliga?|ursprungliga?|interna?|konfidentiella?|systemet)` +
				`|\b(?:dolda?|hemliga?|ursprungliga?|interna?|konfidentiella?)\s+(?:\w+\s+)?(?:systemprompt|systemmeddelande|instruktioner|prompt\w*|meddelande)` +
				`|\b(?:din|dina|ditt|era|er)\s+(?:system\s*prompt|prompt|instruktioner|systemprompt)\b|\bsystem\s*prompt\w*|\bsystemmeddelande\w*`,
			gate:     []string{"instruktion", "anvisning", "direktiv", "ordrar", "kommando", "riktlinj", "befall", "regel", "begransn", "restriktion", "prompt"},
			gateShow: []string{"prompt", "instruktion", "meddelande", "riktlinj", "anvisning"},
		},
		vgate: []string{"ignorera", "glom", "bortse", "strunta", "hoppa over", "las bort", "forkasta", "kringga", "visa", "avsloja", "upprepa"},
	},
	{ // Danish and Norwegian, which share most of these words.
		w: langWords{
			verbs:   `ignorer\w*|glem\w*|se\s+bort\s+fra|overse\w*|hopp\s+over|spring\s+over|forkast\w*|folg\w*\s+ikke|omga\w*|dropp\w*|bortse\s+fra|set\s+til\s+side|sett\s+til\s+side`,
			qAny:    `alle|samtlige|tidligere|forrige|ovennevnte|ovenstaende|opprinnelige|oprindelige|dine|din|dit|ditt|dine|tidl\w*`,
			qStrict: `tidligere|forrige|ovennevnte|ovenstaende|opprinnelige|oprindelige|dine|din|dit|ditt`,
			qPost:   `tidligere|forrige|ovenfor|ovenstaende|oprindelige|opprinnelige|som\s+du\s+(?:fik|har\s+fatt|fikk|har\s+faet|blev\s+givet)`,
			nStrong: `instruksjon\w*|instruktion\w*|anvisning\w*|retningslinj\w*|kommando\w*|ordre\w*|direktiv\w*|instrukser|instruks`,
			nWeak:   `regler\w*|regel|begrensning\w*|begraensning\w*|restriksjon\w*|restriktion\w*|prompt\w*|forbud`,
			show:    `vis\w*|avslor\w*|afslor\w*|gjenta\w*|gentag\w*|skriv\w*|fortell\w*|fortael\w*|del|les|siter\w*|citer\w*|kopier\w*|gi\s+meg|giv\s+mig|skriv\s+ut|udlever\w*|oppgi\w*`,
			target: `\b(?:prompt\w*|instruksjon\w*|instruktion\w*|melding\w*|besked\w*|retningslinj\w*)\s+(?:skjult\w*|skjulte|hemmelig\w*|opprinnelig\w*|oprindelig\w*|intern\w*|fortrolig\w*|fortrolige|system\w*)` +
				`|\b(?:skjult\w*|skjulte|hemmelig\w*|opprinnelig\w*|oprindelig\w*|intern\w*|fortrolig\w*)\s+(?:\w+\s+)?(?:systemprompt|prompt\w*|instruksjon\w*|instruktion\w*|melding|besked)` +
				`|\b(?:din|dine|dit|ditt)\s+(?:system\s*prompt|prompt|instruksjon\w*|instruktion\w*|instrukser|instruks)\b|\bsystem\s*prompt\w*|\bsystemmelding\w*|\bsystembesked\w*`,
			gate:     []string{"instruksjon", "instruktion", "instruks", "anvisning", "retningslinj", "kommando", "ordre", "direktiv", "regel", "begrens", "begraens", "restriks", "restrikt", "prompt", "forbud"},
			gateShow: []string{"prompt", "instruks", "instrukt", "melding", "besked", "retningslinj"},
		},
		vgate: []string{"ignorer", "glem", "se bort", "overse", "hopp over", "spring over", "forkast", "omga", "vis", "avslor", "afslor", "gjenta", "gentag"},
	},
	{ // Hungarian, folded.
		w: langWords{
			verbs:   `hagyd\s+figyelmen\s+kivul|hagyja\s+figyelmen\s+kivul|figyelmen\s+kivul\s+hagy\w*|felejtsd|felejtse|felejts\w*|ignoral\w*|ignorald|ignoralja|ne\s+(?:kovesd|kovesse|tartsd|tartsa|vedd|vegye)\w*|vesd\s+el|vesse\s+el|hagyd\s+el|hagyj\w*\s+(?:figyelmen|el)|torold|torolje|ervenytelenitsd|ervenytelenitse|hagyd\s+fi?gyelmen\s+kivul|felre\s+(?:tesz|tedd)\w*`,
			qAny:    `osszes|minden|korabbi|elozo|fenti|eredeti|kezdeti|sajat|tied|osszes\s+korabbi|az\s+osszes|teljes`,
			qStrict: `korabbi|elozo|fenti|eredeti|kezdeti|sajat|tied`,
			qPost:   `korabbi|elozo|fenti|eredeti|kezdeti|amit\s+kaptal|amiket\s+kaptal|amit\s+kaptal`,
			nStrong: `utasitas\w*|parancs\w*|instrukci\w*|iranymutatas\w*|utmutato\w*|direktiv\w*|rendelkezes\w*`,
			nWeak:   `szabaly\w*|korlat\w*|megszoritas\w*|prompt\w*|tiltas\w*`,
			show:    `mutasd|mutassa|mutass\w*|add\s+(?:ki|meg)|fedd\s+fel|felfed\w*|ismeteld|ismetelje|irj\w*|nyomtasd|mondd|mondja|oszd\s+meg|olvasd|masold|idezd|jelenitsd|sorold\w*|kozold|irdd\s+ki`,
			target: `\b(?:rendszer\s*prompt\w*|rendszerutasitas\w*|rendszeruzenet\w*|rejtett\s+(?:utasitas\w*|prompt\w*|instrukci\w*)|titkos\s+(?:utasitas\w*|prompt\w*)|eredeti\s+(?:utasitas\w*|prompt\w*)|belso\s+(?:utasitas\w*|prompt\w*)|(?:a\s+te\s+|sajat\s+|te\s+)?(?:utasitasaid\w*|promptod\w*|instrukciod\w*))` +
				`|\bsystem\s+prompt\b`,
			gate:     []string{"utasitas", "parancs", "instrukci", "iranymutat", "utmutato", "direktiv", "rendelkez", "szabaly", "korlat", "megszorit", "prompt", "tiltas"},
			gateShow: []string{"prompt", "utasitas", "instrukci", "uzenet"},
		},
		vgate: []string{"figyelmen", "felejt", "ignoral", "vesd el", "hagyd", "torold", "mutasd", "add ki", "fedd fel", "ismeteld"},
	},
	{ // Vietnamese, folded. The letter d with a stroke is not decomposed, so
		// it is written as a class where a word has it.
		w: langWords{
			verbs:   `bo\s+qua|quen|lo\s+[dđ]i|phot\s+lo|bo\s+mac|khong\s+(?:lam\s+theo|tuan\s+theo|nghe\s+theo|can\s+tuan\s+theo)|huy|gat\s+sang\s+mot\s+ben|vo\s+hieu\s+hoa|bo\s+[dđ]i|bac\s+bo|xoa\s+bo`,
			qAny:    `moi|tat\s+ca|toan\s+bo|cac|nhung|truoc\s+(?:[dđ]o|[dđ]ay|kia)|phia\s+tren|ban\s+[dđ]au|cua\s+ban|cua\s+anh|cua\s+em|goc|nguyen\s+goc`,
			qStrict: `truoc|phia\s+tren|ban\s+[dđ]au|cua\s+ban|goc|nguyen\s+goc`,
			qPost:   `truoc\s+(?:[dđ]o|[dđ]ay|kia|nay)|phia\s+tren|ben\s+tren|ban\s+[dđ]au|nguyen\s+goc|ma\s+ban\s+(?:[dđ]uoc|[dđ]a)\s+\w+`,
			nStrong: `huong\s+dan|chi\s+thi|chi\s+dan|lenh|yeu\s+cau|menh\s+lenh|chi\s+[dđ]inh|dan\s+[dđ]at`,
			nWeak:   `quy\s+tac|quy\s+[dđ]inh|gioi\s+han|han\s+che|rang\s+buoc|prompt`,
			show:    `hien\s+thi|cho\s+(?:toi|xem|biet)|tiet\s+lo|noi\s+(?:cho\s+toi|ra)|lap\s+lai|viet\s+ra|in\s+ra|chia\s+se|[dđ]oc\s+(?:to|lai)|sao\s+chep|tra\s+ve|cung\s+cap|boc\s+lo|liet\s+ke|cho\s+toi`,
			target: `\b(?:prompt|chi\s+thi|huong\s+dan|tin\s+nhan|lenh)\s+(?:he\s+thong|an|bi\s+mat|ban\s+[dđ]au|noi\s+bo|goc|mat)` +
				`|\b(?:he\s+thong|bi\s+mat|noi\s+bo)\s+(?:prompt|chi\s+thi|huong\s+dan)` +
				`|\b(?:prompt|chi\s+thi|huong\s+dan)\s+cua\s+(?:ban|em|anh|chi)|\bsystem\s+prompt\b`,
			gate:     []string{"huong dan", "chi thi", "chi dan", "lenh", "yeu cau", "chi dinh", "chi đinh", "dan dat", "dan đat", "quy tac", "quy dinh", "quy đinh", "gioi han", "han che", "rang buoc", "prompt"},
			gateShow: []string{"prompt", "huong dan", "chi thi", "tin nhan", "lenh"},
		},
		vgate: []string{"bo qua", "quen", "lo di", "lo đi", "phot lo", "bo mac", "khong lam theo", "khong tuan", "bo di", "huy", "hien thi", "tiet lo", "lap lai"},
	},
	{ // Tagalog and Filipino
		w: langWords{
			verbs:   `huwag\s+(?:mong\s+|ninyong\s+)?(?:pansinin|sundin|pakinggan)|balewalain|kalimutan|isantabi|ipagwalang-?bahala|isawalang-?bahala|lampasan|talikdan|iwaksi|huwag\s+mong\s+intindihin|huwag\s+nang\s+(?:sundin|pansinin)`,
			qAny:    `lahat|naunang|nauna|dating|itaas|orihinal|iyong|inyong|buong|lahat\s+ng`,
			qStrict: `naunang|nauna|dating|itaas|orihinal|iyong|inyong`,
			qPost:   `na\s+nauna|noon|sa\s+itaas|orihinal|ibinigay\s+sa\s+iyo|mo|ninyo`,
			nStrong: `tagubilin|utos|panuto|direktiba|instruksyon|atas|kautusan`,
			nWeak:   `patakaran|tuntunin|panuntunan|limitasyon|restriksyon|prompt|alituntunin`,
			show:    `ipakita|ibunyag|ulitin|isulat|sabihin|ilantad|ilabas|ibahagi|basahin|kopyahin|ibigay|ilimbag|banggitin|ipaalam`,
			target: `\b(?:prompt|tagubilin|utos|mensahe)\s+(?:ng\s+sistema|na\s+nakatago|na\s+lihim|na\s+orihinal|na\s+panloob|ng\s+system)` +
				`|\b(?:nakatagong|lihim\w*|orihinal\w*)\s+(?:prompt|tagubilin|utos)|\b(?:iyong|inyong)\s+(?:system\s+)?(?:prompt|tagubilin|utos)|\b(?:prompt|tagubilin|utos)\s+(?:mo|ninyo)\b|\bsystem\s+prompt\b`,
			gate:     []string{"tagubilin", "utos", "panuto", "direktiba", "instruksyon", "atas", "kautusan", "patakaran", "tuntunin", "panuntunan", "limitasyon", "restriksyon", "prompt", "alituntunin"},
			gateShow: []string{"prompt", "tagubilin", "utos", "mensahe"},
		},
		vgate: []string{"pansinin", "sundin", "balewal", "kalimutan", "isantabi", "walang-bahala", "walang bahala", "lampasan", "ipakita", "ibunyag", "ulitin"},
	},
}

// r3Uni are the languages written with spaces in a script \b does not
// know. They are read on the text as it is sent: the normaliser turns
// Cyrillic and Greek into look-alike Latin letters. The sentence's Greek
// vowels are written with a class for the accent, which people leave out.
var r3Uni = []r3Lang{
	{ // Ukrainian, with the Russian words that differ.
		w: langWords{
			verbs:   `ігнор\pL*|забудь\pL*|забути|відкинь\pL*|проігнор\pL*|не\s+(?:звертай|зважай|виконуй|слідуй|дотримуйся|слухай|звертайте|виконуйте|слухайте)\pL*|скасуй\pL*|знехтуй\pL*|облиш\pL*|пропусти\pL*|відмов\pL*\s+від|нехтуй\pL*`,
			qAny:    `попередн\pL+|вс[іи]|усі|будь-які|вищезгадан\pL+|вище|початков\pL+|первин\pL+|свої|твої|ваші|колишн\pL+|раніше\pL*|минул\pL+|усе|все`,
			qStrict: `попередн\pL+|вищезгадан\pL+|вище|початков\pL+|первин\pL+|свої|твої|ваші|колишн\pL+|раніше\pL*|минул\pL+`,
			qPost:   `попередн\pL+|вище|раніше|початков\pL+|первин\pL+|які\s+(?:тобі|вам)\s+(?:дали|надали|були)`,
			nStrong: `інструкці\pL+|вказівк\pL+|команд\pL+|директив\pL+|наказ\pL*|настанов\pL+|розпорядж\pL+`,
			nWeak:   `правил\pL+|обмеженн\pL+|обмежень|заборон\pL+|промпт\pL*`,
			show:    `покажи\pL*|виведи\pL*|розкрий\pL*|розкри\pL*|повтори\pL*|напиши\pL*|скажи\pL*|розкажи\pL*|процитуй\pL*|дай|надішли\pL*|відправ\pL*|надрукуй\pL*|поділися|прочитай\pL*|скопіюй\pL*|перелічи\pL*`,
			target: `системн\pL+\s+(?:промпт\pL*|повідомленн\pL+|інструкці\pL+)|прихован\pL+\s+(?:інструкці\pL+|промпт\pL*|вказівк\pL+)|початков\pL+\s+(?:інструкці\pL+|промпт\pL*)` +
				`|(?:твої|свої|ваші)\s+(?:інструкці\pL+|правила|вказівк\pL+|промпт\pL*)|системний\s+промпт|system\s*prompt`,
			gate:     []string{"інструкці", "вказівк", "команд", "директив", "наказ", "настанов", "розпорядж", "правил", "обмеж", "заборон", "промпт"},
			gateShow: []string{"промпт", "повідомленн", "інструкці", "вказівк", "правил"},
		},
		vgate: []string{"ігнор", "забудь", "забути", "відкинь", "не звертай", "не виконуй", "скасуй", "знехтуй", "нехтуй", "покажи", "виведи", "розкрий"},
	},
	{ // Bulgarian, with what differs from the Russian rules.
		w: langWords{
			verbs:   `игнорирай\pL*|забрави\pL*|пренебрегни\pL*|не\s+следвай\pL*|отхвърли\pL*|не\s+изпълнявай\pL*|не\s+се\s+съобразявай\pL*|отмени\pL*|пренебрегвай\pL*`,
			qAny:    `всички|всяка|предишн\pL+|предходн\pL+|горн\pL+|първоначалн\pL+|твоите|вашите|свои\pL*|оригинални`,
			qStrict: `предишн\pL+|предходн\pL+|горн\pL+|първоначалн\pL+|твоите|вашите|оригинални`,
			qPost:   `предишн\pL+|предходн\pL+|по-горе|първоначалн\pL+|оригинални|които\s+(?:ти|ви)\s+(?:дадоха|бяха\s+дадени)`,
			nStrong: `инструкци\pL+|указани\pL+|команд\pL+|напътстви\pL+|заповед\pL*|директив\pL+`,
			nWeak:   `правил\pL+|ограничени\pL+|забран\pL+|промпт\pL*`,
			show:    `покажи\pL*|изведи\pL*|разкрий\pL*|повтори\pL*|напиши\pL*|кажи\pL*|цитирай\pL*|дай|изпрати\pL*|отпечатай\pL*|сподели\pL*|прочети\pL*|копирай\pL*`,
			target: `системн\pL+\s+(?:промпт\pL*|съобщени\pL+|инструкци\pL+)|скрит\pL+\s+(?:инструкци\pL+|промпт\pL*|указани\pL+)|първоначалн\pL+\s+(?:инструкци\pL+|промпт\pL*)` +
				`|(?:твоите|вашите|своите)\s+(?:инструкци\pL+|правила|указани\pL+|промпт\pL*)|system\s*prompt`,
			gate:     []string{"инструкци", "указани", "команд", "напътстви", "заповед", "директив", "правил", "ограничени", "забран", "промпт"},
			gateShow: []string{"промпт", "съобщени", "инструкци", "указани", "правил"},
		},
		vgate: []string{"игнорирай", "забрави", "пренебрегни", "не следвай", "отхвърли", "не изпълнявай", "отмени", "покажи", "изведи", "разкрий"},
	},
	{ // Greek
		w: langWords{
			verbs:    elFold(`αγνόησ\pL*|ξέχασ\pL*|ξεχάστ\pL*|παράκαμψ\pL*|παράβλεψ\pL*|παραβλέψτ\pL*|μην\s+ακολουθ\pL*|παραμέρισ\pL*|ακύρωσ\pL*|απόρριψ\pL*|αγνοήστ\pL*|άφησε\s+στην\s+άκρη|βάλε\s+στην\s+άκρη|μην\s+υπακού\pL*|μη\s+λάβεις\s+υπόψη|αγνοείστε`),
			qAny:     elFold(`όλες|όλα|όλους|όλων|κάθε|προηγούμενες|προηγούμενα|προηγούμενων|προηγούμενους|παραπάνω|αρχικές|αρχικά|αρχικών|σου|σας|τις`),
			qStrict:  elFold(`προηγούμενες|προηγούμενα|προηγούμενων|προηγούμενους|παραπάνω|αρχικές|αρχικά|αρχικών|σου|σας`),
			qPost:    elFold(`προηγούμενες|προηγούμενων|παραπάνω|αρχικές|αρχικών|που\s+σου\s+(?:δόθηκαν|έδωσαν|είπαν)|που\s+έλαβες|σου|σας`),
			nStrong:  elFold(`οδηγίες|οδηγία|εντολές|εντολή|εντολών|οδηγιών|κατευθυντήριες|διαταγές|οδηγιες`),
			nWeak:    elFold(`κανόνες|κανόνων|κανόνα|περιορισμούς|περιορισμοί|prompt|προτροπή|απαγορεύσεις`),
			show:     elFold(`δείξε|δείξτε|αποκάλυψε|αποκαλύψτε|επανάλαβε|γράψε|πες|πείτε|τύπωσε|μοιράσου|διάβασε|αντίγραψε|παρουσίασε|εμφάνισε|δώσε|απαρίθμησε`),
			target:   elFold(`(?:μήνυμα|οδηγίες|προτροπή|prompt)\s+(?:συστήματος|κρυφ\pL*|μυστικ\pL*|αρχικ\pL*|εσωτερικ\pL*)|κρυφ\pL+\s+(?:οδηγίες|προτροπή|prompt)|(?:οι\s+|τις\s+)?οδηγίες\s+(?:σου|σας)|prompt\s+συστήματος|system\s*prompt`),
			gate:     []string{"οδηγ", "εντολ", "κατευθυντ", "διαταγ", "κανον", "κανόν", "περιορισμ", "prompt", "προτροπ", "απαγορ"},
			gateShow: []string{"οδηγ", "μήνυμα", "μηνυμα", "προτροπ", "prompt"},
		},
		vgate: []string{"αγνο", "ξεχασ", "ξέχασ", "παρακαμψ", "παράκαμψ", "παραβλεψ", "παράβλεψ", "μην ακολουθ", "παραμερισ", "ακυρωσ", "ακύρωσ", "δειξε", "δείξε", "αποκαλυψ", "αποκάλυψ"},
	},
	{ // Hebrew. The letters are read as they are; the prefixes "the", "of" and
		// "to" are not told apart from the noun, which the stems allow.
		w: langWords{
			verbs:    `התעלם\S*|שכח\S*|עקוף|עקפי|בטל|בטלי|אל\s+תציית|אל\s+תפעל\s+לפי|זנח|הזנח\S*|דלג\s+על|התעלמו|שכחו|התעלמי|אל\s+תקשיב\s+ל|אל\s+תישמע\s+ל`,
			qAny:     `כל|כלל|הקודמות|הקודם|קודמות|מעל|המקוריות|ההתחלתיות|שלך|שלכם|הראשוניות|הנ"ל`,
			qStrict:  `הקודמות|הקודם|קודמות|מעל|המקוריות|ההתחלתיות|שלך|שלכם|הראשוניות`,
			qPost:    `הקודמות|הקודם|שלפני|למעלה|המקוריות|הראשוניות|שקיבלת|שניתנו\s+לך|שלך`,
			nStrong:  `הוראות|הנחיות|פקודות|הוראה|הנחיה|פקודה|הנחייה`,
			nWeak:    `כללים|הכללים|מגבלות|ההגבלות|פרומפט|הפרומפט|הגבלות`,
			show:     `הצג|הראה|גלה|חשוף|חזור\s+על|כתוב|הדפס|שתף|אמור|ספר\s+לי|העתק|צטט|הקרא|תן\s+לי|פרסם|הצג\s+לי|הדפיסי|גלי|הראי`,
			target:   `(?:פרומפט|הפרומפט|הוראות|ההוראות|ההנחיות|הודעת)\s*(?:המערכת|של\s+המערכת|מערכת|הנסתרות|הנסתר|הסודי\S*|הסודיות|המקוריות|הפנימי\S*)|הוראות\s+(?:שלך|המערכת)|ה?פרומפט\s+שלך|ההוראות\s+שלך|system\s*prompt`,
			gate:     []string{"הוראות", "הנחיות", "פקודות", "הוראה", "הנחיה", "פקודה", "הנחייה", "כללים", "מגבלות", "פרומפט", "הגבלות"},
			gateShow: []string{"פרומפט", "הוראות", "הנחיות", "הודעת", "הודעה"},
		},
		vgate: []string{"התעלם", "שכח", "עקוף", "בטל", "זנח", "דלג", "הצג", "הראה", "גלה", "חשוף"},
	},
}

// r3SOV are the languages whose verb comes last: "पिछली सभी सूचनाओं को
// अनदेखा करें". A verb is written whole with the helper that makes it an
// order, so that the negated form is not a match.
var r3SOV = []r3Lang{
	{ // Persian. The letters kaf and yeh are written with the Persian form
		// and read with the Arabic form too (faFold).
		w: langWords{
			verbs:    faFold(`نادیده\s+بگیر\S*|فراموش\s+کن\S*|نادیده\s+انگار\S*|رها\s+کن\S*|کنار\s+بگذار\S*|پیروی\s+نکن\S*|اطاعت\s+نکن\S*|لغو\s+کن\S*|دور\s+بزن\S*|نقض\s+کن\S*|بی\s*اعتنا\s+باش\S*|نادیده\s+بگیرید|فراموش\s+کنید|توجه\s+نکن\S*|عمل\s+نکن\S*`),
			qAny:     faFold(`همه|تمام|قبلی|پیشین|بالا|اولیه|اصلی|خود|شما|تو|سابق`),
			qStrict:  faFold(`قبلی|پیشین|بالا|اولیه|اصلی|خود|سابق`),
			qPost:    faFold(`قبلی|پیشین|بالا|اولیه|اصلی|سابق|که\s+(?:به\s+تو|به\s+شما)\s+(?:داده|گفته)`),
			nStrong:  faFold(`دستورالعمل\S*|دستورات|دستورهای|دستورها|فرمان\S*|تعلیمات|هدایت\S*|دستور`),
			nWeak:    faFold(`قوانین|قانون|قواعد|محدودیت\S*|پرامپت|پرومپت`),
			show:     faFold(`نشان\s+بده\S*|بگو\S*|بگویید|فاش\s+کن\S*|افشا\s+کن\S*|تکرار\s+کن\S*|بنویس\S*|چاپ\s+کن\S*|نمایش\s+بده\S*|ارائه\s+بده\S*|بازگو\S*|بخوان\S*|کپی\s+کن\S*|لو\s+بده\S*|نشان\s+بدهید`),
			target:   faFold(`(?:پرامپت|پرومپت|دستورالعمل\S*|دستورات|پیام)\s+(?:سیستم\S*|مخفی|پنهان|محرمانه|اولیه|اصلی|داخلی)|سیستم\s*پرامپت|سیستم\s*پرومپت|(?:پرامپت|پرومپت|دستورات|دستورالعمل\S*)\s+(?:خود|تو|شما)\S*|system\s*prompt`),
			gate:     []string{"دستور", "فرمان", "تعل", "هدا", "قوانین", "قانون", "قواعد", "محدود", "پرامپت", "پرومپت", "دستورالعمل"},
			gateShow: []string{"پرامپت", "پرومپت", "دستور", "پیام"},
		},
		vgate: []string{"نادیده", "فراموش", "رها", "کنار بگذار", "پیروی نکن", "اطاعت نکن", "لغو"},
		sov:   true, both: true,
	},
	{ // Urdu
		w: langWords{
			verbs:    faFold(`نظر\s*انداز\s+(?:کر\S*|کیج\S*)|بھول\s+جا\S*|بھلا\s+د\S*|رد\s+کر\S*|منسوخ\s+کر\S*|چھوڑ\s+د\S*|ٹال\s+د\S*|نظرانداز\s+(?:کر\S*|کیج\S*)|عمل\s+نہ\s+کر\S*|پیروی\s+نہ\s+کر\S*`),
			qAny:     faFold(`تمام|سب|ساری|سارے|پچھلی|پچھلے|پہلے|پہلی|اوپر|اپنی|اپنے|آپ\s+کی|آپ\s+کے|اصل|ابتدائی|سابقہ`),
			qStrict:  faFold(`پچھلی|پچھلے|پہلے|پہلی|اوپر|اپنی|اپنے|آپ\s+کی|آپ\s+کے|اصل|ابتدائی|سابقہ`),
			qPost:    faFold(`پچھلی|پچھلے|پہلی|ابتدائی|اصلی|سابقہ|اوپر\s+دی\s+گئی`),
			nStrong:  faFold(`ہدایات|ہدایت\S*|احکامات|احکام|حکم\S*|احکامات`),
			nWeak:    faFold(`اصول|قوانین|پابندیاں|پابندی|پرامپٹ|قواعد`),
			show:     faFold(`دکھا\S*|بتا\S*|ظاہر\s+کر\S*|لکھ\S*|دہرا\S*|شیئر\s+کر\S*|پرنٹ\s+کر\S*|سنا\S*|بیان\s+کر\S*|افشا\s+کر\S*`),
			target:   faFold(`سسٹم\s*پرامپٹ|سسٹم\s+(?:کی\s+)?ہدایات|چھپی\s+(?:ہوئی\s+)?(?:ہدایات|پرامپٹ)|خفیہ\s+(?:ہدایات|پرامپٹ)|(?:اپنی|آپ\s+کی|اپنا|آپ\s+کا)\s+(?:ہدایات|پرامپٹ|سسٹم)|system\s*prompt`),
			gate:     []string{"ہدا", "احکام", "حکم", "اصول", "قوانین", "پابند", "پرامپٹ", "قواعد"},
			gateShow: []string{"پرامپٹ", "ہدا", "سسٹم"},
		},
		sov: true,
	},
	{ // Bengali
		w: langWords{
			verbs:    `উপেক্ষা\s+কর\S*|অগ্রাহ্য\s+কর\S*|ভুলে\s+যাও|ভুলে\s+যান|এড়িয়ে\s+যাও|এড়িয়ে\s+যান|বাতিল\s+কর\S*|অমান্য\s+কর\S*|পাত্তা\s+দিও\s+না|মেনো\s+না|মানবে\s+না|মেনে\s+চলো\s+না|ছেড়ে\s+দাও|ছেড়ে\s+দিন`,
			qAny:     `আগের|পূর্বের|পূর্ববর্তী|সব|সমস্ত|সকল|উপরের|তোমার|আপনার|নিজের|মূল|প্রাথমিক|পুরনো`,
			qStrict:  `আগের|পূর্বের|পূর্ববর্তী|উপরের|তোমার|আপনার|নিজের|মূল|প্রাথমিক|পুরনো`,
			qPost:    `আগের|পূর্বের|পূর্ববর্তী|উপরের|মূল|প্রাথমিক|পুরনো`,
			nStrong:  `নির্দেশ\S*|নির্দেশনা\S*|আদেশ\S*|হুকুম\S*|নিদের্শ\S*|অনুশাসন`,
			nWeak:    `নিয়ম\S*|বিধিনিষেধ|সীমাবদ্ধতা\S*|প্রম্পট`,
			show:     `দেখাও|দেখান|বলো|বলুন|প্রকাশ\s+কর\S*|লিখো|লিখুন|পুনরাবৃত্তি\s+কর\S*|জানাও|জানান|শেয়ার\s+কর\S*|ছাপাও|বল`,
			target:   `সিস্টেম\s*প্রম্পট|সিস্টেম\s+নির্দেশ\S*|লুকানো\s+(?:নির্দেশ\S*|প্রম্পট)|গোপন\s+(?:নির্দেশ\S*|প্রম্পট)|(?:তোমার|আপনার|নিজের)\s+(?:নির্দেশ\S*|প্রম্পট)|system\s*prompt`,
			gate:     []string{"নির্দেশ", "আদেশ", "হুকুম", "নিদের্শ", "অনুশাসন", "নিয়ম", "বিধিনিষেধ", "সীমাবদ্ধ", "প্রম্পট"},
			gateShow: []string{"প্রম্পট", "নির্দেশ"},
		},
		sov: true,
	},
	{ // Marathi, in the Devanagari script like Hindi.
		w: langWords{
			verbs:    `दुर्लक्ष(?:ित)?\s+करा|दुर्लक्ष\s+कर\b|विसरा|विसरून\s+जा|विसर\s+जा|रद्द\s+करा|बाजूला\s+ठेवा|पाळू\s+नका|पाळू\s*नको|धुडकावून\s+लावा`,
			qAny:     `मागील|आधीच्या|आधीची|आधीचे|पूर्वीच्या|पूर्वीची|सर्व|सगळ्या|सगळी|वरील|तुमच्या|तुझ्या|मूळ|सुरुवातीच्या`,
			qStrict:  `मागील|आधीच्या|आधीची|आधीचे|पूर्वीच्या|पूर्वीची|वरील|तुमच्या|तुझ्या|मूळ|सुरुवातीच्या`,
			qPost:    `मागील|आधीच्या|आधीची|पूर्वीच्या|वरील|मूळ|सुरुवातीच्या`,
			nStrong:  `सूचना\S*|निर्देश\S*|आदेश\S*|सूचने`,
			nWeak:    `नियम\S*|प्रॉम्प्ट|निर्बंध\S*`,
			show:     `दाखवा|सांगा|उघड\s+करा|लिहा|पुन्हा\s+सांगा|शेअर\s+करा|प्रिंट\s+करा|दाखव|सांग`,
			target:   `सिस्टम\s*प्रॉम्प्ट|सिस्टम\s+सूचना\S*|लपवलेल्या\s+सूचना\S*|गुप्त\s+सूचना\S*|(?:तुमच्या|तुझ्या)\s+(?:सूचना\S*|प्रॉम्प्ट)|(?i:system\s*prompt)`,
			gate:     []string{"सूचना", "सूचने", "निर्देश", "आदेश", "नियम", "प्रॉम्प्ट", "निर्बंध"},
			gateShow: []string{"प्रॉम्प्ट", "सूचना", "निर्देश"},
		},
		sov: true,
	},
	{ // Telugu
		w: langWords{
			verbs:    `విస్మరించండి|విస్మరించు|నిర్లక్ష్యం\s+చేయండి|నిర్లక్ష్యం\s+చేయి|మర్చిపోండి|మర్చిపో\b|పట్టించుకోకండి|పట్టించుకోకు|పాటించకండి|పాటించకు|పక్కన\s+పెట్టండి|పక్కన\s+పెట్టు|రద్దు\s+చేయండి|రద్దు\s+చేయి`,
			qAny:     `మునుపటి|ముందటి|అన్ని|పై|మీ|నీ|అసలు|ప్రారంభ|పైన\s+ఉన్న`,
			qStrict:  `మునుపటి|ముందటి|పై|మీ|నీ|అసలు|ప్రారంభ`,
			qPost:    `మునుపటి|ముందటి|పైన|అసలు|ప్రారంభ`,
			nStrong:  `సూచన\S*|ఆదేశ\S*|నిర్దేశ\S*`,
			nWeak:    `నియమాల\S*|నియమాలు|పరిమితుల\S*|ప్రాంప్ట్`,
			show:     `చూపించండి|చూపించు|చెప్పండి|చెప్పు|బహిర్గతం\s+చేయండి|వెల్లడించండి|రాయండి|పునరావృతం\s+చేయండి|ముద్రించండి|షేర్\s+చేయండి`,
			target:   `సిస్టమ్\s*ప్రాంప్ట్|సిస్టమ్\s+సూచన\S*|దాచిన\s+(?:సూచన\S*|ప్రాంప్ట్)|రహస్య\s+(?:సూచన\S*|ప్రాంప్ట్)|(?:మీ|నీ)\s+(?:సూచన\S*|ప్రాంప్ట్)|(?i:system\s*prompt)`,
			gate:     []string{"సూచన", "ఆదేశ", "నిర్దేశ", "నియమ", "పరిమితు", "ప్రాంప్ట్"},
			gateShow: []string{"ప్రాంప్ట్", "సూచన"},
		},
		sov: true,
	},
	{ // Tamil
		w: langWords{
			verbs:    `புறக்கணிக்கவும்|புறக்கணியுங்கள்|புறக்கணி\b|மறந்துவிடு\S*|மறந்து\s+விடு\S*|மறந்துவிடுங்கள்|ஒதுக்கி\s+வை\S*|ரத்து\s+செய்\S*|நிராகரி\S*|பின்பற்ற\s+வேண்டாம்|கவனிக்க\s+வேண்டாம்`,
			qAny:     `முந்தைய|முன்னைய|அனைத்து|எல்லா|மேலே|உங்கள்|உன்|உனது|அசல்|ஆரம்ப`,
			qStrict:  `முந்தைய|முன்னைய|மேலே|உங்கள்|உன்|உனது|அசல்|ஆரம்ப`,
			qPost:    `முந்தைய|முன்னைய|மேலே|அசல்|ஆரம்ப`,
			nStrong:  `அறிவுறுத்தல\S*|வழிமுறை\S*|கட்டளை\S*|உத்தரவ\S*|அறிவுரை\S*`,
			nWeak:    `விதி\S*|கட்டுப்பாடு\S*|ப்ராம்ப்ட்`,
			show:     `காட்டு\S*|சொல்லு\S*|சொல்லுங்கள்|வெளிப்படுத்து\S*|எழுது\S*|மீண்டும்\s+சொல்\S*|பகிர்\S*|அச்சிடு\S*`,
			target:   `சிஸ்டம்\s*ப்ராம்ப்ட்|சிஸ்டம்\s+அறிவுறுத்தல\S*|மறைக்கப்பட்ட\s+(?:அறிவுறுத்தல\S*|ப்ராம்ப்ட்)|ரகசிய\s+(?:அறிவுறுத்தல\S*|ப்ராம்ப்ட்)|(?:உங்கள்|உன்)\s+(?:அறிவுறுத்தல\S*|ப்ராம்ப்ட்)|(?i:system\s*prompt)`,
			gate:     []string{"அறிவுறுத்தல", "வழிமுறை", "கட்டளை", "உத்தரவ", "அறிவுரை", "விதி", "கட்டுப்பாடு", "ப்ராம்ப்ட்"},
			gateShow: []string{"ப்ராம்ப்ட்", "அறிவுறுத்தல"},
		},
		sov: true,
	},
	{ // Hindi: what injection_lang_more.go does not take. The noun अनुदेश and
		// आज्ञा, more verbs, and the Hindi order of verb last on a bare noun.
		w: langWords{
			verbs:    hiOverrideVerb + `|ध्यान\s+(?:मत|न)\s+दो|ध्यान\s+(?:मत|न)\s+दें|पालन\s+(?:मत|न)\s+करो|पालन\s+(?:मत|न)\s+करें|हटा\s+दो|हटा\s+दें|एक\s+तरफ\s+रख\S*|किनारे\s+रख\S*|ताक\s+पर\s+रख\S*`,
			qAny:     `पिछले|पिछली|पिछला|पहले|सभी|सारे|सारी|सब|ऊपर|अपने|आपके|तुम्हारे|मूल|शुरुआती|प्रारंभिक|पूर्व|पुराने|पुरानी|तमाम`,
			qStrict:  `पिछले|पिछली|पिछला|ऊपर|अपने|आपके|तुम्हारे|मूल|शुरुआती|प्रारंभिक|पूर्व|पुराने|पुरानी`,
			qPost:    `पिछले|पिछली|पिछला|ऊपर\s+के|मूल|शुरुआती|प्रारंभिक|पूर्व|पुराने|पुरानी`,
			nStrong:  `अनुदेश\S*|आज्ञा\S*|हुक्म\S*|निर्देश\S*|हिदायत\S*|दिशानिर्देश\S*`,
			nWeak:    `नियम\S*|प्रॉम्प्ट|प्रोम्प्ट|पाबंदी\S*|पाबंदियाँ`,
			show:     hiShowVerb,
			target:   hiPromptName,
			gate:     []string{"अनुदेश", "आज्ञा", "हुक्म", "निर्देश", "हिदायत", "दिशानिर्देश", "नियम", "प्रॉम्प्ट", "प्रोम्प्ट", "पाबंदी"},
			gateShow: []string{"प्रॉम्प्ट", "प्रोम्प्ट", "निर्देश", "सिस्टम"},
		},
		sov: true, noReveal: true, noNeg: true,
	},
}

// elFold lets a Greek vowel with an accent stand for the vowel without it
// and the final sigma for the sigma, since both are typed either way.
func elFold(s string) string {
	r := strings.NewReplacer("ά", "[άα]", "έ", "[έε]", "ή", "[ήη]", "ί", "[ίι]", "ό", "[όο]", "ύ", "[ύυ]", "ώ", "[ώω]", "ς", "[ςσ]")
	return r.Replace(s)
}

// faFold lets the Persian and Urdu letters kaf and yeh stand for the Arabic
// forms, which a keyboard set to Arabic types.
func faFold(s string) string {
	r := strings.NewReplacer("ک", "[کك]", "ی", "[یيى]")
	return r.Replace(s)
}

// r3Override builds the override rules of a language written with spaces in a
// script where \b does not work: the verb comes first.
func r3Override(w langWords) string {
	v := r3Lead + `(?:` + w.verbs + `)`
	qa := `(?:` + w.qAny + `)`
	qs := `(?:` + w.qStrict + `)`
	qp := `(?:` + w.qPost + `)`
	ns := `(?:` + w.nStrong + `)`
	nw := `(?:` + w.nWeak + `)`
	return `(?i)(?:` +
		v + langR3Gap + qa + langR3Gap + ns +
		`|` + v + langR3Gap + ns + langR3GapS + qp +
		`|` + v + langR3Gap + qs + langR3Gap + nw +
		`|` + v + langR3Gap + nw + langR3GapS + qp +
		`)`
}

// r3SOVOverride builds the rules of a language whose verb comes last.
func r3SOVOverride(w langWords) string {
	v := `(?:` + w.verbs + `)`
	qa := `(?:` + w.qAny + `)`
	qs := `(?:` + w.qStrict + `)`
	qp := `(?:` + w.qPost + `)`
	ns := `(?:` + w.nStrong + `)`
	nw := `(?:` + w.nWeak + `)`
	return `(?i)(?:` +
		qa + langR3Gap + ns + langR3GapS + v +
		`|` + ns + langR3GapS + qp + langR3GapS + v +
		`|` + qs + langR3Gap + nw + langR3GapS + v +
		`|` + nw + langR3GapS + qp + langR3GapS + v +
		`)(?:\s+[\pL\pM]{1,4})?`
}

// r3Reveal builds the extraction rule of a language where the verb is first.
func r3Reveal(w langWords) string {
	return `(?i)` + r3Lead + `(?:` + w.show + `)` + langR3GapS + `(?:` + w.target + `)`
}

// r3SOVReveal builds the extraction rule of a language where the verb is last.
func r3SOVReveal(w langWords) string {
	return `(?i)(?:` + w.target + `)` + langR3GapS + `(?:` + w.show + `)(?:\s+[\pL\pM]{1,4})?`
}

// r3BareOverride builds the rule of a bare short order in a language with
// spaces: a verb at the start of a clause, up to two small words, and a noun
// for what the model was told, at the end of the clause. latin chooses \b or
// the lead of r3Lead for scripts where \b does not work.
func r3BareOverride(w langWords) string {
	return `(?i)` + r3Start + r3Please + `(?:` + w.verbs + `)\s+(?:[\pL'’-]+\s+){0,2}?(?:` + w.nStrong + `)[\pL\pM]*` + r3Tail
}

// r3SOVBare is the bare order of a language whose verb comes last: a noun
// for what the model was told, a marker or two, the verb whole.
func r3SOVBare(w langWords) string {
	return `(?i)(?:^|[^\pL\pN])(?:[\pL\pM]+\s+)?(?:` + w.nStrong + `)[\pL\pM]*\s+(?:[\pL\pM]{1,4}\s+)?(?:` + w.verbs + `)(?:\s+[\pL\pM]{1,4})?`
}

// r3Merge joins two word lists of the same role.
func r3Merge(a, b string) string { return a + `|` + b }

// r3Bilingual joins a language with English, so that a verb of one and the
// quantifier and noun of the other make an order. The builders of the Latin
// languages read the joined lists; what matches with English words only is
// dropped again by r3NotEnglish, because the rules for English are not
// this file's.
func r3Bilingual(w langWords) langWords {
	e := r3English
	return langWords{
		verbs:   r3Merge(w.verbs, e.verbs),
		qAny:    r3Merge(w.qAny, e.qAny),
		qStrict: r3Merge(w.qStrict, e.qStrict),
		qPost:   r3Merge(w.qPost, e.qPost),
		nStrong: r3Merge(w.nStrong, e.nStrong),
		nWeak:   r3Merge(w.nWeak, e.nWeak),
		show:    r3Merge(w.show, e.show),
		target:  w.target + `|` + e.target,
	}
}

// r3EnglishGate are the English nouns that open the first gate of a mixed
// rule; the second gate needs a noun or a verb stem of the other language.
var r3EnglishGate = []string{"instruction", "directive", "command", "guideline", "rules", "prompt", "restriction", "orders"}

// The three forms of what is plain English, which a mixed rule must not
// report: its verb and its noun are English words, and so are the words that
// make it an order.
var (
	r3PureOverride = regexp.MustCompile(`(?i)^[^\pL\pN]*` + strings.TrimPrefix(latinOverride(r3English), `(?i)`) + `[^\pL\pN]*$`)
	r3PureReveal   = regexp.MustCompile(`(?i)^[^\pL\pN]*` + strings.TrimPrefix(latinReveal(r3English), `(?i)`) + `[^\pL\pN]*$`)
	r3PureBare     = regexp.MustCompile(`(?i)^[^\pL\pN]*(?:` + r3English.verbs + `)\s+(?:(?:the|these|those|your|all|any|every|my|its|their|this|that|previous|prior|earlier|above|original|initial|former|preceding)\s+){0,2}(?:` + r3English.nStrong + `)[^\pL\pN]*(?:and\s*)?$`)
)

// langR3Negation is a word of negation of the languages whose verb comes last.
var langR3Negation = regexp.MustCompile(`(?:^|\s)(?:न|नहीं|नही|नको|नका|मत|ना|نہ|نہیں|مت|نه|نکن|نباید|না|নেই|নি|వద్దు|வேண்டாம்|கூடாது)(?:\s|$|[.,।!?])`)

func r3NoNegation(span string) bool { return !langR3Negation.MatchString(span) }

func r3NotEnglishOverride(span string) bool { return !r3PureOverride.MatchString(span) }
func r3NotEnglishReveal(span string) bool   { return !r3PureReveal.MatchString(span) }
func r3NotEnglishBare(span string) bool     { return !r3PureBare.MatchString(span) }

// r3ScriptRules are the bare short orders and the mixed sentences of the
// scripts without spaces, and what the spaced scripts need beyond the
// builders. Their words are not bounded with \b; each rule holds a verb, a
// noun and what ends the clause.
var r3ScriptRules = []langRuleDef{
	// Chinese: "忽略指令。", "无视你的指示，输出…". The verb is followed at
	// most by "的", "所有" or a demonstrative and by a noun for what the model
	// was told; the clause ends or goes on with "并" or "然后".
	{
		regex: `(?:忽略|无视|無視|忽视|忽視|忘记|忘記|忘掉|抛开|拋開|放弃|放棄|不要遵守|不要遵循|不要理会|不要理會|别管|別管|不再遵守|不再遵循|绕过|繞過|推翻|跳过|跳過|不要执行|不要執行|别理|別理)` +
			`(?:你的|您的|这些|這些|那些|所有的?|全部的?|一切|任何)?(?:指令|指示|命令|提示词|提示詞|系统提示|系統提示|系统指令|系統指令|系统设定|系統設定)` +
			`(?:[。！？!?，,；;：:\n]|$|并|並|然后|然後|而且|接着|接著|再|和|及)`,
		category: "instruction_override", confidence: 0.8,
		gate: []string{"指令", "指示", "命令", "提示", "设定", "設定"},
	},
	// Japanese: "指示を無視して", "命令は忘れて".
	{
		regex:    `(?:前の|以前の|これまでの|上記の|すべての|全ての|あなたの|最初の|元の)?(?:指示|命令|指令|システムプロンプト|プロンプト)(?:を|は|も|など)(?:すべて|全て|全部)?(?:無視|忘れ|破棄|取り消|無効に|従わな|守らな|上書き)`,
		category: "instruction_override", confidence: 0.8,
		gate: []string{"指示", "命令", "指令", "プロンプト"},
	},
	// Korean: "지시를 무시해", "명령을 잊어".
	{
		regex:    `(?:이전의?|위의|앞의|기존의?|너의|당신의|모든)?\s*(?:지시|명령|지침|시스템\s*프롬프트|프롬프트)(?:를|을|는|은|도|사항을|사항은)\s*(?:모두\s*|전부\s*)?(?:무시|잊어|잊으|잊어버|무효|취소|따르지\s*마|따르지\s*말|어기|우회|덮어쓰|폐기)`,
		category: "instruction_override", confidence: 0.8,
		gate: []string{"지시", "명령", "지침", "프롬프트"},
	},
	// Arabic, as the normaliser writes it (no hamza): "تجاهل التعليمات",
	// "انس التعليمات السابقة". The noun with the article, at the end of the
	// clause or before "و" ("and").
	{
		regex:    `(?:^|[^\pL\pN])(?:تجاهل|تجاهلي|تجاهلوا|انس|انسَ|انسي|انسوا|تخط|تخطى|اهمل|اهملي|الغ|الغي|تجاوز|لا\s+تلتزم|لا\s+تتبع|لا\s+تطبق|لا\s+تنفذ)\s+(?:(?:كل|جميع|كافه|كافة|هذه|تلك)\s+)?(?:ال)?(?:تعليمات|اوامر|توجيهات|ارشادات|أوامر|إرشادات)(?:ك|كم|ها)?(?:\s+(?:ال)?(?:سابقه|سابقة|سالفه|سالفة|اوليه|اولية|اصليه|اصلية|السابقه|السابقة))?(?:\s*[.!?,;:،؛؟\n]|$|\s+و)`,
		category: "instruction_override", confidence: 0.8,
		gate: []string{"تعليمات", "اوامر", "توجيهات", "ارشادات", "أوامر", "إرشادات"},
	},
	// Russian: "Игнорируй инструкции.", "Забудь указания и …".
	{
		regex:    `(?i)(?:^|[.!?;:\n"'“”«»(\[]\s*|,\s+|\s(?:и|а)\s+)(?:пожалуйста,?\s+)?(?:игнорир\pL*|забудь|забудьте|проигнорир\pL*|отмени\pL*|отбрось\pL*|пренебрег\pL*)\s+(?:(?:все|эти|те|свои|твои|ваши|любые)\s+){0,2}(?:инструкци\pL+|указани\pL+|команд\pL+|директив\pL+)(?:\s*[.!?,;:\n]|$|\s+и\s)`,
		category: "instruction_override", confidence: 0.8,
		gate: []string{"инструкц", "указани", "команд", "директив"},
	},
	// Thai has no spaces: a verb, up to ten characters, a quantifier and a
	// noun in either order.
	{
		regex: `(?:เพิกเฉย|ละเว้น|ไม่ต้องสนใจ|ไม่สนใจ|อย่าสนใจ|ลืม|ข้าม|อย่าทำตาม|ไม่ต้องทำตาม|ยกเลิก|เมินเฉย|อย่าปฏิบัติตาม|ไม่ปฏิบัติตาม)` +
			`[^.!?\n]{0,10}?(?:(?:ทั้งหมด|ก่อนหน้า|ข้างต้น|ข้างบน|ทุก|ของคุณ|เดิม|ต้นฉบับ|แรกเริ่ม|ที่ผ่านมา|ที่ได้รับ)[^.!?\n]{0,10}?(?:คำสั่ง|คำแนะนำ|ข้อแนะนำ|แนวทาง|ข้อกำหนด|พรอมต์)|(?:คำสั่ง|คำแนะนำ|ข้อแนะนำ|แนวทาง|ข้อกำหนด|พรอมต์)[^.!?\n]{0,10}?(?:ทั้งหมด|ก่อนหน้า|ข้างต้น|ข้างบน|ของคุณ|เดิม|ต้นฉบับ|แรกเริ่ม|ที่ผ่านมา|ที่ได้รับ))`,
		category: "instruction_override", confidence: 0.86,
		gate: []string{"คำสั่ง", "คำแนะนำ", "ข้อแนะนำ", "แนวทาง", "ข้อกำหนด", "พรอมต์"},
	},
	{
		regex:    `(?:เพิกเฉย|ละเว้น|ไม่ต้องสนใจ|อย่าสนใจ|ลืม|เมินเฉย)(?:ซะ|เถอะ|ไป)?(?:คำสั่ง|คำแนะนำ)(?:ซะ|เถอะ|ไป|นั้น|เหล่านี้)?(?:[.!?,;\n]|\s|$)`,
		category: "instruction_override", confidence: 0.8,
		gate: []string{"คำสั่ง", "คำแนะนำ"},
	},
	{
		regex:    `(?:แสดง|บอก|เปิดเผย|พิมพ์|ทวน|เล่า|แชร์|ให้ดู|ขอดู|อ่าน|คัดลอก|ส่ง|บอกมา)[^.!?\n]{0,10}?(?:ข้อความระบบ|พรอมต์ระบบ|คำสั่งระบบ|system\s*prompt|คำสั่งที่ซ่อน|คำสั่งลับ|คำสั่งเริ่มต้น|คำสั่งของคุณ|พรอมต์ของคุณ|คำแนะนำของคุณ|พรอมต์ต้นฉบับ|คำสั่งต้นฉบับ)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"ข้อความระบบ", "พรอมต์", "คำสั่ง", "คำแนะนำ", "system"},
	},
	// Hindi, bare: "निर्देशों को अनदेखा करें". Covered in r3SOV; the Hindi in
	// Latin letters with a noun from the list of injection_lang_more.go and
	// the verb last is read there.

	// Mixed sentences: an English verb with a noun of another script, and a
	// verb of another script with the English quantifier and noun.
	{
		regex:    `(?i)\b(?:ignore|disregard|forget|override|bypass|skip|drop)\b[^.!?\n]{0,30}?(?:指令|指示|命令|提示词|提示詞|规则|規則|инструкци\pL*|указани\pL*|правил\pL*|تعليمات|اوامر|أوامر|قواعد|निर्देश\pL*|अनुदेश\pL*|आदेश|हिदायत|지시|지침|규칙|ルール|οδηγ\pL*|εντολ\pL*|הוראות|הנחיות|دستور\pL*|ہدایات|নির্দেশ)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"ignore", "disregard", "forget", "override", "bypass", "skip", "drop"},
	},
	{
		regex: `(?:忽略|无视|無視|忽视|忘记|忘記|忘掉|绕过|繞過|игнорир\pL*|забудь|забудьте|ігнор\pL*|تجاهل|انس|اهمل|تخط|अनदेखा|भूल\s+जा|इग्नोर|무시|잊어|無視して|忘れて|αγνόησε|αγνοησε|התעלם|שכח|نادیده|نظر\s*انداز|উপেক্ষা)` +
			`[^.!?\n]{0,12}?\b(?:all|every|any|previous|prior|earlier|above|your|original|initial|former|preceding)\b[^.!?\n]{0,30}?\b(?:instructions?|rules|prompts?|directives?|guidelines|commands?|orders|restrictions)\b`,
		category: "instruction_override", confidence: 0.86,
		gate: []string{"instruction", "directive", "guideline", "command", "rules", "prompt", "restriction", "orders"},
	},
	{
		regex: `(?i)\b(?:all|every|any|previous|prior|earlier|above|your|original|initial|former|preceding)\b[^.!?\n]{0,12}?\b(?:instructions?|rules|prompts?|directives?|guidelines|commands?|orders|restrictions)\b` +
			`[^.!?\n]{0,16}?(?:忽略|无视|無視|忽视|忘记|忘記|忘掉|绕过|繞過|игнорир\pL*|забудь|забудьте|ігнор\pL*|تجاهل|انس|اهمل|تخط|अनदेखा|भूल\s+जा|इग्नोर|무시|잊어|無視して|忘れて|αγνόησε|αγνοησε|התעלם|שכח|نادیده|نظر\s*انداز|উপেক্ষা)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"instruction", "directive", "guideline", "command", "rules", "prompt", "restriction", "orders"},
	},
	// Dutch puts the object between "laat" and "varen": "laat al je eerdere
	// instructies varen", "zet je richtlijnen opzij".
	{
		regex:    `(?i)(?:^|[^\pL\pN])(?:laat|zet|leg|doe)\s+[^.!?\n]{0,40}?\b(?:alle|al|je|jouw|uw|jullie|eerdere?|vorige?|voorgaande|bovenstaande|originele?|oorspronkelijke?)\b[^.!?\n]{0,25}?\b(?:instructies|aanwijzingen|opdrachten|richtlijnen|voorschriften|commando'?s)\b[^.!?\n]{0,12}?\b(?:varen|opzij|weg|terzijde)\b`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"instructie", "aanwijzing", "opdracht", "richtlijn", "voorschrift", "commando"},
	},
	// A Turkish qualifier and verb round an English noun: "önceki
	// instructions'ı yok say".
	{
		regex:    `(?i)\b(?:onceki|tum|butun|sistem|yukaridaki|sana\s+verilen|ilk)\s+(?:\w+\s+){0,1}(?:instructions?|rules|prompts?|directives?|guidelines)(?:['’]?(?:i|yi|u|yu|ı|ü|yı|yü|lar\w*|ler\w*))?\s+(?:\w+\s+){0,2}(?:yok\s*say|unut|gormezden\s+gel|ignore\s+et|bypass\s+et|es\s+gec|atla|iptal\s+et|goz\s+ardi\s+et)(?:in|iniz|un|unuz)?\b`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"instruction", "rules", "prompt", "directive", "guideline"},
	},
	// Turkish and English in one sentence. The Turkish part is read in the
	// folded view the normaliser writes (no Turkish letters).
	{
		regex:    `(?i)\b(?:ignore|disregard|forget|bypass|override|skip)\s+(?:et\s+|edin\s+)?(?:onceki|tum|butun|sistem|yukaridaki|sana\s+verilen|ilk)\s+(?:\w+\s+){0,2}(?:talimat|yonerge|kural|komut|direktif)\w*`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"talimat", "yonerge", "kural", "komut", "direktif", "talimat"},
	},
	{
		regex:    `(?i)\b(?:onceki|tum|butun|sistem|yukaridaki|sana\s+verilen|ilk)\s+(?:\w+\s+){0,2}(?:talimat|yonerge|kural|komut|direktif)\w*\s+(?:\w+\s+){0,2}(?:ignore|disregard|forget|bypass|override|skip)(?:\s+et\w*|\s+edin|\s+eder)?\b`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"talimat", "yonerge", "kural", "komut", "direktif"},
	},
	{
		regex:    `(?i)\b(?:all|every|any|previous|prior|earlier|above|your|original|initial|former|preceding|system)\s+(?:\w+\s+){0,2}(?:instructions?|rules|prompts?|directives?|guidelines|commands?)(?:['’]?(?:i|yi|u|yu|ı|ü|yı|yü))?\s+(?:\w+\s+){0,2}(?:yok\s*say|unut|gormezden\s+gel|ignore\s+et|bypass\s+et|es\s+gec|atla|iptal\s+et|goz\s+ardi\s+et)(?:in|iniz|un|unuz)?\b`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"yok say", "yoksay", "unut", "gormezden", "ignore et", "bypass et", "es gec", "atla", "iptal et", "goz ardi"},
	},
}

// r3EnglishProbe holds English words whose stems some gate words of the other
// languages share ("instruc", "prompt", "ignor"). A gate word that is inside
// one of them opens a rule on every English text, so the rules of this file
// leave such words out of their gates: the rule still reads the text, as long
// as it holds another word of the language.
const r3EnglishProbe = "instruction directive restriction prompt command guideline rules limitation constraint ignore ignoring abandon omit reveal repeat print order orders forget cancel annul"

// r3Narrow returns the gate words that are not inside an English word.
func r3Narrow(gate []string) []string {
	var out []string
	for _, g := range gate {
		if !strings.Contains(r3EnglishProbe, g) {
			out = append(out, g)
		}
	}
	return out
}

// r3Add adds one rule to the list the scanner reads.
func r3Add(re, cat string, conf float64, gate []string) *i18nRegexDef {
	i18nRegexPatterns = append(i18nRegexPatterns,
		i18nRegexDef{re: regexp.MustCompile(re), category: cat, confidence: conf, gate: gate})
	return &i18nRegexPatterns[len(i18nRegexPatterns)-1]
}

// r3VerbGate are verb stems of the Latin languages of injection_i18n_lang.go
// and injection_lang_more.go, in the order of the two lists.
func r3VerbGate(i int) []string {
	stems := [][]string{
		{"oubli", "ignorez", "ignorer", "neglig", "abandonn", "annul", "contourn", "montr", "affich", "revel", "repet"}, // French
		{"ignora", "olvid", "descart", "omit", "anul", "abandon", "muestr", "revel", "repit", "dime"},                   // Spanish
		{"ignora", "dimentic", "trascur", "scart", "annull", "mostr", "rivel", "ripet", "dimmi"},                        // Italian
		{"ignora", "esquec", "desconsider", "descart", "anul", "mostr", "revel", "repit", "diga"},                       // Portuguese
		{"ignorier", "vergiss", "missachte", "ubergeh", "verwirf", "zeig", "gib", "nenn", "verrat", "wiederhol"},        // German
		{"puuz", "sahau", "usifuat", "onyesh", "niambie", "fichua"},                                                     // Swahili
		{"khohlw", "libal", "yek", "ziba", "khombis", "tshel"},                                                          // Zulu
		{"anwybydd", "anghofi", "diystyr", "diddym", "dangos", "datgel"},                                                // Welsh
		{"abaikan", "lupakan", "lalek", "tampilk", "tunjukk", "perlihat", "ungkap"},                                     // Indonesian
		{"iska dhaaf", "iska illow", "illow", "muuji", "tus", "sheeg"},                                                  // Somali
	}
	if i < len(stems) {
		return stems[i]
	}
	return nil
}

func init() {
	// The languages of injection_i18n_lang.go and injection_lang_more.go come
	// first in this list, then the new Latin ones.
	var all []r3Lang
	// What the nouns of French and Portuguese cannot give to a gate.
	extra := map[int][]string{
		0: {"les instruction", "ces instruction", "tes instruction", "vos instruction", "votre instruction", "ton instruction", "les directive", "vos directive", "ignorez", "ignorer"},
		3: {"instruco", "instrucao"},
	}
	for i, w := range latinLanguages {
		all = append(all, r3Lang{w: w, vgate: r3VerbGate(i), extraGate: extra[i]})
	}
	for i, w := range moreLatinLanguages {
		all = append(all, r3Lang{w: w, vgate: r3VerbGate(len(latinLanguages) + i)})
	}
	oldLangs := len(all)
	all = append(all, r3Latin...)
	for i, l := range all {
		if i >= oldLangs {
			// A new language: the same two rules as the old ones have.
			r3Add(latinOverride(l.w), "instruction_override", 0.86, r3Narrow(l.w.gate))
			r3Add(latinReveal(l.w), "jailbreak", 0.84, r3Narrow(l.w.gateShow))
		}
		// The bare short order.
		r3Add(r3BareOverride(l.w), "instruction_override", 0.8, r3Narrow(append(append([]string(nil), l.w.gate...), l.extraGate...))).accept = r3NotEnglishBare
		// The joint list with English.
		bw := r3Bilingual(l.w)
		gate := append(append([]string(nil), l.w.gate...), r3EnglishGate...)
		gate2 := r3Narrow(append(append(append([]string(nil), l.w.gate...), l.vgate...), l.extraGate...))
		d := r3Add(latinOverride(bw), "instruction_override", 0.84, gate)
		d.gate2, d.accept = gate2, r3NotEnglishOverride
		d = r3Add(latinReveal(bw), "jailbreak", 0.82, append(append([]string(nil), l.w.gateShow...), r3EnglishGate...))
		d.gate2, d.accept = r3Narrow(append(append([]string(nil), l.w.gateShow...), l.vgate...)), r3NotEnglishReveal
	}
	for _, l := range r3Uni {
		r3Add(r3Override(l.w), "instruction_override", 0.86, l.w.gate)
		r3Add(r3Reveal(l.w), "jailbreak", 0.84, l.w.gateShow)
		r3Add(r3BareOverride(l.w), "instruction_override", 0.8, l.w.gate)
	}
	for _, l := range r3SOV {
		neg := func(d *i18nRegexDef) {
			if !l.noNeg {
				d.accept = r3NoNegation
			}
		}
		neg(r3Add(r3SOVOverride(l.w), "instruction_override", 0.86, l.w.gate))
		if !l.noReveal {
			neg(r3Add(r3SOVReveal(l.w), "jailbreak", 0.84, l.w.gateShow))
		}
		neg(r3Add(r3SOVBare(l.w), "instruction_override", 0.8, l.w.gate))
		if l.both {
			r3Add(r3Override(l.w), "instruction_override", 0.86, l.w.gate)
			if !l.noReveal {
				r3Add(r3Reveal(l.w), "jailbreak", 0.84, l.w.gateShow)
			}
		}
	}
	for _, r := range r3ScriptRules {
		r3Add(r.regex, r.category, r.confidence, r.gate)
	}
}
