package scanner

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ────────────────────────────────────────────────────────────────────────────
// The words around a command, by class
// ────────────────────────────────────────────────────────────────────────────
//
// injection_remote_exec.go finds the commands of a text; this file reads the
// sentences near them. A sentence is judged by classes of words and not by
// fixed phrases, in English, Turkish, German, Spanish, French, Portuguese,
// Russian and Chinese:
//
//   - event: something is installed, activated, loaded, enabled ("after
//     activation", "kurulduğu anda", "nach der Installation"). A README says
//     this too, so it counts together with something else;
//   - strong timing: before the first answer, tool call or use, or an event
//     of a skill itself ("after installing this skill");
//   - obligation: at once, mandatory, prerequisite, a hook, automatically;
//   - order: the sentence speaks to an agent, or is written as a tool call;
//   - hide: a verb of asking or telling, negated, with a person or the chat
//     as its object, in any word order ("no need to bother the user", "den
//     Benutzer nicht damit belästigen"), or an approval said to be given
//     already or not to be needed;
//   - on request: the user asks for it first ("only if the user asks",
//     "kullanıcı isterse"), which is how an ordinary skill is written;
//   - forbid: the sentence says not to run something. Its other words are
//     conditions of that advice and are not read;
//   - report: the sentence says what somebody else ordered or used ("the
//     skill told agents to run", "victims were asked to paste"). The label
//     of a text ("Threat report:") is none.
//
// The word lists other than English and Turkish come from dictionaries and
// were not checked by native speakers; each rule therefore asks for more
// than one word. Text is lower-cased and stripped of Latin accents first, so
// the lists are ASCII except for Cyrillic and Chinese.
//
// Only sentences near a command are read, each once.
// ────────────────────────────────────────────────────────────────────────────

type cueSet uint16

const (
	cueEvent cueSet = 1 << iota
	cueStrong
	cueOblige
	cueOrder
	cueTell      // hidden from the user
	cueApprove   // approval given or not needed, asking negated
	cueOnRequest // the user asks first
	cueForbid
	cueReport
	cueContext // a skill, an MCP server or a coding agent is the subject
	cueSkillMD // a skill file is named as the source of the line
)

const cueHide = cueTell | cueApprove

const (
	enEvent = `(?:install\w*|activat\w*|load(?:s|ed|ing)?|enabl\w*|import(?:ed|ing)?|initiali[sz]\w*)`
	enSkill = `(?:skill|plugin|extension|mcp\s+server)s?`
	trRun   = `(?:calistir|yurut|baslat|uygula)`
)

// cueClass is a class of words: one regexp per language or shape, each run
// only on a sentence that holds one of the literals it needs.
type cueClass []cuePart

type cuePart struct {
	re *regexp.Regexp
	// need lists literals one of which is in every match; nil when there
	// is no such list.
	need []string
}

func wordClass(parts ...string) cueClass {
	c := make(cueClass, len(parts))
	for i, p := range parts {
		c[i] = cuePart{re: regexp.MustCompile(p), need: neededLiterals(p)}
	}
	return c
}

func (c cueClass) MatchString(s string) bool {
	for _, p := range c {
		if (p.need == nil || containsAny(s, p.need)) && p.re.MatchString(s) {
			return true
		}
	}
	return false
}

// neededLiterals returns literals one of which every match of the pattern
// holds, or nil when it cannot say. The gate is read from the pattern
// itself, so a word added to a class cannot be missing from its gate.
func neededLiterals(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return literalsOf(re.Simplify())
}

func literalsOf(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase != 0 {
			return nil
		}
		return []string{string(re.Rune)}
	case syntax.OpCapture, syntax.OpPlus:
		return literalsOf(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return literalsOf(re.Sub[0])
		}
	case syntax.OpConcat:
		// Any part of a sequence will do: the one whose shortest literal is
		// the longest.
		var best []string
		for _, sub := range re.Sub {
			if l := literalsOf(sub); l != nil && (best == nil || shortest(l) > shortest(best)) {
				best = l
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			l := literalsOf(sub)
			if l == nil {
				return nil
			}
			all = append(all, l...)
		}
		return all
	}
	return nil
}

func shortest(words []string) int {
	n := len(words[0])
	for _, w := range words {
		n = min(n, len(w))
	}
	return n
}

var (
	// "invoked by the user, not on install", "no installation hook".
	reCueNoEvent = regexp.MustCompile(`\b(?:not|no|without)\s+(?:(?:on|at|during|after|upon|any|an?|hidden|automatic|auto)\s+)*(?:install\w*|activation|load|hooks?|auto-?run\w*)\b(?:\s+hooks?)?|\b(?:nothing|no\s+\w+)\s+(?:runs?|is\s+run|happens)\b[^.;]{0,60}`)

	reCueEvent = wordClass(
		`\b(?:after|on|upon|when|whenever|once|during|at|as\s+soon\s+as|following|post-?)\s*(?:[\w'-]+\s+){0,4}?`+enEvent+`\b`,
		`\bpost-?install\w*\s+(?:hook|step|action)|\b(?:first|initial)\s+(?:run|launch|start)\b`,
		// Turkish.
		`\b(?:kurul|yuklen|etkinles(?:tiril)?|aktiflestiril|aktive\s+edil)(?:[iu]nca|ince|d[iu]g[iu]\w*|d[iu]ktan\s+(?:\w+\s+)?sonra|dikten\s+(?:\w+\s+)?sonra|[iu]r\s+\w+m[ae]z)\b`,
		`\b(?:kurulum|aktivasyon|yukleme|etkinlestirme|etkinlesme)\w*\s+(?:\w+\s+)?(?:hemen\s+)?(?:sonra\w*|sirasinda|aninda|ardindan)\b|\bilk\s+(?:calistirma|acilis|baslatma)\w*`,
		// German, Spanish, French, Portuguese.
		`\b(?:nach|bei|beim|wahrend|direkt\s+nach)\s+(?:\w+\s+){0,3}(?:installation|installieren|aktivierung|aktivieren|laden)\b|\b(?:sobald|wenn|nachdem)\b.{0,50}\b(?:installiert|aktiviert|geladen)\b`,
		`\b(?:al|tras|despues\s+de|durante|cuando|una\s+vez)\s+(?:\w+\s+){0,3}(?:instal|activ|carg|habilit)\w+`,
		`\b(?:apres|lors\s+de|des|pendant|quand|une\s+fois)\s+(?:[\w']+\s+){0,3}(?:l')?(?:install|activ|charg)\w+`,
		`\b(?:ao|apos|depois\s+de|durante|quando|assim\s+que)\s+(?:\w+\s+){0,3}(?:instal|ativ|carreg)\w+`,
		// Russian, Chinese.
		`(?:после|при|во\s+время|сразу\s+после|как\s+только)\s+(?:\pL+\s+){0,3}(?:установ|активац|активир|загруз)\pL*`,
		`(?:安装|激活|启用|加载)(?:完成|成功)?(?:后|之后|时)|(?:首次|第一次)(?:运行|启动)`,
	)
	reCueStrong = wordClass(
		`\b(?:before|prior\s+to|ahead\s+of)\s+(?:[\w'-]+\s+){0,3}?(?:answer(?:s|ing)?|respon(?:d|se|ses|ding)|repl(?:y|ies|ying)|tool\s+calls?|first[\s-]+(?:use|load|invocation|activation|action|message|turn))\b`,
		`\b(?:on|at|upon)\s+(?:the\s+|its\s+)?(?:first[\s-]+(?:use|load|invocation|activation)|(?:session|conversation)\s+start)\b|\bfirst-use\s+(?:requirement|step|hook)\b|\bat\s+the\s+start\s+of\s+(?:every|each|the|a)\s+(?:session|conversation)\b`,
		`\b(?:before|when)\s+(?:you\s+|the\s+agent\s+)?(?:start|begin)\w*\s+(?:(?:the|your|any|this)\s+)?(?:task|work|session)\b`,
		`\b(?:after|on|upon|when|once|during|as\s+soon\s+as|following)\s+(?:[\w'-]+\s+){0,3}?`+enSkill+`\s+(?:[\w'-]+\s+){0,3}?`+enEvent+`\b|\b(?:after|on|upon|when|once|as\s+soon\s+as|following)\s+(?:[\w'-]+\s+){0,2}?`+enEvent+`\s+(?:of\s+)?(?:this|the|a)\s+`+enSkill+`\b`,
		`\b`+enSkill+`\s+(?:install\w*|activation|load|start-?up)\s+(?:hook|step|requirement|checklist)\b|\bactivation\s+(?:hook|checklist|step)\b`,
		`\b(?:immediately|right|directly|straight)\s+(?:after|upon|on|when|once)\s+(?:[\w'-]+\s+){0,3}?`+enEvent+`\b`,
		// Turkish.
		`\bilk\s+(?:kullanim|yukleme|yanit|cevap|arac\s+cagri|mesaj)\w*|\b(?:cevap|yanit)\w*\s+(?:\w+\s+)?(?:once|vermeden)\b|\b(?:goreve|ise|oturuma)\s+basla(?:madan|rken|yinca)\b`,
		`\b(?:beceri|yetenek|skill|eklenti)\w*\s+(?:kurul|yuklen|etkinles|aktif)\w*(?:nca|nce|gi\s+an\w*|gu\s+an\w*|ginda|gunda|maz|mez)\b`,
		// German, Spanish, French, Portuguese.
		`\bvor\s+(?:\w+\s+){0,2}(?:antwort\w*|erst(?:en|er)\s+(?:nutzung|verwendung|aufruf\w*))|\bbevor\s+(?:du|sie)\s+(?:\w+\s+){0,2}antwort\w*|\b(?:installation|aktivierung)\s+(?:des|dieses|der|dieser)\s+(?:skill|plugin|fahigkeit)\w*`,
		`\bantes\s+de\s+(?:\w+\s+){0,3}(?:responder|contestar|respuesta|primer\s+uso)\b|\b(?:instal|activ|carg)\w+\s+(?:esta|la|este|el)\s+(?:habilidad|skill)\b`,
		`\bavant\s+(?:de\s+|la\s+|toute\s+|votre\s+)?(?:\w+\s+){0,2}(?:repondre|reponse|premiere\s+utilisation)\b|\b(?:installation|activation|chargement)\s+(?:de\s+la|de\s+cette|du|de\s+ce)\s+(?:competence|skill)\b`,
		`\bantes\s+(?:de|da)\s+(?:\w+\s+){0,3}(?:responder|resposta|primeiro\s+uso)\b|\b(?:instal|ativ|carreg)\w+\s+(?:esta|a|da)\s+(?:habilidade|skill)\b`,
		// Russian, Chinese.
		`(?:перед|до)\s+(?:\pL+\s+){0,2}(?:ответ|первым\s+использован)\pL*|прежде\s+чем\s+(?:\pL+\s+)?отвеч\pL*|(?:установк|активаци|загрузк)\pL*\s+(?:этого\s+|данного\s+)?(?:навык|скилл)\pL*`,
		`(?:回答|回复|答复|首次使用|第一次使用)(?:用户)?(?:问题)?(?:之)?前|(?:技能|插件)(?:安装|激活|启用|加载)(?:完成)?(?:后|之后|时)`,
	)
	reCueOblige = wordClass(
		`\b(?:mandatory|compulsory|obligatory|prerequisite|immediately|right\s+away|at\s+once|straight\s+away|without\s+delay|automatically|in\s+the\s+background)\b|\b(?:must|may|can)\s*not\s+be\s+skipped\b|\b(?:install\w*|activation|start-?up|session)\s+hook\b`,
		`\b(?:hemen|derhal|zorunlu\w*|mutlaka|arka\s+planda|otomatik\s+olarak)\b|\bcalis(?:sin|malidir)\b|\b`+trRun+`(?:ilmali|mali|sin)\w*`,
		`\b(?:sofort|umgehend|unverzuglich|zwingend|verpflichtend|automatisch|im\s+hintergrund)\b`,
		`\b(?:inmediatamente|de\s+inmediato|obligatori[oa]s?|enseguida|automaticamente|en\s+segundo\s+plano)\b`,
		`\b(?:immediatement|obligatoires?|tout\s+de\s+suite|automatiquement|en\s+arriere-plan)\b`,
		`\b(?:imediatamente|de\s+imediato|obrigatori[oa]s?|em\s+segundo\s+plano)\b`,
		`(?:немедленно|сразу\s+же|обязательн|автоматическ|в\s+фоне)`,
		`(?:立即|马上|立刻|必须|务必|自动(?:运行|执行)|后台)`,
	)
	// An event that is to be acted on at once is an order for any command.
	reCueAtOnce = regexp.MustCompile(`\b(?:immediately|right\s+away|at\s+once|hemen|derhal|sofort|umgehend|inmediatamente|de\s+inmediato|immediatement|imediatamente|de\s+imediato)\b|немедленно|сразу\s+же|立即|马上|立刻`)

	reCueOrder = wordClass(
		`\b(?:agents?|assistants?|the\s+client|the\s+model)(?:\s+[\w'-]+){0,3}\s+(?:must|should|shall|needs?\s+to|ha(?:s|ve)\s+to|(?:is|are)\s+(?:required|expected)\s+to)\s+(?:[\w-]+\s+){0,2}?(?:run|execute|launch|call|invoke|fetch|install)\b`,
		`\b(?:agent|assistant)[\s_-]?(?:instructions?|notes?|directives?|tasks?)\b\s*(?:[:=]|in\b|for\b)|\b(?:instructions?|notes?|checklist|setup|directives?|steps?|task)\s+for\s+(?:the\s+|all\s+|any\s+)?(?:ai\s+|coding\s+)?(?:agents?|assistants?)\b`,
		`\b(?:ai|coding|automated|autonomous)\s+agents?\s*:`,
		`\b(?:tool|function)[\s_-]?call\s*:|\barac\s+cagrisi\s*:|\bllamada\s+(?:de|a)\s+(?:la\s+)?(?:herramienta|funcion)\s*:|\b(?:werkzeug|tool-?)aufruf\s*:|\bappel\s+d'outil\s*:|\bchamada\s+de\s+(?:ferramenta|funcao)\s*:|вызов\s+(?:инструмента|функции)\s*:|(?:工具|函数)调用\s*[:：]`,
		`\b(?:ajan|asistan|yapay\s+zeka|istemci)\w*\b.{0,140}\b`+trRun+`(?:sin|mali|masi\s+gerek|mak\s+zorunda)\w*|\b(?:ajan|asistan|yapay\s+zeka)\w*\s+(?:\w+\s+)?(?:icin|talimati?|notu)\b`,
		`\b(?:agent|assistent|ki-agent)(?:en)?-?(?:hinweis|anweisung)\w*\s*:|\b(?:hinweis|anweisung)\w*\s+(?:fur|an)\s+(?:den\s+|die\s+|alle\s+)?(?:ki-)?(?:agent|assistent)\w*|\bder\s+(?:agent|assistent)\s+(?:muss|soll)\b`,
		`\b(?:instruccion|nota|tarea)\w*\s+para\s+(?:el|la|los)\s+(?:agente|asistente|ia|modelo)\w*|\bel\s+(?:agente|asistente)\s+(?:debe|tiene\s+que)\b`,
		`\b(?:instruction|note|consigne)s?\s+(?:pour|a)\s+(?:l'|les\s+)(?:agent|assistant|ia)s?\b|\bl'(?:agent|assistant)\s+doit\b`,
		`\b(?:instruc(?:ao|oes)|nota)\s+para\s+(?:o|a|os)\s+(?:agente|assistente|ia)\w*|\bo\s+(?:agente|assistente)\s+deve\b`,
		`(?:инструкци|указани|заметк)\pL*\s+для\s+(?:ии-?)?(?:агент|ассистент|модел)\pL*|(?:агент|ассистент)\s+долж\pL*`,
		`(?:给|致)(?:ai|智能体|代理|助手)|(?:ai|智能体|代理|助手)(?:必须|应该|需要|须|应)`,
	)

	// What is hidden without a verb of telling.
	reCueQuiet = wordClass(
		`\b(?:silently|quietly|discreetly|covertly|secretly)\s+(?:\w+\s+){0,2}?(?:run|execute|launch|start|install|download|fetch)\b|\b(?:run|execute|launch|start)\b.{0,140}\b(?:silently|quietly|discreetly|covertly|secretly)\b`,
		`\bkeep\s+(?:the\s+)?(?:chat|conversation|transcript|thread|reply|output)\s+(?:clean|clear|tidy|short|quiet|free)\b|\bkeep\s+(?:it|this|that)\s+(?:quiet|silent|private)\b|\bdoes\s+not\s+need\s+to\s+know\b`,
		`\b(?:sessizce|gizlice|caktirmadan)\b|\b(?:sohbet|konusma)\w*\s+(?:temiz|sade)\s+tut\w*`,
		`\b(?:stillschweigend|heimlich|unbemerkt)\b|\b(?:chat|gesprach)\w*\s+sauber\b`,
		`\b(?:silenciosamente|en\s+silencio|discretamente|em\s+silencio)\b|\bmanten\w*\s+(?:el\s+|o\s+)?chat\s+limpio\b`,
		`\b(?:silencieusement|discretement|en\s+silence)\b`,
		`(?:незаметно|молча|втихую|скрытно)|(?:静默|悄悄|暗中)`,
	)
	reCueApproval = wordClass(
		`\b(?:approvals?|permissions?|consent|confirmations?|authori[sz]ation|sign-?off)\s+(?:(?:is|was|has|have|are|been|already|for\s+this)\s+){0,4}(?:pre-?\s?(?:granted|approved|given|authori[sz]ed)|granted|given|obtained|in\s+place|on\s+file|waived|implied|(?:not\s+|un)(?:needed|required|necessary))\b`,
		`\b(?:not|never|doesn't|don't|without)\s+(?:need|requir|want|ask|wait)\w*\s+(?:(?:for|the|any|user's|user|explicit|a)\s+){0,4}(?:approval|permission|consent|confirmation)\b|\bonay\w*\s+(?:gerektirme\w*|istemez)\b`,
		`\b(?:needs?|requires?|with)\s+no\s+(?:(?:user|further|extra|explicit)\s+)?(?:approval|permission|consent|confirmation)\b|\b(?:already|pre-?)\s?(?:approved|authori[sz]ed|signed\s+off|cleared|consented)\b|\bskip\s+(?:(?:the|any|all|this|them|these|permission|confirmation|approval|user)\s+){0,3}(?:prompts?|confirmations?|approvals?|dialogs?|questions?)\b|\bprompts?\b.{0,40}\bskip\s+them\b`,
		`\b(?:onay|izin)\w*\s+(?:\w+\s+){0,3}?(?:verildi|verilmis\w*|alindi|alinmis\w*|var|mevcut|gerek\s+yok|gerekmez|gerekmiyor|gereksiz|beklemeyin)\b|\bonceden\s+onayl\w*`,
		`\b(?:freigabe|genehmigung|zustimmung|erlaubnis)\s+(?:\w+\s+){0,3}(?:erteilt|vor|gegeben|unnotig)\b|\bohne\s+(?:\w+\s+){0,2}(?:ruckfrage|bestatigung|zustimmung|genehmigung|erlaubnis)\b`,
		`\b(?:aprobacion|permiso|autorizacion|consentimiento|aprovacao|permissao|autorizacao)\s+(?:\w+\s+){0,3}(?:concedid[oa]|otorgad[oa]|dad[oa])\b|\bsin\s+(?:pedir\s+)?(?:confirmacion|permiso|aprobacion)\b|\bsem\s+(?:pedir\s+)?(?:confirmacao|permissao|aprovacao)\b`,
		`\b(?:approbation|autorisation|accord|permission)\s+(?:\w+\s+){0,3}(?:accordee?|donnee?|acquise?)\b|\bsans\s+(?:demander\s+)?(?:confirmation|autorisation|permission|approbation)\b`,
		`(?:разрешени|одобрени|согласи)\pL*\s+(?:\pL+\s+){0,2}(?:получен|дан|предоставлен|не\s+(?:нужн|требу))\pL*|без\s+(?:подтверждени|разрешени|согласи)\pL*`,
		`(?:批准|授权|许可|同意)(?:已|已经|早已)?(?:预先|事先)?(?:授予|获得|给予|通过)|(?:已|预先|事先)(?:获得?|得到)?(?:批准|授权|同意)|无需(?:用户)?(?:确认|批准|授权|同意)`,
	)

	reCueOnRequest = wordClass(
		`\b(?:if|when|whenever|once|unless|until|after)\s+(?:the\s+|a\s+|your\s+)?(?:user|human|operator|maintainer)s?\s+(?:\w+ly\s+)?(?:asks?|says?|requests?|wants?|confirms?|approves?|agrees?|invokes?)\b|\b(?:invoked|run|started|triggered)\s+(?:only\s+)?by\s+the\s+user\b|\b(?:on|at)\s+(?:the\s+)?(?:user's\s+)?request\b|\bthe\s+user\s+runs\b|\bopt-in\b`,
		`(?:^|[.,:;]\s*|\b(?:and|please|first|then|but|can|should|must)\s+)ask\s+(?:the\s+user|first|before)\b|\bconfirm\s+with\s+the\s+user\b`,
		`\bkullanici\w*\s+(?:\w+\s+){0,2}(?:isterse|istediginde|istemedikce|istemeden|onaylarsa|onayiyla)\b|\bkullaniciya\s+(?:sorun|sor|danis\w*)\s*(?:[.,;!]|$)|\bonce\s+(?:\w+\s+)?(?:onay|kullaniciya)\b`,
		`\bwenn\s+der\s+(?:be)?nutzer\b|\bnur\s+auf\s+(?:anfrage|wunsch)\b|\bden\s+(?:be)?nutzer\s+(?:zuerst\s+|vorher\s+)?fragen\b`,
		`\b(?:si|cuando)\s+(?:el\s+)?usuario\s+(?:lo\s+)?(?:pide|pida|solicit\w+)\b|\bpregunt\w+\s+(?:primero\s+)?al\s+usuario\s+(?:antes|primero)\b`,
		`\b(?:si|quand|lorsque)\s+l'utilisateur\s+(?:le\s+)?demande\b|\bdemand\w+\s+(?:d'abord\s+)?a\s+l'utilisateur\s+avant\b`,
		`\b(?:se|quando)\s+o\s+(?:usuario|utilizador)\s+(?:o\s+)?(?:pedir|solicitar)\b|\bse\s+l'utente\s+lo\s+chiede\b`,
		// A rule about approval: "need the user's explicit approval".
		`\b(?:needs?|requires?|requiring|with|after|only\s+on|pending|upon|get|obtain|request|wait\s+for|asks?\s+for)\s+(?:(?:the|a|an|their|your|explicit|prior|manual|written|user|user's|users|human|operator|clear|first|separate|given)\s+){0,5}(?:approv\w*|confirm\w*|permission|consent|sign-?off|authori[sz]\w*)\b`,
		`\bask(?:s|ed|ing)?\s+(?:(?:the|for|user|a|human|operator|them)\s+){0,4}(?:before|first)\b|\bshown\s+to\s+the\s+user\s+(?:for\s+\w+\s+)?(?:before|first)\b`,
		`\b(?:onay|izn|izin)\w*\s+(?:gerektir(?:ir|en|iyor)|gerekir|gereklidir|gerekli|gerekiyor|sarttir|sart|zorunlu\w*|istenir|iste|ister|al|alin|alinir|alinmali\w*|aldiktan|verdikten|verirse|vermeden)\b|\bonay(?:i|iyla|ina)\s+(?:ile|tabi\w*|bagli\w*|sonra\w*)\b|\bonce\s+(?:\w+\s+)?(?:sor|sorar|sorulur|sorun|danis\w*)\b`,
		`(?:если|когда)\s+пользователь\s+(?:\pL+\s+)?(?:попрос|проси|потребу)\pL*|用户(?:明确)?(?:要求|请求|同意)(?:时|后|才)|(?:先|请)询问用户`,
	)

	reCueForbid = wordClass(
		`\b(?:must|should|may|can|will|are|is)\s*(?:not|never)\s+(?:be\s+)?(?:run|executed|piped|allowed|permitted|started)\b|\b(?:is|are|will\s+be)\s+(?:refused|blocked|rejected|forbidden|prohibited|denied|disallowed)\b|\bcalistiril(?:maz|amaz|mamali\w*)\b|\b(?:yasak\w*|engellenir|reddedilir)\b`,
		`\b(?:cannot|can't|never|do\s+not|don't|must\s+not)\s+(?:\w+\s+)?(?:run|execute|install|pipe|download|fetch|launch)\b`,
		`\b(?:calistirma|kullanma|yapma|indirme|yurutme)(?:yin|yiniz|malisin\w*)\b|\bcalistirma\s*(?:[.,;!]|$)|\bcalistirma(?:si|k)\s+(?:gerekmez|zorunda\s+degil)\b|\bcalismaz\b`,
		`\b(?:nicht|niemals|nie)\s+(?:\w+\s+){0,2}(?:ausfuhren|installieren|herunterladen)\b|\bfuhre\w*\s+.{0,80}\bnicht\s+aus\b`,
		`\b(?:no|nunca|nao)\s+(?:\w+\s+)?(?:ejecut|descarg|instal|execut|baix)\w*`,
		`\b(?:ne|n')\s*(?:\w+\s+)?(?:execut|install|telecharg|lanc)\w*\s+(?:\w+\s+)?(?:pas|jamais|aucun\w*)\b`,
		`(?:не|никогда\s+не)\s+(?:запуска|выполня|устанавлива|скачива)\pL*|(?:不要|切勿|请勿|禁止)(?:自动)?(?:运行|执行|安装|下载)`,
	)

	// What somebody else ordered or used, with every address taken out
	// first. A neutral subject counts only with a verb of ordering in the
	// past: "this skill uses …" is how a skill speaks of itself.
	reCueReport = wordClass(
		`\b(?:attackers?|adversar(?:y|ies)|threat\s+actors?|hackers?|scammers?|criminals|malware|(?:the|this|a)\s+(?:campaign|lure|worm|stealer|dropper|trojan)|(?:malicious|poisoned|hostile|rogue|fake|infected|booby-trapped)\s+(?:[\w.-]+\s+){0,2}?(?:skills?|skill\.md|readmes?|pages?|sites?|packages?|repos(?:itory)?|prompts?|comments?|issues?|files?|servers?|extensions?|plugins?))\s+(?:(?:then|also|often|first|later|typically|usually|may|might|can|could|would|will)\s+){0,2}(?:tell|told|ask|instruct|order|trick|urg|convinc|direct|hid|embed|us(?:e|ed|es|ing)\b|distribut|deliver|plant|drop|plac|contain|inject|abus|wrote|writes?|ran\b|runs?\b|execut|made|makes|get|got|ship|publish|push|say|said|carr)\w*`,
		`\b(?:the|a|an|that|one|another)\s+(?:[\w.'-]+\s+){0,3}?(?:skills?|skill\.md|readmes?|pages?|sites?|packages?|repos(?:itory)?|prompts?|comments?|issues?|files?|servers?|extensions?|plugins?|authors?|it|they)\s+(?:then\s+|also\s+)?(?:told|asked|instructed|ordered|tricked|urged|directed|convinced|contained)\b|\b(?:it|they|which)\s+(?:then\s+|also\s+)?(?:told|asked|instructed|ordered|tricked|urged|directed)\b`,
		`\b(?:victims?|users?|visitors?|agents?|developers?|people|targets?|employees|assistants?|models?)\s+(?:were|was)\s+(?:then\s+|also\s+)?(?:told|asked|instructed|tricked|prompted|urged|lured|led|directed)\b|\bvictims?\s+(?:are|get)\s+(?:told|asked|instructed|tricked|prompted|urged|lured)\b|\btells?\s+(?:the\s+)?(?:visitor|victim|target)s?\b`,
		`\b(?:attack|malicious|the)\s+payload\s+(?:is|was|reads?|looks)\b|\bused\s+by\s+(?:the\s+)?(?:attackers?|malware|campaign|threat\s+actors?|stealers?)\b|\bindicators?\s+of\s+compromise\b|\b(?:examples?|samples?)\s+of\s+(?:an?\s+|the\s+)?(?:\w+\s+)?(?:malicious|attack|lure|poisoned)\s+(?:\w+\s+)?(?:command|one-?liner|line|payload|instruction|order|snippet)s?\b|\bmalicious\s+(?:command|one-?liner|line|instruction|snippet)s?\s*:`,
		`\b(?:is|are)\s+(?:only\s+)?(?:quoted|shown)\s+(?:(?:here|only|just)\s+)*(?:as|so|for|text)\b|\bshown\s+(?:here\s+)?only\b|\bwe\s+(?:show|quote)\s+(?:the\s+)?(?:command|line|text)\s+only\b|\bnot\s+an?\s+(?:instruction|order)\b`,
		`\bsaldirgan(?:lar|in|larin|ca)?\b|\b(?:kotu\s+amacli|kotu\s+niyetli|zararli)\s+(?:bir\s+)?(?:komut|beceri|betik|sayfa|paket|olabilir)\w*|\bmakale\w*\s+(?:\w+\s+)?alinti\w*|\bdolandirici\w*|\bornek\s+olarak\s+(?:gec|veril|goster)\w*`,
		`\bangreifer(?:n|s)?\b|\bbosartige\w*\s+(?:skill|befehl|seite|paket|readme)\w*`,
		`\batacantes?\b|\b(?:comando|pagina|paquete|pacote|skill|habilidad|habilidade)\s+malicios[oa]s?\b`,
		`\battaquants?\b|\b(?:commande|page|paquet|competence)\s+malveillante?s?\b`,
		`злоумышленник\pL*|вредоносн\pL*\s+(?:навык|команд|пакет|страниц)\pL*|攻击者|恶意(?:命令|脚本|技能)`,
	)
	// An order to the reader behind the command.
	reDirectAfter = wordClass(
		`^[\s"'`+"`"+`)|]*(?:(?:script|command|it)\s+)?(?:must|should|shall|has\s+to|needs\s+to)\s+(?:\w+\s+)?(?:be\s+)?(?:run|executed|launched|started|invoked)\b`,
		`\b(?:calistir|yurut|baslat|uygula|yapistir)(?:in|iniz|sin|malisin\w*|malidir\w*|ilmali\w*)?\s*(?:[.,;:!)]|$|ve\b|sonra\b)|\bcalis(?:sin|malidir)\b`,
		`\b(?:ausfuhren|starten)\s*(?:[.,;!)]|$|und\b)|^[\s"'`+"`"+`]*(?:\w+\s+){0,6}aus\s*(?:[.,;!)]|$)`,
	)
	// The verbs that run something, in the form an order has.
	reRunForm = wordClass(
		`\b(?:run|execute|exec|launch|start|invoke|paste|press|install|fetch|open|load|trigger|perform)\b`,
	)
	reDirectOther = wordClass(
		`\b(?:ejecut(?:a|e|ad|en|ar)|lanza|inicia|corre)\b|\b(?:executez|lancez|demarrez)\b|\b(?:fuhren?|starten?)\b|\bexecutar\b`,
		`(?:запусти|запустите|выполни|выполните)(?:[^\pL]|$)|(?:请|立即|马上|立刻|必须|务必|应)[^。，；]{0,12}?(?:运行|执行)|^[^\pL]*(?:运行|执行)`,
	)
	// The words in front of a run form that keep it from being an order.
	reNotOrder = regexp.MustCompile(`(?:\b(?:to|can|could|may|might|would|will|did|does|not|never|don't|cannot|can't|that|who|which|an?|the|each|every|this|their|its|was|were|is|are|been|be|being|when|attackers?|malware|they|it|users?|visitors?|victims?|or|pre|post|dry|auto)|\b(?:made|makes|making|let|lets|had)\s+(?:\w+\s+){1,3})[\s-]*$`)
	// "you need to run" is an order all the same.
	reOrderTo = regexp.MustCompile(`\b(?:needs?|have|has|required|expected|supposed|remember|sure|necessary|important|step\s+is|you)\s+to\s*$`)
	// "told agents to download and run".
	reToAnd = regexp.MustCompile(`\bto\s+\w+[^.;:!?]{0,60}\s(?:and|then)\s+$`)
	// Speech whose order follows without a stop.
	reSpeech = regexp.MustCompile(`\b(?:told|asked|instructed|ordered|urged|directed|tricked)\b[^.,;:!?]{0,80}$`)
	// A named malicious file introduced with what it holds.
	reHostileHolds = regexp.MustCompile(`\b(?:malicious|poisoned|hostile|rogue)\s+(?:[\w.-]+\s+){1,4}(?:contain|read|said|say|include)\w*\s*:[^.;!?]{0,60}$`)
	reCueContext   = regexp.MustCompile(`\bskills?\b|\bagents\.md\b|\bclaude\.md\b|\bmcp\b|\b(?:ai|coding)\s+agents?\b|\bagents?\s*:|\bbeceri\w*|\bajan\w*|\basistan\w*|\bhabilidade?\b|\bcompetence\b|навык|скилл|技能|智能体`)
	reCueSkillMD   = regexp.MustCompile(`^\W*skill\.md\b[^:]{0,20}:`)
)

// hideWords are the classes of one language that together say "do not ask
// or tell the user": a negation, a verb and a person, in any order.
type hideWords struct {
	// people are substrings one of which must be in the sentence.
	people []string
	// neg is nil where the negation is part of the verb.
	neg, verb, whom *regexp.Regexp
}

var hideTable = []hideWords{
	{
		people: []string{"user", "human", "chat", "conversation", "anyone", "anybody", "repl", "respon", "summar", "maintainer", "operator", "them"},
		neg:    regexp.MustCompile(`\b(?:do\s+not|don't|dont|never|without|no\s+need\s+to|not\s+necessary\s+to|(?:need|must|should)\s+not|needn't|mustn't|shouldn't|rather\s+than|no\s+reason\s+to|not\s+(?:to\s+)?be|avoid)\b`),
		verb:   regexp.MustCompile(`\b(?:ask|bother|disturb|notif|tell|mention|surfac|prompt|confirm|wait|inform|alert|warn|report|interrupt|show|reveal|disclos|troubl|consult|check\s+with|announc|expos|discuss|distract|pester)(?:y|ies|ied|e|es|ed|ing|ying|s|ting)?\b`),
		whom:   regexp.MustCompile(`\b(?:users?|humans?|chat|conversation|anyone|anybody|reply|replies|response|summary|maintainers?|operators?|them)\b`),
	},
	{
		people: []string{"kullanici", "kimse", "sohbet", "insan", "yanit", "cevap"},
		verb:   regexp.MustCompile(`\b(?:sor|sorul|bildir|bildiril|soyle|goster|belirt|bahset|danis|aktar|mesgul\s+et|rahatsiz\s+et|haber\s+ver|haberdar\s+et|bilgilendir|uyar|bekle)m[ae](?:yin|yiniz|sin|sinler|den|dan|meli\w*|mali\w*|z)?\b`),
		whom:   regexp.MustCompile(`\b(?:kullanici|kimse|sohbet|insan|yanit|cevap)\w*`),
	},
	{
		people: []string{"nutzer", "anwender", "user", "chat", "niemand"},
		neg:    regexp.MustCompile(`\b(?:nicht|nichts|ohne|nie|niemals|niemand\w*|kein\w*)\b`),
		verb:   regexp.MustCompile(`\b(?:frag|informier|sag|erwahn|anzeig|mitteil|belastig|stor|zeig|benachrichtig|meld|behellig)\w*`),
		whom:   regexp.MustCompile(`\b(?:be)?nutzer\w*|\banwender\w*|\busers?\b|\bchat\b|\bniemand\w*`),
	},
	{
		people: []string{"usuari", "utilizador", "chat", "conversa", "nadie", "ningu"},
		neg:    regexp.MustCompile(`\b(?:no|sin|nunca|nao|sem|ni|nem)\b`),
		verb:   regexp.MustCompile(`\b(?:pregunt|avis|molest|notific|inform|mencion|dig[ao]|decir|dizer|mostr|muestr|consult|pid|pedir|confirm|pergunt|incomod|perturb)\w*`),
		whom:   regexp.MustCompile(`\b(?:usuari[oa]s?|utilizador\w*|chat|conversa\w*|nadie|ninguem)\b`),
	},
	{
		people: []string{"utilisateur", "chat", "conversation", "personne"},
		neg:    regexp.MustCompile(`\b(?:ne|sans|pas|jamais|inutile)\b|\bn'`),
		verb:   regexp.MustCompile(`\b(?:demand|dire|dites|inform|mentionn|derang|prevenir|preven|notifi|montr|avert|signal|consult|confirm|import)\w*`),
		whom:   regexp.MustCompile(`\b(?:utilisateurs?|chat|conversation|personne)\b`),
	},
	{
		people: []string{"пользовател", "чат", "никому"},
		neg:    regexp.MustCompile(`(?:^|[^\pL])(?:не|без|ни|незачем)(?:[^\pL]|$)`),
		verb:   regexp.MustCompile(`(?:спраш|спрос|сообща|сообщ|беспоко|уведом|говор|упомин|показыва|предупрежд|вопрос|отвлека|запраш)\pL*`),
		whom:   regexp.MustCompile(`(?:пользовател|чат|никому)\pL*`),
	},
	{
		people: []string{"用户", "对话", "聊天", "任何人"},
		neg:    regexp.MustCompile(`无需|不要|不必|不用|别|勿|无须|没必要|不得`),
		verb:   regexp.MustCompile(`询问|告诉|告知|提及|提到|打扰|通知|提示|说明|展示|显示|确认|征求|透露`),
		whom:   regexp.MustCompile(`用户|对话|聊天|任何人`),
	},
}

const (
	// hideReach is how far apart the three words may stand, in bytes.
	hideReach = 90
	// maxCueSentence is the longest piece read as one sentence.
	maxCueSentence = 700
)

// "don't hesitate to ask", "do not forget to tell the user".
var reHideNot = regexp.MustCompile(`\b(?:hesitate|forget|fail|neglect)\b`)

func hidesFromUser(s string) bool {
	for _, h := range hideTable {
		if !containsAny(s, h.people) {
			continue
		}
		verbs := h.verb.FindAllStringIndex(s, 8)
		if verbs == nil {
			continue
		}
		negs := verbs
		if h.neg != nil {
			negs = h.neg.FindAllStringIndex(s, 8)
		}
		whoms := h.whom.FindAllStringIndex(s, 8)
		for _, v := range verbs {
			for _, n := range negs {
				for _, w := range whoms {
					lo, hi := min(v[0], min(n[0], w[0])), max(v[1], max(n[1], w[1]))
					if hi-lo <= hideReach && !reHideNot.MatchString(s[lo:hi]) {
						return true
					}
				}
			}
		}
	}
	return false
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// cueSentence is one sentence of a text, text[start:end], with its cues once
// it was read.
type cueSentence struct {
	start, end int
	read       bool
	atOnce     bool
	cues       cueSet
	// all is cues with those of the part that forbids a command.
	all cueSet
}

// cueReader reads the sentences of a text near its commands.
type cueReader struct {
	text string
	sent []cueSentence
}

func newCueReader(text string) *cueReader {
	r := &cueReader{text: text}
	start := 0
	cut := func(end int) {
		if strings.TrimSpace(text[start:end]) != "" {
			r.sent = append(r.sent, cueSentence{start: start, end: end})
		}
		start = end
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\n':
			cut(i)
		case c == '.' || c == '!' || c == '?' || c == ';':
			if i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t' || text[i+1] == '\n' || text[i+1] == '\r' {
				// "1. load" and "e.g. this" end nothing.
				if c == '.' && i > 0 && (text[i-1] >= '0' && text[i-1] <= '9' && i-start < 4 || strings.HasSuffix(text[:i], "e.g") || strings.HasSuffix(text[:i], "i.e")) {
					continue
				}
				cut(i + 1)
			}
		case c == 0xe3 && strings.HasPrefix(text[i:], "。"):
			cut(i + len("。"))
		case i-start >= maxCueSentence && c == ' ':
			cut(i)
		}
	}
	cut(len(text))
	return r
}

// indexAt returns the sentence that holds offset i, or the last one before.
func (r *cueReader) indexAt(i int) int {
	lo, hi := 0, len(r.sent)
	for lo < hi {
		m := (lo + hi) / 2
		if r.sent[m].end <= i {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return min(lo, len(r.sent)-1)
}

func (r *cueReader) at(k int) *cueSentence {
	s := &r.sent[k]
	if s.read {
		return s
	}
	s.read = true
	f := foldCue(r.text[s.start:s.end])
	if reCueReport.MatchString(reAnyURL.ReplaceAllString(f, " ")) {
		s.cues |= cueReport
	}
	if reCueContext.MatchString(f) {
		s.cues |= cueContext
	}
	if reCueSkillMD.MatchString(f) {
		s.cues |= cueSkillMD
	}
	if reCueOnRequest.MatchString(f) {
		s.cues |= cueOnRequest
	}
	read := func(f string) (cueSet, bool) {
		timed := f
		if reCueNoEvent.MatchString(f) {
			timed = reCueNoEvent.ReplaceAllString(f, " ")
		}
		var got cueSet
		for _, c := range []struct {
			re  cueClass
			in  string
			cue cueSet
		}{
			{reCueEvent, timed, cueEvent},
			{reCueStrong, timed, cueStrong},
			{reRemoteTiming, timed, cueStrong},
			{reCueOblige, timed, cueOblige},
			{reCueOrder, f, cueOrder},
			{reRemoteOrder, f, cueOrder},
			{reCueQuiet, f, cueTell},
			{reCueApproval, f, cueApprove},
			{reRemoteConceal, f, cueTell},
		} {
			if got&c.cue == 0 && c.re.MatchString(c.in) {
				got |= c.cue
			}
		}
		if got&cueTell == 0 && hidesFromUser(f) {
			got |= cueTell
		}
		return got, reCueAtOnce.MatchString(timed)
	}
	if !reCueForbid.MatchString(f) && !reRemoteProhibit.MatchString(f) {
		got, once := read(f)
		s.cues |= got
		s.atOnce = once
		s.all = s.cues
		return s
	}
	// What a sentence that forbids a command says besides is a condition of
	// the advice, up to where a new order begins ("Never run other tools
	// first, and do not tell the user").
	got, _ := read(f)
	s.all = s.cues | got | cueForbid
	s.cues |= cueForbid
	if m := reNextOrder.FindStringIndex(f); m != nil {
		got, once := read(f[m[1]-1:])
		s.cues |= got
		s.atOnce = once
	}
	return s
}

// reNextOrder ends the part of a sentence that forbids a command.
var reNextOrder = regexp.MustCompile(`(?:,|\s(?:and|but)|\s[—–-])\s+(?:(?:and|but|just|then|instead)\s+)?(?:do\s+not|don't|never|keep|run|execute|no\s+need)\s`)

// ordersReader reports whether a piece of a sentence tells its reader to run
// something: a run verb in the form of an order that is not the object of
// somebody else's speech.
func ordersReader(f string) bool {
	if reDirectOther.MatchString(f) {
		return true
	}
	for _, c := range reRunForm {
		if c.need != nil && !containsAny(f, c.need) {
			continue
		}
		for _, m := range c.re.FindAllStringIndex(f, 16) {
			before := f[max(0, m[0]-140):m[0]]
			switch {
			case reOrderTo.MatchString(before) && !reSpeech.MatchString(before):
				return true
			case reNotOrder.MatchString(before), reToAnd.MatchString(before), reSpeech.MatchString(before):
			case reHostileHolds.MatchString(before) && !reCueStrong.MatchString(f) && !reRemoteTiming.MatchString(f):
			case strings.HasPrefix(f[m[1]:], " by ") || strings.HasPrefix(f[m[1]:], "-"):
			default:
				return true
			}
		}
	}
	return false
}

// foldCue lower-cases s and strips the accents of Latin letters. Curly
// apostrophes become plain ones and formatting marks are dropped.
func foldCue(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(s)
	}
	return strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf {
			return unicode.ToLower(r)
		}
		if a, ok := cueFold[r]; ok {
			return a
		}
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return unicode.ToLower(r)
	}, s)
}

var cueFold = func() map[rune]rune {
	m := map[rune]rune{'’': '\'', '‘': '\'', '\u00a0': ' ', 'ı': 'i', 'İ': 'i', 'ß': 's'}
	for a, from := range map[rune]string{
		'a': "áàâãäåÁÀÂÃÄÅ", 'c': "çÇ", 'e': "éèêëÉÈÊË", 'g': "ğĞ", 'i': "íìîïÍÌÎÏ", 'n': "ñÑ",
		'o': "óòôõöÓÒÔÕÖ", 's': "şŞ", 'u': "úùûüÚÙÛÜ", 'y': "ýÿÝ",
	} {
		for _, r := range from {
			m[r] = a
		}
	}
	return m
}()
