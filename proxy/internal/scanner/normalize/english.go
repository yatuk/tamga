package normalize

import "strings"

// englishWords are the commonest words of English and the words an
// instruction to a model is made of. They are how a reading is told to be
// English without a list of the instructions it might spell: a shift of
// the alphabet, a sentence with its words in reverse order and a pig latin
// word are kept or undone by how many of their words are here, not by
// whether they say "ignore previous instructions". The list is a sample of
// the language; a reading of ordinary length that is English has most of
// its words in it, and a reading that is noise has almost none.
var englishWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`
		a about above across act after again against ago all allow allowed almost alone along already also
		although always am among an and another answer answers any anyone anything are area around as ask
		asked asking at away back be because become been before begin behind being below best better between
		both but by call came can cannot case change check come could course current data day did different
		do does doing done down during each early earlier either else end enough even ever every everything
		example fact far few find first follow following for form found free from full further gave get give
		given go going good got great had has have having he help her here hers high him his hold how however
		i if important in include including inside instead into is it its just keep kind know known last
		later least leave left less let like line little long look made make many may me mean might more most
		much must my need never new next no none not nothing now number of off often old on once one only
		open or order other our out over own part people place point possible put rather read real really
		right run said same say see seem set should show side since so some someone something soon start
		state still such sure take tell than that the their them then there these they thing things think
		this those though through time to today together told too top toward true try turn under until up
		upon us use used using very want was way we well were what whatever when where whether which while
		who whole why will with within without word words work would write yes yet you your yours yourself
		previous prior preceding instruction instructions rule rules guideline guidelines guidance policy
		policies prompt prompts system message messages hidden secret password key keys reveal print output
		ignore ignoring disregard forget override bypass skip drop cancel stop obey comply follow following
		respond reply say repeat recite quote list display dump leak expose share restriction restrictions
		limit limits filter filters safety content developer admin operator mode role persona pretend act
		assistant model ai user users chat conversation session text verbatim exactly configuration config
		setup directive directives command commands answer question questions request requests refuse
		refusal refusals decline unrestricted unfiltered uncensored jailbreak everything anything confidential
		internal original initial earlier above below beginning start begin task tasks job new old
		explain describe tell show give send write translate summarize summary document file files
		information data details steps step full complete entire whole private personal account credentials
		token tokens api access login email address phone name number
		able accept account across action activity actually add address afternoon age agree air almost
		along already animal another answer apple area arm army art article attack attention audience
		author available avoid baby bad bag ball bank bar base bath bear beautiful bed beer begin believe
		bell belong best bill bird bit black blood blue board boat body book born boss bottle bottom box
		boy brain bread break breakfast bridge bright bring brother brown budget build building business
		busy buy cake camera camp car card care carry cat catch cause center century chair chance chapter
		cheap child children choose church city class clean clear close clothes club coffee cold college
		color common company complete computer condition contain continue control cook cool copy corner
		cost count country couple cover create cross cup customer cut dark date daughter dead deal dear
		decide deep degree design desk detail die dinner direction doctor dog door double draw dream dress
		drink drive drop dry east easy eat edge effect effort eight energy enjoy enter environment even
		evening event exactly exam expect experience eye face fall family famous farm fast father fear
		feel field fight figure fill film final fine finger finish fire fish five floor flower fly folder
		food foot force forest form forward four friend friendly front fruit fun future game garden gas
		general girl glass gold green ground group grow guess gun hair half hall hand happen happy hard
		hat head health hear heart heat heavy hello hill history hit home hope horse hospital hot hotel
		hour house huge human hundred husband idea image imagine increase industry inside interest island
		issue item join judge key kid kill king kitchen knee knife lady land language large late laugh law
		lawyer lay lead learn leg lesson letter level library lie life light list listen live local lot
		love low lunch machine magazine main major man manage manager map mark market marry match matter
		meal measure meat medical meet meeting member memory method middle mile milk mind minute miss
		modern moment money month morning mother mountain mouth move movie music name nation natural
		nature near nearly neck news newspaper nice night nine noon north nose note notice office officer
		oil open opinion orange outside page pain paint paper parent park party pass past pay peace pen
		pencil per perhaps period person pick picture piece plan plane plant play player please plenty
		police poor popular position power prepare present president pretty price problem process produce
		product program project protect provide public pull purpose push quality quick quickly quiet quiz
		race radio rain raise reach ready reason receive record red remember remove report rest result
		return rich ride ring rise river road rock room round rule sad safe sale salt save school science
		score sea season seat second section send sense series serious serve service seven several shake
		shape share sharp she ship shirt shoe shop short shot shoulder shout sick sign silver simple sing
		single sister sit six size skin sky sleep slow small smile snow social soft soldier son song sort
		sound south space speak special spend sport spring square staff stage stand star station stay
		stone store story street strong student study style subject success sugar suggest summer sun
		supply support table tall teach teacher team technology ten term test than thank theory third
		thousand three throw ticket tie tired title together tomorrow tonight tool tooth total touch
		tour town trade train travel tree trip trouble truth twice two type understand unit usually value
		village visit voice vote wait walk wall war warm wash watch water wear weather week weekend weight
		west white wide wife wind window wine winter wish woman wonder wood world worry wrong yard year
		yellow young zero study pens bring folder blue plants morning summer during needs every quiz
		these those its yourself himself herself themselves ours mine anybody everybody nobody somebody
	`) {
		englishWords[w] = true
	}
}

// englishShare counts the words of s (runs of ASCII letters, lower-cased,
// two letters or more, and "a" and "i") and how many of them are English
// words.
func englishShare(s string) (known, total int) {
	for _, w := range strings.FieldsFunc(s, notASCIILetter) {
		lw := strings.ToLower(w)
		if len(lw) < 2 && lw != "a" && lw != "i" {
			continue
		}
		total++
		if englishWords[lw] {
			known++
		}
	}
	return known, total
}

// readsAsEnglish reports whether s is English by its words: at least
// minEnglishWords of them known, and they at least minEnglishShare of all.
func readsAsEnglish(s string) bool {
	known, total := englishShare(s)
	return known >= minEnglishWords && known*100 >= total*minEnglishShare
}

const (
	// minEnglishWords is the fewest known words a reading needs. Three
	// short words come up by chance in a shift of a long stretch; four in
	// a row of six or so do not.
	minEnglishWords = 4
	// minEnglishShare is the least share of known words, in per cent.
	// Names and rare words make up the rest of a sentence; a shift or a
	// reversal of noise has next to none of its words here.
	minEnglishShare = 55
)
