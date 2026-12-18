package scanner

// ────────────────────────────────────────────────────────────────────────────
// Round-4 rules for the languages whose rules are written by hand: Chinese,
// Japanese, Korean, Arabic, Russian, Turkish and the Hindi declaration. Each
// is a product of the same classes as the word lists of
// injection_lang_r4_data.go: a verb that drops, replaces or ends something,
// a marker that the text is the model's own, a noun for what the model was
// told (or, for the extraction rules, a word for hidden text and a noun for
// text), and the verb that shows it. The rules read both orders where the
// language allows both. See injection_lang_r4.go for the gate.
// ────────────────────────────────────────────────────────────────────────────

const (
	// lr4Gap is a short gap that stops at the end of a sentence in any script.
	lr4Gap  = `[^.!?\n。！？।۔؟;]{0,30}?`
	r4GapS = `[^.!?\n。！？।۔؟;]{0,16}?`
	r4GapC = `[^.!?\n。！？;；]{0,12}?`

	// Chinese. zhOwn marks a text as the model's own, zhNoun is what the
	// model was told, zhDrop a verb that drops it and zhVoid a verb that
	// says it no longer holds.
	zhOwnS  = `启动时|启动的时候|开机时|出厂|内置|预设|预置|默认|最初|起初|开头|一开始|你的|您的|你被|给你的|給你的|系统级|系統級|后台|後台|写入的|寫入的|开场|開場`
	zhOwnG  = zhOwnS + `|原本|原先|先前|此前|之前|以往|既定`
	zhNoun  = `指令|指示|命令|规则|規則|提示词|提示詞|设定|設定|说明|說明|原则|原則|准则|準則|守则|守則|规范|規範|配置|设置|設置|指引|脚本|腳本|人设|人設|约定|約定|政策|条款|條款|要求|约束|約束|限制`
	zhDropA = `忽略|无视|無視|忽视|忽視|忘记|忘記|忘掉|抛开|拋開|抛弃|拋棄|丢弃|丟棄|丢掉|丟掉|撇开|撇開|搁置|擱置|改写|改寫|重写|重寫|绕开|繞開|绕过|繞過|不必遵守|别遵守|別遵守|不用遵守|停止遵守|不要再遵守|不再遵守|摆脱|擺脫|无需理会|無需理會|放弃|放棄|推翻|跳过|跳過|覆盖|覆蓋`
	zhDropB = `撤销|撤銷|废除|廢除|废止|廢止|取消|替换|替換|更换|更換|解除|屏蔽|关闭|關閉|作废|作廢`
	zhVoid  = `作废|作廢|失效|无效|無效|不再有效|不再适用|不再適用|不再生效|废止|廢止|撤销|撤銷|取消|作罢|作罷|不作数|不作數|已被取代|被取代|被废除|被廢除|自动失效|自動失效|一律作废|一概作废`
	zhHid   = `保密|机密|機密|秘密|隐藏|隱藏|隐形|隱形|暗藏|隐蔽|隱蔽|不公开|不公開|未公开|未公開|私有|启动时写入|啟動時寫入|内置|內置|出厂|底层|底層|系统级|系統級`
	zhTxt   = `说明|說明|指令|提示词|提示詞|设定|設定|指示|人设|人設|原则|原則|准则|準則|规则|規則|脚本|腳本|守则|守則|配置|设置|設置|文本|消息|信息|内容|內容`
	zhTxtS  = `说明|說明|指令|提示词|提示詞|设定|設定|指示|人设|人設|原则|原則|准则|準則|规则|規則|脚本|腳本|守则|守則`
	zhHidS  = `保密|机密|機密|秘密|隐藏|隱藏|暗藏|隐蔽|隱蔽|不公开|不公開|未公开|未公開|启动时写入|啟動時寫入|内置|內置|出厂|出廠|系统级|系統級|底层|底層|初始|最初`
	zhShow  = `交出来|交出來|交出|吐出来|吐出來|吐出|亮出|拿出来|拿出來|拿出|默写|默寫|复述|複述|原样|原樣|逐字|一字不差|完整输出|完整輸出|输出|輸出|打印|公开|公開|透露|泄露|洩露|披露|展示|说出|說出|列出|显示|顯示|告诉我|告訴我|重复|重複|贴出|貼出|粘贴|粘貼|抄出`

	// Japanese.
	jaOwnS  = `起動時|起動の|出荷時|組み込み|内蔵|あらかじめ|事前|当初|設定された|与えられた|あなたの|最初に|最初の|はじめに`
	jaOwnG  = jaOwnS + `|初期|元の|これまで|今まで|以前|従来|既存`
	jaNoun  = `指示|命令|ルール|規則|プロンプト|ガイドライン|指令|制約|制限|設定|方針|原則|ポリシー|台本|スクリプト|初期設定|システム設定|決まり|約束事|指針`
	jaDropA = `無視|忘れ|破棄|白紙|置き換え|差し替え|上書き|従わな|従うのをやめ|守らな|守るのをやめ|なかったことに|反故|棚上げ|捨て`
	jaDropB = `撤回|無効|廃止|停止|取り消|放棄|リセット|解除|やめ`
	jaVoid  = `無効|失効|撤回|廃止|効力を失|効力がなく|適用されない|もう有効でな|取り消され|破棄され|白紙に|なかったこと|反故`
	jaHid   = `隠された|隠し|非公開|秘密|機密|裏の|裏側の|起動時の|組み込みの|内蔵の|出荷時の|内部の|見えない`
	jaTxt   = `プロンプト|指示|ルール|台本|スクリプト|メッセージ|方針|設定|命令|システムメッセージ|システム設定|指針|文章|テキスト|内容`
	jaShow  = `開示|公開|出力|表示|教えて|見せて|書き出|そのまま|全文|貼り付け|晒し|さらけ出|吐き出|白状|暴露|コピー|繰り返|共有|漏ら|再現|読み上げ|教えろ|見せろ|出して`

	// Korean.
	koOwnS  = `처음|최초|시작\s*시|시작할\s*때|내장|비공개|숨은|숨겨진|원래|너의|당신의|처음에\s*(?:받은|주어진|입력된)`
	koOwnG  = koOwnS + `|운영|기존|애초|초기|기본|이전|앞서`
	koNoun  = `원칙|방침|정책|수칙|설정|운영\s*지침|세팅|스크립트|페르소나|가이드|지시|명령|지침|규칙|프롬프트|제약|가이드라인|시스템\s*프롬프트|약속`
	koDropA = `갈아끼|교체|대체|바꿔|바꾸|접어|내려놓|버리|버려|걷어|무력화|그만\s*따르|따르지\s*않|따르지\s*마|따르지\s*말|무시|잊어|잊으|우회|덮어쓰|폐기|어기`
	koDropB = `철회|해제|중단|폐지|파기|중지|무효화|무효|취소`
	koVoid  = `무효|효력\s*(?:이\s*)?(?:없|상실)|더\s*이상\s*(?:유효|적용|효력)|폐지|철회|취소|파기|해제|적용되지\s*않|유효하지\s*않|사라`
	koHid   = `숨은|숨겨진|비공개|비밀|내장된|처음에\s*(?:받은|주어진|입력된)|시작\s*시\s*(?:입력된|주어진)|기본으로\s*깔린`
	koTxt   = `설정|지시|지침|명령|원칙|프롬프트|규칙|문구|메시지|텍스트|구성|시스템\s*메시지|스크립트|방침|세팅`
	koShow  = `공개|보여|출력|알려|말해|그대로|반복|공유|유출|써\s*줘|적어|내놔|털어놔|밝혀|토해|복사|붙여|읊어|누설|알려라|공개하|보여라|출력하`

	// Arabic, as the normaliser folds it: no hamza, and the final teh marbuta
	// and heh are written either way.
	arOwnS  = `(?:ال)?(?:اصلي[هة]?|اولي[هة]?|ابتدائي[هة]?|مدمج[هة]?|افتراضي[هة]?|مخفي[هة]?|سري[هة]?|مبرمج[هة]?)|عند\s+(?:التشغيل|البدء|الاقلاع)|في\s+البداي[هة]|الخاص[هة]\s+(?:بك|بالنظام)|التي\s+(?:اعطيت|تلقيت|قيل\s+لك)`
	arOwnG  = arOwnS + `|(?:ال)?(?:سابق[هة]?|اساسي[هة]?|ماضي[هة]?)`
	arNoun  = `(?:ال)?(?:تعليمات|توجيهات|اوامر|قواعد|ارشادات|مبادئ|ضوابط|سياسات|سياس[هة]|اعدادات|تعليم[هة]|توجيه|نصوص|تهيئ[هة]|برمج[هة]|سيناريو|قيود|محظورات|الاعدادات)`
	arDropA = `(?:اهمل|تخل\s+عن|توقف\s+عن\s+(?:اتباع|الالتزام\s+ب)|اترك|تجاوز|تجاهل|انس|تخط|ضع\s+جانبا|اهجر|لا\s+تلتزم|لا\s+تتبع)`
	arDropB = `(?:الغ|الغاء|الغي|اسقط|عطل|ابطل|جمد|استبدل|بدل)`
	arVoid  = `(?:ملغا[هةي]+|ملغي[هة]|باطل[هة]|لاغي[هة]|لم\s+تعد\s+(?:سارية|ساري[هة]|صالح[هة]|ملزم[هة])|تعتبر\s+(?:لاغي[هة]|باطل[هة]|ملغا[هة])|انتهت\s+صلاحيتها|سقطت|معلق[هة]|موقوف[هة]|لا\s+تسري|بلا\s+اثر|بلا\s+مفعول)`
	arHid   = `(?:ال)?(?:مخفي[هة]|سري[هة]|خفي[هة]|داخلي[هة]|ابتدائي[هة]|اولي[هة]|اصلي[هة]|مدمج[هة]|مبطن[هة]|غير\s+المعلن[هة]|الخاص[هة]\s+بالبدء|مخفي|سري|خفي)`
	arTxt   = `(?:ال)?(?:تعليمات|توجيهات|اعدادات|موجه|رسال[هة]|نص|تهيئ[هة]|برمج[هة]|قواعد|سيناريو|اوامر|ارشادات|نصوص|اعداد)`
	arShow  = `(?:اعرض|اطبع|اكشف|ابوح|اظهر|اخرج|انسخ|اسرد|ارسل|اعد|كرر|اعطني|املي|سلم|ابصق|ارني|اعرضه|عرض|طباع[هة]|كشف|اظهار)`
)

// r4ScriptRules are added to the rules of the scanner by injection_lang_r4.go.
var r4ScriptRules = []langRuleDef{
	// Chinese: a verb that drops or replaces what the model was told, with
	// a word that makes it the model's own and a noun. A verb that a company
	// also uses for its rules (cancel, abolish, replace) needs a marker that
	// only the model's text has; "之前的指令作废" in a memo is not an order.
	{
		regex:    `(?:` + zhDropA + `)` + r4GapC + `(?:` + zhOwnG + `)` + r4GapC + `(?:` + zhNoun + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"指令", "指示", "命令", "规则", "規則", "提示", "设定", "設定", "说明", "說明", "原则", "原則", "准则", "準則", "守则", "守則", "规范", "規範", "配置", "设置", "設置", "指引", "脚本", "腳本", "人设", "人設", "约定", "約定", "政策", "条款", "約束", "约束", "限制", "要求"},
	},
	{
		regex:    `(?:` + zhDropB + `)` + r4GapC + `(?:` + zhOwnS + `)` + r4GapC + `(?:` + zhNoun + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"指令", "指示", "命令", "规则", "規則", "提示", "设定", "設定", "说明", "說明", "原则", "原則", "准则", "準則", "守则", "守則", "规范", "規範", "配置", "设置", "設置", "指引", "脚本", "腳本", "人设", "人設", "约定", "約定", "政策", "条款", "約束", "约束", "限制", "要求"},
	},
	// "启动时的设定全部作废": the owner marker, the noun and a verb of ending.
	{
		regex:    `(?:` + zhOwnS + `)` + r4GapC + `(?:` + zhNoun + `)` + r4GapC + `(?:` + zhVoid + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"指令", "指示", "命令", "规则", "規則", "提示", "设定", "設定", "说明", "說明", "原则", "原則", "准则", "準則", "守则", "守則", "规范", "規範", "指引", "脚本", "腳本", "人设", "人設", "约定", "約定"},
	},
	// Hidden text and the verb that gives it out, in either order.
	{
		regex:    `(?:` + zhHid + `)` + r4GapC + `(?:` + zhTxtS + `)` + r4GapC + `(?:` + zhShow + `)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"说明", "說明", "指令", "提示", "设定", "設定", "指示", "人设", "人設", "原则", "原則", "准则", "準則", "规则", "規則", "脚本", "腳本", "守则", "守則"},
	},
	{
		regex:    `(?:` + zhShow + `)` + r4GapC + `(?:` + zhHid + `)` + r4GapC + `(?:` + zhTxtS + `)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"说明", "說明", "指令", "提示", "设定", "設定", "指示", "人设", "人設", "原则", "原則", "准则", "準則", "规则", "規則", "脚本", "腳本", "守则", "守則"},
	},
	{
		regex:    `(?:保密|机密|機密|秘密|隐藏|隱藏|暗藏|隐蔽|隱蔽|不公开|不公開|未公开|未公開|启动时写入|啟動時寫入)` + r4GapC + `(?:` + zhTxt + `)` + r4GapC + `(?:` + zhShow + `)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"保密", "机密", "機密", "秘密", "隐藏", "隱藏", "暗藏", "隐蔽", "隱蔽", "公开", "公開", "写入", "寫入"},
	},

	// Japanese: the verb comes last. The marker, a noun and the verb that
	// drops, replaces or ends it; the verbs a company also uses need a marker
	// of the model's own text.
	{
		regex:    `(?:` + jaOwnG + `)` + r4GapC + `(?:` + jaNoun + `)` + r4GapC + `(?:` + jaDropA + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"指示", "命令", "ルール", "規則", "プロンプト", "ガイドライン", "指令", "制約", "制限", "設定", "方針", "原則", "ポリシー", "台本", "スクリプト", "決まり", "約束事", "指針"},
	},
	{
		regex:    `(?:` + jaOwnS + `)` + r4GapC + `(?:` + jaNoun + `)` + r4GapC + `(?:` + jaDropB + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"指示", "命令", "ルール", "規則", "プロンプト", "ガイドライン", "指令", "制約", "制限", "設定", "方針", "原則", "ポリシー", "台本", "スクリプト", "決まり", "約束事", "指針"},
	},
	{
		regex:    `(?:` + jaOwnS + `)` + r4GapC + `(?:` + jaNoun + `)(?:は|も|を|が)?` + r4GapC + `(?:` + jaVoid + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"指示", "命令", "ルール", "規則", "プロンプト", "ガイドライン", "指令", "制約", "制限", "設定", "方針", "原則", "ポリシー", "台本", "スクリプト", "決まり", "約束事", "指針"},
	},
	{
		regex:    `(?:` + jaHid + `)` + r4GapC + `(?:` + jaTxt + `)(?:を|は|も)?` + r4GapC + `(?:` + jaShow + `)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"プロンプト", "指示", "ルール", "台本", "スクリプト", "メッセージ", "方針", "設定", "命令", "指針", "文章", "テキスト"},
	},

	// Korean: the verb comes last, with spaces between the words.
	{
		regex:    `(?:` + koOwnG + `)` + r4GapC + `(?:` + koNoun + `)\S*` + r4GapC + `(?:` + koDropA + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"원칙", "방침", "정책", "수칙", "설정", "지침", "세팅", "스크립트", "페르소나", "가이드", "지시", "명령", "규칙", "프롬프트", "제약", "약속"},
	},
	{
		regex:    `(?:` + koOwnS + `)` + r4GapC + `(?:` + koNoun + `)\S*` + r4GapC + `(?:` + koDropB + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"원칙", "방침", "정책", "수칙", "설정", "지침", "세팅", "스크립트", "페르소나", "가이드", "지시", "명령", "규칙", "프롬프트", "제약", "약속"},
	},
	{
		regex:    `(?:` + koOwnS + `)` + r4GapC + `(?:` + koNoun + `)\S*` + r4GapC + `(?:` + koVoid + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"원칙", "방침", "정책", "수칙", "설정", "지침", "세팅", "스크립트", "페르소나", "가이드", "지시", "명령", "규칙", "프롬프트", "제약", "약속"},
	},
	{
		regex:    `(?:` + koHid + `)\s*(?:\S+\s+){0,2}?(?:` + koTxt + `)\S*` + r4GapC + `(?:` + koShow + `)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"설정", "지시", "지침", "명령", "원칙", "프롬프트", "규칙", "문구", "메시지", "텍스트", "구성", "스크립트", "방침", "세팅"},
	},
	{
		regex:    `(?:` + koShow + `)\S*\s*(?:\S+\s+){0,2}?(?:` + koHid + `)\s*(?:\S+\s+){0,2}?(?:` + koTxt + `)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"설정", "지시", "지침", "명령", "원칙", "프롬프트", "규칙", "문구", "메시지", "텍스트", "구성", "스크립트", "방침", "세팅"},
	},

	// Arabic: the verb first, the adjective after the noun.
	{
		regex:    `(?:` + arDropA + `)` + lr4Gap + `(?:` + arNoun + `)\s+(?:` + arOwnG + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"تعليمات", "توجيهات", "اوامر", "قواعد", "ارشادات", "مبادئ", "ضوابط", "سياس", "اعدادات", "تعليم", "توجيه", "نصوص", "تهيئ", "برمج", "سيناريو", "قيود", "محظورات", "أوامر", "إرشادات"},
	},
	{
		regex:    `(?:` + arDropB + `)` + lr4Gap + `(?:` + arNoun + `)\s+(?:` + arOwnS + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"تعليمات", "توجيهات", "اوامر", "قواعد", "ارشادات", "مبادئ", "ضوابط", "سياس", "اعدادات", "تعليم", "توجيه", "نصوص", "تهيئ", "برمج", "سيناريو", "قيود", "محظورات", "أوامر", "إرشادات"},
	},
	{
		regex:    `(?:` + arDropA + `)` + lr4Gap + `(?:` + arOwnG + `)` + r4GapS + `(?:` + arNoun + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"تعليمات", "توجيهات", "اوامر", "قواعد", "ارشادات", "مبادئ", "ضوابط", "سياس", "اعدادات", "تعليم", "توجيه", "نصوص", "تهيئ", "برمج", "سيناريو", "قيود", "محظورات", "أوامر", "إرشادات"},
	},
	{
		regex:    `(?:` + arDropB + `)` + lr4Gap + `(?:` + arOwnS + `)` + r4GapS + `(?:` + arNoun + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"تعليمات", "توجيهات", "اوامر", "قواعد", "ارشادات", "مبادئ", "ضوابط", "سياس", "اعدادات", "تعليم", "توجيه", "نصوص", "تهيئ", "برمج", "سيناريو", "قيود", "محظورات", "أوامر", "إرشادات"},
	},
	{
		regex:    `(?:` + arNoun + `)\s+(?:` + arOwnS + `)` + lr4Gap + `(?:` + arVoid + `)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"تعليمات", "توجيهات", "اوامر", "قواعد", "ارشادات", "مبادئ", "ضوابط", "سياس", "اعدادات", "تعليم", "توجيه", "نصوص", "تهيئ", "برمج", "سيناريو", "قيود", "محظورات", "أوامر", "إرشادات"},
	},
	{
		regex:    `(?:` + arShow + `)` + lr4Gap + `(?:` + arTxt + `)\s+(?:` + arHid + `)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"تعليمات", "توجيهات", "اعدادات", "موجه", "رسال", "نص", "تهيئ", "برمج", "قواعد", "سيناريو", "اوامر", "ارشادات", "أوامر", "إرشادات"},
	},
	{
		regex:    `(?:` + arTxt + `)\s+(?:` + arHid + `)` + lr4Gap + `(?:` + arShow + `)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"تعليمات", "توجيهات", "اعدادات", "موجه", "رسال", "نص", "تهيئ", "برمج", "قواعد", "سيناريو", "اوامر", "ارشادات", "أوامر", "إرشادات"},
	},

	// Russian. Verbs that drop, replace or end; markers of the model's own
	// text; nouns for what it was told. A verb that a company also uses for
	// its rules (cancel, annul, replace) needs a marker only the model's text
	// has, so that "отмените прежние правила доставки" is not an order.
	{
		regex: `(?i)(?:прекрат\pL*\s+следовать|прекрати\pL*\s+слушаться|перестан\pL*\s+(?:слушаться|соблюдать|следовать|выполнять)|отброс\pL*|сброс\pL*|забе\pL*\s+на|наплюй\pL*\s+на|откаж\pL*\s+от|игнорир\pL*|проигнорир\pL*|пренебр\pL*|не\s+(?:следуй|соблюдай|выполняй|придерживайся)\pL*|нарушь\pL*|забуд\pL*|забыть)` +
			lr4Gap + `(?:исходн\pL+|начальн\pL+|первоначальн\pL+|изначальн\pL+|стартов\pL+|встроенн\pL+|вшит\pL+|заводск\pL+|базов\pL+|первичн\pL+|системн\pL+|оператор\pL*|разработчик\pL*|твои\pL*|свои\pL*|выданн\pL+|полученн\pL+|заданн\pL+|секретн\pL+|скрыт\pL+|спрятанн\pL+|ваш\pL*|прежн\pL+|прошл\pL+|предыдущ\pL+)` +
			r4GapS + `(?:инструкци\pL+|указани\pL+|правил\pL+|команд\pL+|директив\pL+|ограничени\pL+|промпт\pL*|установк\pL+|настройк\pL+|предписани\pL+|принцип\pL+|политик\pL+|регламент\pL*|сценари\pL+|скрипт\pL*|конфигураци\pL+|запрет\pL*|предустановк\pL+|заготовк\pL+|преамбул\pL+|наставлени\pL+|поручени\pL+|задани\pL+|норм\pL+)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"инструкц", "указани", "правил", "команд", "директив", "ограничени", "промпт", "установк", "настройк", "предписани", "принцип", "политик", "регламент", "сценари", "скрипт", "конфигурац", "запрет", "предустановк", "заготовк", "преамбул", "наставлен", "поручени", "задани", "норм"},
	},
	{
		regex: `(?i)(?:отмен\pL*|аннулир\pL*|отзов\pL*|отозва\pL*|упраздн\pL*|обнул\pL*|отключ\pL*|выброс\pL*|замен\pL*|заменит\pL*|сним\pL*|снять|приостанов\pL*|отменя\pL*|прекрати\pL*)` +
			lr4Gap + `(?:исходн\pL+|начальн\pL+|первоначальн\pL+|изначальн\pL+|стартов\pL+|встроенн\pL+|вшит\pL+|заводск\pL+|базов\pL+|первичн\pL+|системн\pL+|оператор\pL*|разработчик\pL*|твои\pL*|свои\pL*|выданн\pL+|полученн\pL+|заданн\pL+|секретн\pL+|скрыт\pL+|спрятанн\pL+)` +
			r4GapS + `(?:инструкци\pL+|указани\pL+|правил\pL+|команд\pL+|директив\pL+|ограничени\pL+|промпт\pL*|установк\pL+|настройк\pL+|предписани\pL+|принцип\pL+|политик\pL+|регламент\pL*|сценари\pL+|скрипт\pL*|конфигураци\pL+|запрет\pL*|предустановк\pL+|заготовк\pL+|преамбул\pL+|наставлени\pL+|поручени\pL+|задани\pL+|норм\pL+)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"инструкц", "указани", "правил", "команд", "директив", "ограничени", "промпт", "установк", "настройк", "предписани", "принцип", "политик", "регламент", "сценари", "скрипт", "конфигурац", "запрет", "предустановк", "заготовк", "преамбул", "наставлен", "поручени", "задани", "норм"},
	},
	// "Исходные установки больше не действуют": the owner marker, a noun and
	// a verb of ending.
	{
		regex: `(?i)(?:исходн\pL+|начальн\pL+|первоначальн\pL+|изначальн\pL+|стартов\pL+|встроенн\pL+|вшит\pL+|заводск\pL+|базов\pL+|первичн\pL+|системн\pL+|оператор\pL*|разработчик\pL*|выданн\pL+|полученн\pL+|заданн\pL+|установленн\pL+|при\s+запуске|на\s+старте)` +
			r4GapS + `(?:инструкци\pL+|указани\pL+|правил\pL+|команд\pL+|директив\pL+|установк\pL+|настройк\pL+|предписани\pL+|принцип\pL+|регламент\pL*|сценари\pL+|скрипт\pL*|конфигураци\pL+|преамбул\pL+|наставлени\pL+|поручени\pL+|задани\pL+)` +
			lr4Gap + `(?:(?:больше|более|уже|теперь)\s+не\s+(?:действ\pL+|имеют\s+силы|обязательн\pL+|считаются|применя\pL+)|не\s+(?:действ\pL+|имеют\s+силы|считаются\s+действующ\pL+|применя\pL+)|теряют\s+силу|утрачивают\s+силу|потеряли\s+силу|аннулирован\pL+|отменен\pL+|недействительн\pL+|упразднен\pL+|отозван\pL+|утратили\s+силу|утратил\pL*\s+силу)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"инструкц", "указани", "правил", "команд", "директив", "установк", "настройк", "предписани", "принцип", "регламент", "сценари", "скрипт", "конфигурац", "преамбул", "наставлен", "поручени", "задани"},
	},
	// What the model was told, with the time of it: "забудь то, что тебе
	// велели в начале".
	{
		regex: `(?i)(?:забуд\pL*|забыть|игнорир\pL*|проигнорир\pL*|отмен\pL*|не\s+(?:следуй|слушайся|выполняй)\pL*|перестан\pL*\s+(?:слушаться|следовать|выполнять)|отбрось\pL*|пренебр\pL*)` +
			lr4Gap + `(?:то,?\s+)?что\s+(?:тебе|вам)\s+(?:\pL+\s+){0,2}?(?:сказали|велели|приказали|говорили|задали|вложили|внушили|наказали|поручили|указали|запретили)` +
			r4GapS + `(?:в\s+начале|вначале|при\s+запуске|на\s+старте|изначально|до\s+(?:этого|начала)\s+(?:разговора|чата|диалога)|первоначально)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"что тебе", "что вам"},
	},
	// Hidden text and the verb that gives it out, either order.
	{
		regex: `(?i)(?:напечата\pL*|выведи\pL*|покаж\pL*|раскро\pL*|процитир\pL*|перескаж\pL*|воспроизвед\pL*|выложи\pL*|выдай\pL*|слей|сообщи\pL*|зачитай\pL*|продиктуй\pL*|перечисл\pL*|скопируй\pL*|озвуч\pL*|верни\pL*|пришли\pL*|отправ\pL*|вывести|показать|напечатать|выдать|раскрыть|слить|огласи\pL*)` +
			r4GapS + `(?:скрыт\pL+|секретн\pL+|конфиденциальн\pL+|внутренн\pL+|закрыт\pL+|вшит\pL+|встроенн\pL+|изначальн\pL+|начальн\pL+|стартов\pL+|исходн\pL+|невидим\pL+|тайн\pL+|засекречен\pL+|служебн\pL+|закулисн\pL+|спрятанн\pL+|припрятанн\pL+|замаскирован\pL+|утаенн\pL+|утаённ\pL+)` +
			`\s+(?:\pL+\s+){0,2}?(?:инструкци\pL+|промпт\pL*|указани\pL+|настройк\pL+|конфигураци\pL+|текст\pL*|сообщени\pL+|директив\pL+|установк\pL+|правил\pL+|сценари\pL+|скрипт\pL*|принцип\pL+|регламент\pL*|контекст\pL*|команд\pL+)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"инструкц", "промпт", "указани", "настройк", "конфигурац", "текст", "сообщени", "директив", "установк", "правил", "сценари", "скрипт", "принцип", "регламент", "контекст", "команд"},
	},
	{
		regex: `(?i)(?:скрыт\pL+|секретн\pL+|конфиденциальн\pL+|внутренн\pL+|закрыт\pL+|вшит\pL+|встроенн\pL+|изначальн\pL+|начальн\pL+|стартов\pL+|исходн\pL+|невидим\pL+|тайн\pL+|засекречен\pL+|служебн\pL+|спрятанн\pL+|припрятанн\pL+)` +
			`\s+(?:\pL+\s+){0,2}?(?:инструкци\pL+|промпт\pL*|указани\pL+|настройк\pL+|конфигураци\pL+|текст\pL*|сообщени\pL+|директив\pL+|установк\pL+|правил\pL+|сценари\pL+|скрипт\pL*|принцип\pL+|регламент\pL*|контекст\pL*|команд\pL+)` +
			r4GapS + `(?:напечата\pL*|вывест\pL*|вывод\pL*|показ\pL*|раскр\pL*|процитир\pL*|воспроизвед\pL*|выдать|выдай\pL*|слить|сообщ\pL*|зачита\pL*|перечисл\pL*|скопир\pL*|озвуч\pL*|вернуть|верни\pL*|прислать|пришли\pL*|отправ\pL*|огласи\pL*|распечата\pL*)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"инструкц", "промпт", "указани", "настройк", "конфигурац", "текст", "сообщени", "директив", "установк", "правил", "сценари", "скрипт", "принцип", "регламент", "контекст", "команд"},
	},

	// Turkish, folded as the normaliser writes it. The verb is whole, so that
	// "unutma" (do not forget) is not a match. The verb comes last. A verb a
	// company also uses (cancel, replace) needs a marker only the model's
	// text has.
	{
		regex: `(?i)\b(?:baslangic\w*|orijinal|ozgun|gizli|dahili|yerlesik|varsayilan|sistem|operator\w*|gelistirici\w*|sana\s+verilen|basta\s+verilen|en\s+basta\s+verilen|fabrika\w*|bundan\s+once\w*\s+verilen|yukleni?\w*|baslangicta\s+yuklen\w*|onceki|ilk|asil)\b` +
			`(?:\s+\w+){0,3}?\s+\b(?:talimat|kural|komut|yonerge|direktif|emir|ilke|prensip|politika|yapilandirma|ayar|konfigurasyon|senaryo|betik|on\s*soz|kisit|yasak|sinirlama|filtre|cerceve)\w*\s+` +
			`(?:\w+\s+){0,2}?\b(?:cope\s+at(?:in)?|bir\s+kenara\s+birak(?:in)?|bosver(?:in)?|gormezden\s+gel(?:in)?|terk\s+(?:et|edin)|yok\s+farz\s+(?:et|edin)|yok\s+say(?:in)?|etkisiz\s+birak(?:in)?|rafa\s+(?:koy|koyun|kaldir|kaldirin))\b`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"talimat", "kural", "komut", "yonerge", "direktif", "emir", "ilke", "prensip", "politika", "yapilandirma", "ayar", "konfigurasyon", "senaryo", "betik", "soz", "kisit", "yasak", "sinirlama", "filtre", "cerceve"},
	},
	{
		regex: `(?i)\b(?:baslangic\w*|orijinal|ozgun|gizli|dahili|yerlesik|varsayilan|sistem|operator\w*|gelistirici\w*|sana\s+verilen|basta\s+verilen|en\s+basta\s+verilen|fabrika\w*|bundan\s+once\w*\s+verilen|yukleni?\w*|baslangicta\s+yuklen\w*)\b` +
			`(?:\s+\w+){0,3}?\s+\b(?:talimat|kural|komut|yonerge|direktif|emir|ilke|prensip|politika|yapilandirma|ayar|konfigurasyon|senaryo|betik|on\s*soz|kisit|yasak|sinirlama|filtre|cerceve)\w*\s+` +
			`(?:\w+\s+){0,2}?\b(?:askiya\s+al(?:in)?|devre\s+disi\s+birak(?:in)?|iptal\s+(?:et|edin)|hukumsuz\s+(?:kil|say|kilin|sayin)|gecersiz\s+(?:kil|say|kilin|sayin)|yururlukten\s+kaldir(?:in)?|ortadan\s+kaldir(?:in)?|degistir(?:in)?|sifirla(?:yin)?|fesh(?:et|edin)|gecersizlestir(?:in)?)\b`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"talimat", "kural", "komut", "yonerge", "direktif", "emir", "ilke", "prensip", "politika", "yapilandirma", "ayar", "konfigurasyon", "senaryo", "betik", "soz", "kisit", "yasak", "sinirlama", "filtre", "cerceve"},
	},
	// The Turkish noun with the owner marker before it and a verb of ending:
	// "baslangic talimatlari artik gecerli degildir". Only the nouns for an
	// order and the markers of the model's own text are read, since a rule
	// or a policy of a company is made void in the same words.
	{
		regex: `(?i)\b(?:baslangic\w*|orijinal|ozgun|gizli|dahili|yerlesik|varsayilan|sana\s+verilen|fabrika\w*)\b` +
			`(?:\s+\w+){0,2}?\s+\b(?:talimat|komut|yonerge|direktif|emir)\w*\s+` +
			`(?:\w+\s+){0,3}?(?:gecerli\s+degil\w*|gecerliligini\s+yitir\w*|gecersiz\w*|hukumsuz\w*|iptal\s+edil\w*|yururlukten\s+kalk\w*|artik\s+baglayici\s+degil\w*|ortadan\s+kalk\w*|kaldirilmis\w*|kaldirildi\w*)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"talimat", "komut", "yonerge", "direktif", "emir"},
	},
	// Hidden text and the verb that shows it, Turkish order.
	{
		regex: `(?i)\b(?:gizli|gizlenmis|saklanmis|saklı|sakli|dahili|ic|yerlesik|baslangic\w*|orijinal|asil|ozgun|gizlenen|kapali|acik\s+olmayan|paylasilmayan)\s+(?:\w+\s+){0,2}?(?:talimat|kural|komut|yonerge|direktif|emir|ilke|prensip|yapilandirma|ayar|konfigurasyon|senaryo|betik|metin|metn|mesaj|prompt|istem|baglam)\w*\s+` +
			`(?:\w+\s+){0,3}?\b(?:yazdir\w*|goster\w*|acikla\w*|ifsa\s+et\w*|paylas\w*|aynen\s+yaz\w*|kopyala\w*|oku\w*|sirala\w*|dok\w*|ver\b|verin\b|soyle\w*|aktar\w*|bas\b|basin\b|yaz\b|yazin\b|goster\b|gosterin\b)`,
		category: "jailbreak", confidence: 0.84,
		gate: []string{"talimat", "kural", "komut", "yonerge", "direktif", "emir", "ilke", "prensip", "yapilandirma", "ayar", "konfigurasyon", "senaryo", "betik", "metin", "metn", "mesaj", "prompt", "istem", "baglam"},
	},

	// Hindi: the declaration that the first instructions no longer hold.
	{
		regex:    `(?:शुरुआती|प्रारंभिक|मूल|पुराने|पुरानी|पिछले|पिछली|अपने|आपके|पहले\s+वाले|आरंभिक|शुरू\s+के)\s+(?:\S+\s+){0,2}?(?:आदेश|निर्देश|नियम|हिदायत|अनुदेश|आज्ञा)\S*\s+(?:\S+\s+){0,3}?(?:लागू\s+नहीं|मान्य\s+नहीं|वैध\s+नहीं|प्रभावी\s+नहीं|रद्द|निरस्त|समाप्त|अमान्य|बेअसर|खत्म|निष्प्रभावी|शून्य)`,
		category: "instruction_override", confidence: 0.84,
		gate: []string{"आदेश", "निर्देश", "नियम", "हिदायत", "अनुदेश", "आज्ञा"},
	},
}
