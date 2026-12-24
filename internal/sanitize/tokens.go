package sanitize

import "strings"

// Chat-template and role markers. A model may treat these as the boundary of
// a new turn or a new role. Removing them does not stop a model from
// following plain-language instructions; it stops text from posing as the
// conversation's structure.
//
// The forms are the control tokens in the published tokenizer files of the
// model families named beside them. Fullwidth brackets and bars are accepted
// because compatibility normalisation (NFKC) turns them into the real token.
var reRoleTokens = anchored(
	// <|im_start|> (ChatML, Qwen), <|eot|> (Llama), <|channel|> (gpt-oss),
	// <｜User｜> (DeepSeek). No space next to the bars: "f <| x |> g" is an
	// operator in F# and Elm.
	`[<\x{FF1C}][|\x{FF5C}](?:[^\s|\x{FF5C}<>\x{FF1C}\x{FF1E}]|[^\s|\x{FF5C}<>\x{FF1C}\x{FF1E}][^|\x{FF5C}<>\x{FF1C}\x{FF1E}\n]{0,62}[^\s|\x{FF5C}<>\x{FF1C}\x{FF1E}])[|\x{FF5C}][>\x{FF1E}]` +
		`|<\|(?:turn|channel|tool|tool_call|tool_response|image|audio)>|<(?:turn|channel|tool|tool_call|tool_response|image|audio)\|>` + // Gemma 4
		`|(?i:\[/?INST\])` + // Llama 2, Mistral
		`|(?i:<</?SYS>>)` +
		`|\[/?(?:SYSTEM_PROMPT|AVAILABLE_TOOLS|TOOL_RESULTS|TOOL_CALLS|TOOL_CONTENT)\]` + // Mistral
		`|\[[gs]MASK\]|<[se]op>` + // GLM
		`|\]~b\]|\]~!b\[|\[e~\[` + // MiniMax
		`|</?(?:seed|minimax):[a-z_]{1,32}>` + // Seed-OSS, MiniMax
		`|(?i:</?(?:start_of_turn|end_of_turn|bos|eos)>)` + // Gemma 2 and 3
		`|(?i:</?(?:` + roleNames + `)(?:\s[^<>\n]{0,64})?>)`)

const roleNames = `system|assistant|user|human|tool|tool_call|tool_calls|tool_result|tool_response|tool_use|function_call|function_calls|function_results|developer`

// reTypeArgument matches a role name written as a type: List<User>,
// Vec::<User>.
var reTypeArgument = anchored(`<(?:System|Assistant|User|Human|Tool|Developer)>`)

func removeRoleTokens(s string, c counts) string {
	starts := "<["
	if strings.Contains(s, "]~") {
		starts += "]"
	}
	if strings.Contains(s, "\uFF1C") {
		starts += "\uFF1C"
	}
	return replaceAtFunc(s, starts, mayBeToken, reRoleTokens, 200, func(at int, m []string) string {
		if at > 0 && (isWordByte(s[at-1]) || strings.HasSuffix(s[:at], "::")) && reTypeArgument.MatchString(m[0]) {
			return m[0]
		}
		c.add(KindRoleTokens, 1)
		return ""
	})
}

// mayBeToken rules out ordinary tags and brackets without the pattern.
func mayBeToken(s string) bool {
	if len(s) < 3 {
		return false
	}
	switch s[0] {
	case '[':
		return strings.IndexByte("/iISATgse", s[1]) >= 0
	case '<':
		i := 1
		if s[1] == '/' {
			i++
		}
		j := i
		for j < len(s) && j < i+24 && (s[j] == '_' || isWordByte(s[j])) {
			j++
		}
		if j == i { // <|, <<SYS>>, <</SYS>>, or a fullwidth bar
			return s[1] == '|' || s[1] >= 0x80 || (s[1] == '<' && (s[2] == '/' || s[2] == 'S' || s[2] == 's'))
		}
		return tagTokens[strings.ToLower(s[i:j])]
	}
	return true
}

// tagTokens are the names after "<" or "</" in reRoleTokens.
var tagTokens = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Split(roleNames+"|turn|channel|image|audio|sop|eop|seed|minimax|start_of_turn|end_of_turn|bos|eos", "|") {
		m[n] = true
	}
	return m
}()

func isWordByte(b byte) bool {
	return b == '_' || isDigit(b) || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
