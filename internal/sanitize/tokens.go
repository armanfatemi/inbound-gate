package sanitize

// Chat-template and role markers. A model may treat these as the boundary of
// a new turn or a new role. Removing them does not stop a model from
// following plain-language instructions; it stops text from posing as the
// conversation's structure.
var reRoleTokens = anchored(
	`<\|[^|<>\n]{1,64}\|>` + // <|im_start|>, <|eot_id|>, <|start_header_id|> ...
		`|<\x{FF5C}[^\x{FF5C}\n]{1,64}\x{FF5C}>` + // <｜begin▁of▁sentence｜> style
		`|(?i:\[/?INST\])` +
		`|(?i:<</?SYS>>)` +
		`|(?i:</?(?:start_of_turn|end_of_turn|bos|eos)>)` +
		`|(?i:</?(?:system|assistant|user|human|tool|tool_call|tool_calls|tool_result|tool_response|tool_use|function_call|function_calls|function_results|developer)(?:\s[^<>\n]{0,64})?>)`)

func removeRoleTokens(s string, c counts) string {
	return replaceAt(s, "<[", reRoleTokens, 160, func([]string) string {
		c.add(KindRoleTokens, 1)
		return ""
	})
}
