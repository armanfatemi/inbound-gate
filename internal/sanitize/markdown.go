package sanitize

import (
	"regexp"
	"strings"
)

var (
	// A link reference definition: [label]: destination "optional title"
	reRefDef = regexp.MustCompile(`(?m)^ {0,3}\[((?:[^\]\\\n]|\\.)+)\]:[ \t]*(<[^>\n]*>|\S+)(?:[ \t]+("[^"\n]*"|'[^'\n]*'|\([^)\n]*\)))?[ \t]*(?:\n|$)`)
	// An inline link or image: [text](dest "title") or ![alt](src "title")
	reInline = anchored(`(!?)\[([^\[\]\n]*)\]\([ \t]*(<[^<>\n]*>|[^\s()]*(?:\([^\s()]*\)[^\s()]*)*)(?:[ \t]+("[^"\n]*"|'[^'\n]*'|\([^()\n]*\)))?[ \t]*\)`)
	// A reference-style use: [text][label], [label][] or [label]
	reRefUse  = regexp.MustCompile(`\[([^\[\]\n]*)\]\[([^\[\]\n]*)\]|\[([^\[\]\n]+)\]`)
	reBareURL = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s<>()\[\]"'` + "`" + `]+`)
	reHTMLImg = regexp.MustCompile(`(?i)<img\b[^>]*>`)
	reHTMLA   = regexp.MustCompile(`(?i)</?a\b[^>]*>`)
	reSpaces  = regexp.MustCompile(`\s+`)
)

func normLabel(l string) string {
	return strings.ToLower(reSpaces.ReplaceAllString(strings.TrimSpace(l), " "))
}

func cleanMarkdown(s string, o Options, c counts) string {
	if o.Markdown {
		s = cleanRefDefs(s, c)
	}
	// Inline links nest (a linked image is an image inside a link), so
	// rewrite until stable before touching bare URLs.
	for i := 0; i < maxRounds; i++ {
		next := rewriteInline(s, o, c)
		if next == s {
			break
		}
		s = next
	}

	if o.Images == "remove" {
		s = reHTMLImg.ReplaceAllStringFunc(s, func(string) string {
			c.add(KindImagesRemoved, 1)
			return ""
		})
	}
	switch o.Links {
	case "remove":
		s = reHTMLA.ReplaceAllStringFunc(s, func(m string) string {
			if !strings.HasPrefix(m, "</") {
				c.add(KindLinksRemoved, 1)
			}
			return ""
		})
		s = reBareURL.ReplaceAllStringFunc(s, func(string) string {
			c.add(KindLinksRemoved, 1)
			return "[link removed]"
		})
	case "defang":
		s = reBareURL.ReplaceAllStringFunc(s, func(u string) string {
			c.add(KindLinksDefanged, 1)
			return defang(u)
		})
	}
	return s
}

func rewriteInline(s string, o Options, c counts) string {
	if !strings.Contains(s, "](") {
		return s
	}
	return replaceAt(s, "![", reInline, 0, func(p []string) string {
		img, text, dest, title := p[1] == "!", p[2], p[3], p[4]
		if title != "" && o.Markdown {
			c.add(KindLinkTitles, 1)
			title = ""
		}
		if img {
			if o.Images == "remove" {
				c.add(KindImagesRemoved, 1)
				return ""
			}
			if o.ImageAlt && text != "" {
				c.add(KindImageAlt, 1)
				text = ""
			}
		} else {
			if o.Markdown && strings.TrimSpace(text) == "" {
				c.add(KindEmptyLinks, 1)
				return ""
			}
			switch o.Links {
			case "remove":
				c.add(KindLinksRemoved, 1)
				return text
			case "defang":
				if d := defang(dest); d != dest {
					c.add(KindLinksDefanged, 1)
					dest = d
				}
			}
		}
		out := p[1] + "[" + text + "](" + dest
		if title != "" {
			out += " " + title
		}
		return out + ")"
	})
}

// cleanRefDefs removes reference definitions nothing uses (the classic
// markdown comment "[//]: # (hidden)") and strips titles from the rest.
func cleanRefDefs(s string, c counts) string {
	if !strings.Contains(s, "]:") {
		return s
	}
	body := reRefDef.ReplaceAllString(s, "")
	used := map[string]bool{}
	for _, m := range reRefUse.FindAllStringSubmatch(body, -1) {
		switch {
		case m[2] != "":
			used[normLabel(m[2])] = true
		case m[1] != "" || m[0] == "[]":
			used[normLabel(m[1])] = true
		default:
			used[normLabel(m[3])] = true
		}
	}
	return reRefDef.ReplaceAllStringFunc(s, func(m string) string {
		p := reRefDef.FindStringSubmatch(m)
		if !used[normLabel(p[1])] {
			c.add(KindMarkdownHidden, 1)
			return ""
		}
		if p[3] != "" {
			c.add(KindLinkTitles, 1)
			nl := ""
			if strings.HasSuffix(m, "\n") {
				nl = "\n"
			}
			return "[" + p[1] + "]: " + p[2] + nl
		}
		return m
	})
}

// defang makes a URL readable but not clickable: hxxps://example[.]com/x
func defang(u string) string {
	lower := strings.ToLower(u)
	for _, scheme := range []string{"https://", "http://", "ftp://"} {
		if strings.HasPrefix(lower, scheme) {
			rest := u[len(scheme):]
			host, path, _ := strings.Cut(rest, "/")
			host = strings.ReplaceAll(host, ".", "[.]")
			out := strings.Replace(scheme, "t", "x", 2)
			if scheme == "ftp://" {
				out = "fxp://"
			}
			out += host
			if strings.Contains(rest, "/") {
				out += "/" + path
			}
			return out
		}
	}
	return u
}
