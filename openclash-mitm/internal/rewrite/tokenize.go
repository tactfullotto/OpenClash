package rewrite

import (
	"fmt"
	"strings"
)

// tokenize splits a Stash rewrite line on whitespace. Single and double quotes
// group a token; inside double quotes \" yields a literal quote. Backslashes
// are otherwise preserved so regular expressions survive untouched.
func tokenize(line string) ([]string, error) {
	var (
		tokens  []string
		cur     strings.Builder
		inToken bool
		quote   rune
	)
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case quote != 0:
			if r == '\\' && quote == '"' && i+1 < len(runes) && runes[i+1] == '"' {
				cur.WriteRune('"')
				i++
				continue
			}
			if r == quote {
				quote = 0
				continue
			}
			cur.WriteRune(r)
		case (r == '"' || r == '\'') && !inToken:
			quote = r
			inToken = true
		case r == ' ' || r == '\t':
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", line)
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

// splitFirstTwoTokens reads the first two whitespace-delimited tokens (with the
// same quoting rules as tokenize) and returns the untouched remainder of line.
// Used by request-jq / response-jq so unquoted jq expressions keep their quotes.
func splitFirstTwoTokens(line string) (t0, t1, rest string, err error) {
	runes := []rune(line)
	var toks [2]string
	n := 0
	i := 0
	for n < 2 {
		for i < len(runes) && (runes[i] == ' ' || runes[i] == '\t') {
			i++
		}
		if i >= len(runes) {
			return "", "", "", fmt.Errorf("expected at least 2 fields, got %d", n)
		}
		var cur strings.Builder
		var quote rune
		for i < len(runes) {
			r := runes[i]
			switch {
			case quote != 0:
				if r == '\\' && quote == '"' && i+1 < len(runes) && runes[i+1] == '"' {
					cur.WriteRune('"')
					i += 2
					continue
				}
				if r == quote {
					quote = 0
					i++
					continue
				}
				cur.WriteRune(r)
				i++
			case r == '"' || r == '\'':
				quote = r
				i++
			case r == ' ' || r == '\t':
				goto doneTok
			default:
				cur.WriteRune(r)
				i++
			}
		}
	doneTok:
		if quote != 0 {
			return "", "", "", fmt.Errorf("unterminated quote in %q", line)
		}
		toks[n] = cur.String()
		n++
	}
	return toks[0], toks[1], strings.TrimSpace(string(runes[i:])), nil
}
