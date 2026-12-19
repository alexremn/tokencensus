// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// readYAMLComments inspects the comments of a YAML file that was parsed. The
// parser gives comments without their lines and drops some, so they are read
// from the text. texts are the quoted and block scalars of the file, in order.
func (f *file) readYAMLComments(texts []*yaml.Node) {
	c := yamlCursor{text: strings.TrimPrefix(string(f.data), "\ufeff"), line: 1, column: 1, spaced: true}
	block := false // the next line is the first of a block scalar
	for c.text != "" {
		if len(texts) > 0 && (c.line > texts[0].Line || c.line == texts[0].Line && c.column >= texts[0].Column) {
			switch style := texts[0].Style; {
			case style&yaml.DoubleQuotedStyle != 0:
				c.skipQuoted('"')
			case style&yaml.SingleQuotedStyle != 0:
				c.skipQuoted('\'')
			default:
				block = strings.TrimSpace(texts[0].Value) != ""
			}
			texts = texts[1:]
			continue
		}
		if c.text[0] == '#' && c.spaced {
			text := c.restOfLine()
			f.comment(text[1:], c.line)
			c.skip(len(text))
			continue
		}
		line := c.line
		c.next()
		if block && c.line > line {
			c.skipBlock()
			block = false
		}
	}
}

// yamlCursor is a position in a YAML file. It counts lines and columns as the
// parser does.
type yamlCursor struct {
	text         string // from the position on
	line, column int
	spaced       bool // a "#" here starts a comment
}

// next moves past one character.
func (c *yamlCursor) next() {
	r, size := utf8.DecodeRuneInString(c.text)
	c.column++
	c.spaced = r == ' ' || r == '\t'
	if strings.HasPrefix(c.text, "\r\n") {
		size = 2
	}
	if strings.ContainsRune("\r\n\u0085\u2028\u2029", r) {
		c.line, c.column, c.spaced = c.line+1, 1, true
	}
	c.text = c.text[size:]
}

// skip moves past n bytes.
func (c *yamlCursor) skip(n int) {
	for end := max(0, len(c.text)-n); len(c.text) > end; {
		c.next()
	}
}

func (c *yamlCursor) restOfLine() string {
	if end := strings.IndexAny(c.text, "\r\n"); end >= 0 {
		return c.text[:end]
	}
	return c.text
}

// skipQuoted moves past a string, which can have a tag or an anchor before it.
func (c *yamlCursor) skipQuoted(quote byte) {
	c.skip(max(0, strings.IndexByte(c.text, quote)))
	for {
		c.skip(1 + closingQuote(c.text[min(1, len(c.text)):], quote) + 1)
		// Two single quotes in a string in single quotes stand for one.
		if quote != '\'' || !strings.HasPrefix(c.text, "'") {
			return
		}
	}
}

// skipBlock moves past the lines of a block scalar, which end before a line that
// is indented less than the first.
// ponytail: after an indentation indicator ("|2") later lines can be indented
// less; a token after " #" in those is then reported twice.
func (c *yamlCursor) skipBlock() {
	for indent := -1; c.text != ""; {
		line := c.restOfLine()
		if text := strings.TrimLeft(line, " "); text != "" {
			width := len(line) - len(text)
			if indent < 0 {
				indent = width
			}
			if width < indent || width == 0 && strings.HasPrefix(line, "---") {
				return
			}
		}
		c.skip(len(line))
		if c.text != "" {
			c.next()
		}
	}
}
