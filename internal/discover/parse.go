// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	maxDepth = 64
	maxNodes = 200_000
)

type nodeKind int

const (
	nodeOther  nodeKind = iota // a JSON number, a boolean, null or a YAML alias
	nodeString                 // also every other YAML scalar: the file may mean a number as text
	nodeMap
	nodeSeq
)

// node is one value of a JSON or YAML file.
type node struct {
	line     int // 1-based line where the value starts
	kind     nodeKind
	str      string   // nodeString, or the text of a number and, in YAML, of a boolean or the start of a text by its alias
	comment  string   // the comment behind a text in YAML
	literal  bool     // a YAML literal block: its lines are the lines after line
	keys     []string // nodeMap: keys in file order
	keyLines []int    // nodeMap: the lines of keys
	vals     []*node  // nodeMap: values, parallel to keys
	items    []*node  // nodeSeq
}

// get returns the value of a key of a map, or nil. It accepts nil.
func (n *node) get(key string) *node {
	_, v := n.entry(key)
	return v
}

// entry returns the line and the value of a key of a map.
func (n *node) entry(key string) (line int, value *node) {
	if n != nil {
		for i, k := range n.keys {
			if k == key {
				return n.keyLines[i], n.vals[i]
			}
		}
	}
	return 0, nil
}

// text returns the text of a string, a number or a boolean in YAML, or "".
func (n *node) text() string {
	if n == nil {
		return ""
	}
	return n.str
}

// elements returns the elements of a list, or nothing.
func (n *node) elements() []*node {
	if n == nil {
		return nil
	}
	return n.items
}

// is reports whether n exists and has a kind.
func (n *node) is(kind nodeKind) bool {
	return n != nil && n.kind == kind
}

// errTooBig is the error for a file with too many or too deeply nested values.
var errTooBig = errors.New("too many nodes")

// parseJSONC is parseJSON for a file that can have comments and trailing commas.
func parseJSONC(data []byte) ([]*node, error) {
	return parseJSON(blankComments(data))
}

// blankComments returns JSON with spaces in place of its comments and trailing
// commas, so that every value keeps its line. One pass: a hostile file can open
// a comment at every other byte.
func blankComments(data []byte) []byte {
	out := bytes.Clone(data)
	comma := -1 // a comma with nothing but space and comments behind it
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '"':
			for i++; i < len(out) && out[i] != '"'; i++ {
				if out[i] == '\\' {
					i++
				}
			}
			comma = -1
		case c == '/' && i+1 < len(out) && (out[i+1] == '/' || out[i+1] == '*'):
			end, isBlock := "\n", out[i+1] == '*'
			if isBlock {
				end = "*/"
			}
			length := bytes.Index(out[i+2:], []byte(end))
			switch {
			case length < 0:
				length = len(out) - i
			case isBlock:
				length += 4
			default:
				length += 2
			}
			for j := i; j < i+length; j++ {
				if out[j] != '\n' {
					out[j] = ' '
				}
			}
			i += length - 1
		case c == ',':
			comma = i
		case c == ']' || c == '}':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
		case c != ' ' && c != '\t' && c != '\n':
			comma = -1
		}
	}
	return out
}

// parseJSON returns the tree of a file with one JSON value. The error must not
// leave the package: it can quote the file.
func parseJSON(data []byte) ([]*node, error) {
	p := jsonParser{dec: json.NewDecoder(bytes.NewReader(data)), data: data, line: 1}
	p.dec.UseNumber()
	n, err := p.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := p.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one value")
	}
	return []*node{n}, nil
}

type jsonParser struct {
	dec    *json.Decoder
	data   []byte
	offset int64 // up to here, lines are counted
	line   int
	nodes  int
}

// token returns the next token and its line.
func (p *jsonParser) token() (json.Token, int, error) {
	tok, err := p.dec.Token()
	if err != nil {
		return nil, 0, err
	}
	end := p.dec.InputOffset()
	p.line += bytes.Count(p.data[p.offset:end], []byte("\n"))
	p.offset = end
	return tok, p.line, nil
}

func (p *jsonParser) value(depth int) (*node, error) {
	if p.nodes++; p.nodes > maxNodes || depth > maxDepth {
		return nil, errTooBig
	}
	tok, line, err := p.token()
	if err != nil {
		return nil, err
	}
	n := &node{line: line}
	switch tok := tok.(type) {
	case string:
		n.kind, n.str = nodeString, tok
	case json.Number:
		n.str = tok.String()
	case json.Delim:
		n.kind = nodeSeq
		if tok == '{' {
			n.kind = nodeMap
		}
		for p.dec.More() {
			if n.kind == nodeMap {
				key, keyLine, err := p.token()
				if err != nil {
					return nil, err
				}
				name, _ := key.(string)
				n.keys, n.keyLines = append(n.keys, name), append(n.keyLines, keyLine)
			}
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if n.kind == nodeMap {
				n.vals = append(n.vals, v)
			} else {
				n.items = append(n.items, v)
			}
		}
		if _, _, err := p.token(); err != nil { // the closing bracket
			return nil, err
		}
	}
	return n, nil
}

// parseYAML returns the tree of every document in a file, and the scalars in
// which a "#" is not a comment, in file order. As for parseJSON, the error must
// not leave the package.
func parseYAML(data []byte) (docs []*node, texts []*yaml.Node, err error) {
	nodes := 0
	for dec := yaml.NewDecoder(bytes.NewReader(data)); ; {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs, texts, nil
		}
		if err != nil {
			return nil, nil, err
		}
		n, err := fromYAML(&doc, 0, &nodes)
		if err != nil {
			return nil, nil, err
		}
		docs, texts = append(docs, n), appendTexts(texts, &doc)
	}
}

func appendTexts(texts []*yaml.Node, y *yaml.Node) []*yaml.Node {
	if y.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		texts = append(texts, y)
	}
	for _, child := range y.Content {
		texts = appendTexts(texts, child)
	}
	return texts
}

// yamlTree returns the tree of every document in a YAML file and inspects the
// file's comments.
func (f *file) yamlTree() []*node {
	return f.tree(func(data []byte) ([]*node, error) {
		docs, texts, err := parseYAML(data)
		if err == nil {
			f.readYAMLComments(texts)
		}
		return docs, err
	})
}

// maxAliasText keeps a file that repeats a long text by its alias from taking long.
const maxAliasText = 256

func fromYAML(y *yaml.Node, depth int, nodes *int) (*node, error) {
	if *nodes++; *nodes > maxNodes || depth > maxDepth {
		return nil, errTooBig
	}
	n := &node{line: y.Line}
	switch y.Kind {
	case yaml.DocumentNode:
		if len(y.Content) > 0 {
			return fromYAML(y.Content[0], depth, nodes)
		}
	case yaml.MappingNode:
		n.kind = nodeMap
		for i := 0; i+1 < len(y.Content); i += 2 {
			v, err := fromYAML(y.Content[i+1], depth+1, nodes)
			if err != nil {
				return nil, err
			}
			n.keys = append(n.keys, y.Content[i].Value)
			n.keyLines = append(n.keyLines, y.Content[i].Line)
			n.vals = append(n.vals, v)
		}
	case yaml.SequenceNode:
		n.kind = nodeSeq
		for _, item := range y.Content {
			v, err := fromYAML(item, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, v)
		}
	case yaml.AliasNode: // is no nodeString: the text is inspected where it is written
		if y.Alias.Kind == yaml.ScalarNode {
			n.str, n.comment = y.Alias.Value[:min(len(y.Alias.Value), maxAliasText)], y.Alias.LineComment
		}
	case yaml.ScalarNode:
		n.comment = y.LineComment
		switch y.ShortTag() {
		case "!!null":
		case "!!bool":
			n.str = y.Value
		default:
			n.kind, n.str, n.literal = nodeString, y.Value, y.Style&yaml.LiteralStyle != 0
		}
	}
	return n, nil
}

// tree parses the file. When that fails, the file is listed as not fully
// inspected, its lines are searched for "key: value" pairs, and there is no tree.
func (f *file) tree(parse func([]byte) ([]*node, error)) []*node {
	if len(bytes.TrimSpace(f.data)) == 0 {
		return nil
	}
	docs, err := parse(f.data)
	if err != nil {
		f.incomplete(finding.SkipParse)
		f.readPairs()
		return nil
	}
	return docs
}

// readAny reads a file by the format that its name shows and inspects every value.
func (f *file) readAny(rel string) {
	switch filepath.Ext(rel) {
	case ".json":
		f.walkAll(f.tree(parseJSON))
	case ".yaml", ".yml":
		f.walkAll(f.yamlTree())
	case ".jsonc": // comments are expected, so no parser is tried
		f.readPairs()
	case ".toml":
		f.readTOML()
	default:
		f.readDotenv()
	}
}

func (f *file) walkAll(docs []*node) {
	for _, doc := range docs {
		f.walk(doc, nil)
	}
}

// walk inspects every string below a node.
func (f *file) walk(n *node, at *place) {
	visit := func(v *node, p *place, line int) {
		if at != nil && at.servers {
			f.readServer(v, p, line)
		} else {
			f.walk(v, p)
		}
	}
	switch n.kind {
	case nodeString:
		f.inspectNode(n, at, f.hintAt(at))
	case nodeMap:
		for i, v := range n.vals {
			p := at.child(n.keys[i])
			if f.tool == toolClaudeCode && at.isProjects() {
				p.name = "[…]" // a directory of the user's machine
			}
			if f.tool == toolVSCode && at == nil && p.key == "servers" {
				p.servers, p.mcp = true, true
			}
			visit(v, p, n.keyLines[i])
		}
	case nodeSeq:
		for i, v := range n.items {
			visit(v, at.index(i), v.line)
		}
	}
}

// isProjects reports whether p is the top-level "projects" entry.
func (p *place) isProjects() bool {
	return p != nil && p.parent == nil && p.key == "projects"
}

func (f *file) inspectNode(n *node, at *place, h classify.Hint) bool {
	line, step := n.line, 0
	if n.literal {
		line, step = n.line+1, 1
	}
	return f.inspect(at, n.str, line, step, h)
}
