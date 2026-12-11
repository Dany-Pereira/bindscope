package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxDepth bounds nesting in the token pre-pass.
const maxDepth = 8

// schemaKeys lists the keys allowed at each object path. Array indices are
// normalized to "[]".
var schemaKeys = map[string]map[string]bool{
	"":                     set("schema_version", "default", "allow", "critical_ports"),
	"allow[]":              set("port", "protocol", "scope", "process", "container"),
	"critical_ports":       set("add", "remove"),
	"critical_ports.add[]": set("port", "label"),
}

func set(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

type frame struct {
	obj     bool
	path    string
	keys    map[string]bool
	wantKey bool
	curKey  string
	idx     int
}

// prepass walks the document token by token. encoding/json keeps the last
// value of a duplicated key and reports unknown fields without a position,
// so both checks happen here, with byte offsets. It also enforces a single
// top-level object and returns the start offset of every value by path.
func prepass(data []byte) (map[string]int64, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	pos := map[string]int64{}
	var stack []*frame
	started := false

	for {
		before := dec.InputOffset()
		tok, err := dec.Token()
		start := valueStart(data, before)

		if started && len(stack) == 0 {
			if errors.Is(err, io.EOF) {
				return pos, nil
			}
			return nil, errAt(start, "unexpected data after the top-level object")
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if !started {
					return nil, errAt(0, "policy file is empty")
				}
				return nil, errAt(int64(len(data)), "unexpected end of input")
			}
			return nil, syntaxErr(data, err, start)
		}
		if !started {
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				return nil, errAt(start, "the top-level value must be a JSON object")
			}
			started = true
		}

		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}

		if top != nil && top.obj && top.wantKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			key, ok := tok.(string)
			if !ok {
				return nil, errAt(start, "expected an object key")
			}
			if top.keys[key] {
				return nil, errAt(start, fmt.Sprintf("duplicate key %s", quote(key)))
			}
			top.keys[key] = true
			if allowed, known := schemaKeys[normalize(top.path)]; known && !allowed[key] {
				return nil, errAt(start, fmt.Sprintf("unknown key %s", quote(key)))
			}
			top.curKey, top.wantKey = key, false
			continue
		}
		if top != nil && !top.obj {
			if d, ok := tok.(json.Delim); ok && d == ']' {
				stack = stack[:len(stack)-1]
				continue
			}
		}

		var path string
		switch {
		case top == nil:
			path = ""
		case top.obj:
			path = joinKey(top.path, top.curKey)
			top.wantKey = true
		default:
			path = top.path + "[" + strconv.Itoa(top.idx) + "]"
			top.idx++
		}
		pos[path] = start

		if d, ok := tok.(json.Delim); ok {
			if len(stack) >= maxDepth {
				return nil, errAt(start, "nesting is too deep")
			}
			switch d {
			case '{':
				stack = append(stack, &frame{obj: true, path: path, keys: map[string]bool{}, wantKey: true})
			case '[':
				stack = append(stack, &frame{path: path})
			}
		}
	}
}

// valueStart skips whitespace and the separators that Decoder.Token
// consumes implicitly, so positions point at the token itself.
func valueStart(data []byte, off int64) int64 {
	for off < int64(len(data)) {
		switch data[off] {
		case ' ', '\t', '\r', '\n', ',', ':':
			off++
		default:
			return off
		}
	}
	return off
}

func joinKey(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}

// normalize turns "allow[3]" into "allow[]".
func normalize(path string) string {
	var b strings.Builder
	in := false
	for _, r := range path {
		switch {
		case r == '[':
			in = true
			b.WriteRune(r)
		case r == ']':
			in = false
			b.WriteRune(r)
		case !in:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func quote(s string) string {
	if utf8.RuneCountInString(s) > 64 {
		r := []rune(s)
		s = string(r[:64]) + "..."
	}
	return strconv.QuoteToASCII(s)
}

// posError carries a byte offset until the loader converts it to line:col.
type posError struct {
	off int64
	msg string
}

func (e *posError) Error() string { return e.msg }

func errAt(off int64, msg string) error { return &posError{off: off, msg: msg} }

// syntaxErr locates a syntax error. The streaming decoder reports the start
// of the current token, so the offending byte is located with a full
// validation pass, whose offset counts the byte that caused the error.
func syntaxErr(data []byte, err error, fallback int64) error {
	var se *json.SyntaxError
	if verr := json.Unmarshal(data, new(any)); errors.As(verr, &se) {
		off := se.Offset
		if off > 0 {
			off--
		}
		return errAt(off, "invalid JSON: "+strings.TrimPrefix(se.Error(), "json: "))
	}
	return errAt(fallback, "invalid JSON: "+err.Error())
}

// lineCol converts a byte offset into a 1-based line and a 1-based column
// counted in characters.
func lineCol(data []byte, off int64) (int, int) {
	if off < 0 {
		off = 0
	}
	if off > int64(len(data)) {
		off = int64(len(data))
	}
	head := data[:off]
	line := 1 + bytes.Count(head, []byte{'\n'})
	lineStart := bytes.LastIndexByte(head, '\n') + 1
	return line, 1 + utf8.RuneCount(head[lineStart:])
}
