// Package ldif reads the subset of LDIF that OpenLDAP schema files use.
package ldif

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// valueIndex matches the optional "{0}" prefix that orders multi-valued
// attributes in a file. It is LDIF syntax, not part of the value.
var valueIndex = regexp.MustCompile(`^\{[0-9]+\}`)

// Entry is one LDIF record.
type Entry struct {
	DN    string
	Attrs map[string][]string
	Order []string
}

// Values returns the values of attr.
func (e Entry) Values(attr string) []string { return e.Attrs[strings.ToLower(attr)] }

// ParseFile reads every record in path.
func ParseFile(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	entries, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return entries, nil
}

// Parse reads LDIF records. Comments, base64 values and continuation lines
// are handled; entry separators are blank lines.
func Parse(r io.Reader) ([]Entry, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)

	var (
		entries  []Entry
		cur      Entry
		lastAttr string
	)

	flush := func() {
		if cur.DN == "" && len(cur.Attrs) == 0 {
			return
		}
		entries = append(entries, cur)
		cur = Entry{}
		lastAttr = ""
	}

	for sc.Scan() {
		line := sc.Text()

		switch {
		case strings.HasPrefix(line, "#"):
			continue
		case line == "":
			flush()
			continue
		case strings.HasPrefix(line, " ") && lastAttr != "":
			values := cur.Attrs[lastAttr]
			values[len(values)-1] += line[1:]
			continue
		}

		name, value, err := split(line)
		if err != nil {
			return nil, err
		}

		if cur.Attrs == nil {
			cur.Attrs = make(map[string][]string)
		}
		if _, seen := cur.Attrs[name]; !seen {
			cur.Order = append(cur.Order, name)
		}
		cur.Attrs[name] = append(cur.Attrs[name], value)
		if name == "dn" {
			cur.DN = value
		}
		lastAttr = name
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	flush()

	return entries, nil
}

// split separates "attr: value", "attr:: base64" and strips a value index.
func split(line string) (string, string, error) {
	idx := strings.Index(line, ":")
	if idx <= 0 {
		return "", "", fmt.Errorf("malformed line %q", line)
	}

	name := strings.ToLower(strings.TrimSpace(line[:idx]))
	rest := line[idx+1:]

	value := ""
	switch {
	case strings.HasPrefix(rest, ":"):
		raw := strings.TrimSpace(rest[1:])
		decoded, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return "", "", fmt.Errorf("attribute %s: bad base64 value: %w", name, err)
		}
		value = string(decoded)
	case strings.HasPrefix(rest, "<"):
		return "", "", fmt.Errorf("attribute %s: file references are not supported", name)
	default:
		value = strings.TrimPrefix(rest, " ")
	}

	return name, valueIndex.ReplaceAllString(value, ""), nil
}
