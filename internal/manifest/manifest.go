// Package manifest loads the optional silk.json project manifest.
//
// The manifest is where a team states facts the binary cannot reveal:
// "everything under third_party/mbedtls is mbedtls 3.6.2", "libacme_hal.a
// is ACME HAL 2.4.0 from ACME GmbH". Explicit statements always win over
// heuristics.
package manifest

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
)

// Component is a declared component and the paths it covers.
type Component struct {
	Match    []string `json:"match"` // glob patterns, "**" crosses directories
	Name     string   `json:"name"`
	Version  string   `json:"version,omitempty"`
	Supplier string   `json:"supplier,omitempty"`
	PURL     string   `json:"purl,omitempty"`
	CPE      string   `json:"cpe,omitempty"`
	License  string   `json:"license,omitempty"`

	res []*regexp.Regexp
}

// Product describes the firmware itself.
type Product struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Supplier string `json:"supplier,omitempty"`
}

// Manifest is the silk.json file.
type Manifest struct {
	Product    Product     `json:"product"`
	Components []Component `json:"components"`
}

// Load reads and compiles a manifest. An empty path returns an empty manifest.
func Load(path string) (*Manifest, error) {
	m := &Manifest{}
	if path == "" {
		return m, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, err
	}
	for i := range m.Components {
		for _, g := range m.Components[i].Match {
			re, err := GlobToRegexp(g)
			if err != nil {
				return nil, err
			}
			m.Components[i].res = append(m.Components[i].res, re)
		}
	}
	return m, nil
}

// Lookup returns the first declared component whose patterns match path.
func (m *Manifest) Lookup(path string) *Component {
	p := Normalize(path)
	for i := range m.Components {
		for _, re := range m.Components[i].res {
			if re.MatchString(p) {
				return &m.Components[i]
			}
		}
	}
	return nil
}

// Normalize converts Windows separators so patterns work on any host.
func Normalize(p string) string {
	return strings.ReplaceAll(p, `\`, "/")
}

// GlobToRegexp converts a glob ("**/libfoo.a", "third_party/mbedtls/**")
// into an anchored regular expression.
//   - "**" matches any characters including "/"
//   - "*"  matches any characters except "/"
//   - "?"  matches one character except "/"
//
// A leading "**/" also matches paths without any directory part.
func GlobToRegexp(glob string) (*regexp.Regexp, error) {
	g := Normalize(glob)
	var sb strings.Builder
	sb.WriteString("^")
	for i := 0; i < len(g); i++ {
		c := g[i]
		switch {
		case c == '*' && i+1 < len(g) && g[i+1] == '*':
			i++
			if i+1 < len(g) && g[i+1] == '/' {
				i++
				sb.WriteString("(?:.*/)?")
			} else {
				sb.WriteString(".*")
			}
		case c == '*':
			sb.WriteString("[^/]*")
		case c == '?':
			sb.WriteString("[^/]")
		default:
			sb.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	sb.WriteString("$")
	return regexp.Compile(sb.String())
}
