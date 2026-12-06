// Package diff compares two Silkscreen SBOMs, typically two SKUs of one product or
// two releases of one SKU. Besides added/removed/changed components it
// reports which *object files* of a shared component differ, which is what
// decides whether a CVE in one source file affects a given SKU.
package diff

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/nucplantkid/silkscreen/internal/cdx"
)

type Change struct {
	Name      string   `json:"name"`
	From      string   `json:"from,omitempty"`
	To        string   `json:"to,omitempty"`
	OnlyInA   []string `json:"onlyInA,omitempty"` // linked objects only in A
	OnlyInB   []string `json:"onlyInB,omitempty"`
	Different string   `json:"kind"` // added | removed | version | objects
}

type Report struct {
	A, B    string
	Changes []Change
	Same    int
}

type entry struct {
	version string
	objs    map[string]bool
}

func index(b *cdx.BOM) map[string]entry {
	m := map[string]entry{}
	for _, c := range b.Components {
		e := entry{version: c.Version, objs: map[string]bool{}}
		if c.Evidence != nil {
			for _, o := range c.Evidence.Occurrences {
				e.objs[memberName(o.Location)] = true
			}
		}
		// Same name twice (e.g. two unidentified archives) — merge.
		if ex, ok := m[c.Name]; ok {
			for o := range e.objs {
				ex.objs[o] = true
			}
			continue
		}
		m[c.Name] = e
	}
	return m
}

// memberName reduces "some/dir/libx.a(foo.o)" to "libx.a(foo.o)" so builds
// from different directories compare equal.
func memberName(loc string) string {
	if i := strings.LastIndex(loc, "/"); i >= 0 && i < strings.LastIndex(loc, "(") {
		return loc[i+1:]
	}
	if i := strings.LastIndex(loc, "/"); i >= 0 && !strings.Contains(loc, "(") {
		return loc[i+1:]
	}
	return loc
}

func label(b *cdx.BOM, fallback string) string {
	if b.Metadata.Component != nil {
		if s := cdx.Prop(b.Metadata.Component.Properties, cdx.NS+"sku"); s != "" {
			return s
		}
	}
	return fallback
}

// Compare returns the differences between two SBOMs.
func Compare(a, b *cdx.BOM, nameA, nameB string) Report {
	r := Report{A: label(a, nameA), B: label(b, nameB)}
	ia, ib := index(a), index(b)
	names := map[string]bool{}
	for n := range ia {
		names[n] = true
	}
	for n := range ib {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)

	for _, n := range sorted {
		ea, okA := ia[n]
		eb, okB := ib[n]
		switch {
		case okA && !okB:
			r.Changes = append(r.Changes, Change{Name: n, From: ea.version, Different: "removed"})
		case !okA && okB:
			r.Changes = append(r.Changes, Change{Name: n, To: eb.version, Different: "added"})
		default:
			c := Change{Name: n, From: ea.version, To: eb.version}
			for o := range ea.objs {
				if !eb.objs[o] {
					c.OnlyInA = append(c.OnlyInA, o)
				}
			}
			for o := range eb.objs {
				if !ea.objs[o] {
					c.OnlyInB = append(c.OnlyInB, o)
				}
			}
			sort.Strings(c.OnlyInA)
			sort.Strings(c.OnlyInB)
			switch {
			case ea.version != eb.version:
				c.Different = "version"
			case len(c.OnlyInA)+len(c.OnlyInB) > 0:
				c.Different = "objects"
			default:
				r.Same++
				continue
			}
			r.Changes = append(r.Changes, c)
		}
	}
	return r
}

func v(s string) string {
	if s == "" {
		return "(unknown version)"
	}
	return s
}

// WriteText prints a human-readable report.
func (r Report) WriteText(w io.Writer) {
	fmt.Fprintf(w, "A = %s\nB = %s\n\n", r.A, r.B)
	if len(r.Changes) == 0 {
		fmt.Fprintf(w, "No differences (%d identical components).\n", r.Same)
		return
	}
	for _, c := range r.Changes {
		switch c.Different {
		case "added":
			fmt.Fprintf(w, "+ %-24s only in B  %s\n", c.Name, v(c.To))
		case "removed":
			fmt.Fprintf(w, "- %-24s only in A  %s\n", c.Name, v(c.From))
		case "version":
			fmt.Fprintf(w, "~ %-24s version    %s -> %s\n", c.Name, v(c.From), v(c.To))
		case "objects":
			fmt.Fprintf(w, "~ %-24s same version %s, different code linked\n", c.Name, v(c.From))
		}
		for _, o := range c.OnlyInA {
			fmt.Fprintf(w, "      only in A: %s\n", o)
		}
		for _, o := range c.OnlyInB {
			fmt.Fprintf(w, "      only in B: %s\n", o)
		}
	}
	fmt.Fprintf(w, "\n%d component(s) identical.\n", r.Same)
}
