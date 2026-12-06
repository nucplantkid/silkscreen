package diff

import (
	"testing"

	"github.com/nucplantkid/silkscreen/internal/cdx"
)

func bom(sku string, comps ...cdx.Component) *cdx.BOM {
	return &cdx.BOM{
		BOMFormat: "CycloneDX",
		Metadata: cdx.Metadata{Component: &cdx.Component{
			Name: "fw", Properties: []cdx.Property{{Name: cdx.NS + "sku", Value: sku}},
		}},
		Components: comps,
	}
}

func comp(name, version string, locs ...string) cdx.Component {
	ev := &cdx.Evidence{}
	for _, l := range locs {
		ev.Occurrences = append(ev.Occurrences, cdx.Occurrence{Location: l})
	}
	return cdx.Component{Name: name, Version: version, Evidence: ev}
}

func TestCompare(t *testing.T) {
	a := bom("basic",
		comp("mbedtls", "3.6.2", "/ci/a/lib/libmbedtls.a(sha256.o)"),
		comp("zlib", "1.3", "libz.a(inflate.o)"),
		comp("old", "1"),
	)
	b := bom("pro",
		comp("mbedtls", "3.6.2", "/ci/b/lib/libmbedtls.a(sha256.o)", "/ci/b/lib/libmbedtls.a(ssl_tls.o)"),
		comp("zlib", "1.3.1", "libz.a(inflate.o)"),
		comp("radio", "2"),
	)
	r := Compare(a, b, "a", "b")
	if r.A != "basic" || r.B != "pro" {
		t.Errorf("labels %q %q", r.A, r.B)
	}
	kinds := map[string]Change{}
	for _, c := range r.Changes {
		kinds[c.Name] = c
	}
	if c := kinds["mbedtls"]; c.Different != "objects" || len(c.OnlyInB) != 1 || c.OnlyInB[0] != "libmbedtls.a(ssl_tls.o)" || len(c.OnlyInA) != 0 {
		t.Errorf("mbedtls: %+v (build dirs must not matter)", c)
	}
	if kinds["zlib"].Different != "version" || kinds["old"].Different != "removed" || kinds["radio"].Different != "added" {
		t.Errorf("changes: %+v", r.Changes)
	}
}
