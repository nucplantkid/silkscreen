// Package identify turns linker contributions into SBOM components.
//
// Identification runs in order of trust and stops at the first hit:
//
//  1. manifest      – the team declared it in silk.json
//  2. hash-index    – member hash matches a fingerprinted SDK release
//  3. version-string – a known version banner found inside the archive
//  4. symbols       – exported symbol names match a known library (no version)
//  5. toolchain     – C runtime / compiler support libraries
//  6. unidentified  – reported with hashes so a human can pin it
package identify

import (
	"bytes"
	"debug/elf"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nucplantkid/silkscreen/internal/ar"
	"github.com/nucplantkid/silkscreen/internal/manifest"
	"github.com/nucplantkid/silkscreen/internal/mapfile"
)

// Method says how a component was identified.
type Method string

const (
	MethodManifest      Method = "manifest"
	MethodHashIndex     Method = "hash-index"
	MethodVersionString Method = "version-string"
	MethodSymbols       Method = "symbols"
	MethodToolchain     Method = "toolchain"
	MethodUnidentified  Method = "unidentified"
)

// Object is one linked input (archive member or loose object file).
type Object struct {
	Ref    string `json:"ref"` // as written in the map file
	Size   uint64 `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

// Component is one identified (or unidentified) third-party component.
type Component struct {
	Name       string
	Version    string
	Supplier   string
	PURL       string
	CPE        string
	License    string
	Method     Method
	Confidence float64
	Evidence   []string
	Archives   []string // archive files the component came from
	Objects    []Object // what was actually linked
	Size       uint64
}

// Result of identification.
type Result struct {
	Components     []Component
	FirstParty     []Object
	FirstPartySize uint64
	Warnings       []string
}

// Inputs to Run.
type Inputs struct {
	Contributions []mapfile.Contribution
	Manifest      *manifest.Manifest
	Index         *Index
	SearchDirs    []string // where to resolve relative archive paths
}

type signature struct {
	Name         string   `json:"name"`
	Supplier     string   `json:"supplier"`
	License      string   `json:"license"`
	PURL         string   `json:"purl"`
	CPE          string   `json:"cpe"`
	VersionRegex []string `json:"versionRegex"`
	Symbols      []string `json:"symbols"`
	MinMatches   int      `json:"minMatches"`

	res []*regexp.Regexp
}

//go:embed signatures.json
var signaturesJSON []byte

func loadSignatures() ([]signature, error) {
	var sigs []signature
	if err := json.Unmarshal(signaturesJSON, &sigs); err != nil {
		return nil, err
	}
	for i := range sigs {
		for _, r := range sigs[i].VersionRegex {
			re, err := regexp.Compile(r)
			if err != nil {
				return nil, fmt.Errorf("signature %s: %w", sigs[i].Name, err)
			}
			sigs[i].res = append(sigs[i].res, re)
		}
		if sigs[i].MinMatches == 0 {
			sigs[i].MinMatches = 2
		}
	}
	return sigs, nil
}

// fill replaces {version} in a purl/cpe template. Without a version the CPE
// is dropped (a wildcard CPE would match every CVE ever filed) and the purl
// loses its "@version" part.
func fill(tmpl, version string, isCPE bool) string {
	if tmpl == "" {
		return ""
	}
	if version == "" {
		if isCPE {
			return ""
		}
		return strings.TrimSuffix(tmpl, "@{version}")
	}
	return strings.ReplaceAll(tmpl, "{version}", version)
}

var toolchainLibs = map[string]bool{
	"libc.a": true, "libc_nano.a": true, "libg.a": true, "libg_nano.a": true,
	"libm.a": true, "libgcc.a": true, "libnosys.a": true, "librdimon.a": true,
	"libstdc++.a": true, "libstdc++_nano.a": true, "libsupc++.a": true,
	"libsupc++_nano.a": true, "libgcc_eh.a": true, "libclang_rt.builtins.a": true,
}

type group struct {
	archive string // "" for loose objects
	objs    []mapfile.Contribution
}

// Run identifies all components in the given contributions.
func Run(in Inputs) (*Result, error) {
	sigs, err := loadSignatures()
	if err != nil {
		return nil, err
	}
	if in.Manifest == nil {
		in.Manifest = &manifest.Manifest{}
	}
	if in.Index == nil {
		in.Index, _ = LoadIndex("", true)
	}
	res := &Result{}
	comps := map[string]*Component{} // key: name@version, or "?"+archive

	add := func(key string, c Component, objs []Object) {
		if ex, ok := comps[key]; ok {
			ex.Objects = append(ex.Objects, objs...)
			ex.Archives = appendUnique(ex.Archives, c.Archives...)
			ex.Evidence = appendUnique(ex.Evidence, c.Evidence...)
			for _, o := range objs {
				ex.Size += o.Size
			}
			return
		}
		c.Objects = objs
		for _, o := range objs {
			c.Size += o.Size
		}
		comps[key] = &c
	}

	// Group contributions per archive; loose objects are handled one by one.
	groups := map[string]*group{}
	var archives []string
	for _, ct := range in.Contributions {
		if ct.Archive == "" {
			o := Object{Ref: ct.File, Size: ct.Size}
			if mc := in.Manifest.Lookup(ct.File); mc != nil {
				add(key(mc.Name, mc.Version), fromManifest(mc, ct.File), []Object{o})
				continue
			}
			if isOutside(ct.File, in.SearchDirs) {
				add("toolchain-startup", Component{
					Name: "toolchain-startup-objects", Method: MethodToolchain, Confidence: 0.5,
					Evidence: []string{"object file outside the project tree (likely crt0/crti from the toolchain)"},
				}, []Object{o})
				continue
			}
			res.FirstParty = append(res.FirstParty, o)
			res.FirstPartySize += o.Size
			continue
		}
		g, ok := groups[ct.Archive]
		if !ok {
			g = &group{archive: ct.Archive}
			groups[ct.Archive] = g
			archives = append(archives, ct.Archive)
		}
		g.objs = append(g.objs, ct)
	}
	sort.Strings(archives)

	for _, a := range archives {
		g := groups[a]
		objs := make([]Object, 0, len(g.objs))
		for _, ct := range g.objs {
			objs = append(objs, Object{Ref: ct.File, Size: ct.Size})
		}

		// Load the archive (if we can find it) to hash members.
		var members []ar.Member
		path, found := resolve(a, in.SearchDirs)
		if found {
			members, err = ar.ReadFile(path)
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", a, err))
				members = nil
			}
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: archive not found on disk; hashes and binary identification skipped (use --search-dir)", a))
		}
		byName := map[string][]ar.Member{}
		for _, m := range members {
			byName[m.Name] = append(byName[m.Name], m)
		}
		var linked []ar.Member
		for i, ct := range g.objs {
			if ms := byName[ct.Member]; len(ms) > 0 {
				objs[i].SHA256 = SHA256(ms[0].Data)
				if len(ms) > 1 {
					res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %d members named %s; hashed the first", a, len(ms), ct.Member))
				}
				linked = append(linked, ms[0])
			}
		}

		// 1. manifest
		if mc := in.Manifest.Lookup(a); mc != nil {
			c := fromManifest(mc, a)
			c.Archives = []string{a}
			add(key(mc.Name, mc.Version), c, objs)
			continue
		}
		// 2. hash index
		if c, ok := matchIndex(in.Index, objs); ok {
			c.Archives = []string{a}
			add(key(c.Name, c.Version), c, objs)
			continue
		}
		// 3 + 4. version strings / symbols
		if c, ok := matchSignatures(sigs, members, linked); ok {
			c.Archives = []string{a}
			k := key(c.Name, c.Version)
			if c.Version == "" {
				k = "?" + c.Name + "|" + a
			}
			add(k, c, objs)
			continue
		}
		base := filepath.Base(manifest.Normalize(a))
		// 5. toolchain runtime
		if toolchainLibs[base] {
			add("?"+a, Component{
				Name: strings.TrimSuffix(base, ".a"), Method: MethodToolchain, Confidence: 0.5,
				Archives: []string{a},
				Evidence: []string{"C/C++ runtime shipped by the compiler toolchain; pin the toolchain release in silk.json to get a version"},
			}, objs)
			continue
		}
		// 6. unidentified
		name := strings.TrimSuffix(strings.TrimPrefix(base, "lib"), ".a")
		add("?"+a, Component{
			Name: name, Method: MethodUnidentified, Confidence: 0,
			Archives: []string{a},
			Evidence: []string{"no manifest entry, fingerprint, version string or symbol signature matched; declare it in silk.json or fingerprint the SDK with 'silk index'"},
		}, objs)
	}

	for _, c := range comps {
		sort.Slice(c.Objects, func(i, j int) bool { return c.Objects[i].Ref < c.Objects[j].Ref })
		res.Components = append(res.Components, *c)
	}
	sort.Slice(res.Components, func(i, j int) bool {
		a, b := res.Components[i], res.Components[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return res, nil
}

func key(name, version string) string { return name + "@" + version }

func fromManifest(mc *manifest.Component, matched string) Component {
	return Component{
		Name: mc.Name, Version: mc.Version, Supplier: mc.Supplier,
		PURL: mc.PURL, CPE: mc.CPE, License: mc.License,
		Method: MethodManifest, Confidence: 1,
		Evidence: []string{fmt.Sprintf("declared in manifest (pattern matched %s)", matched)},
	}
}

func matchIndex(idx *Index, objs []Object) (Component, bool) {
	type hit struct {
		e IndexEntry
		n int
	}
	hits := map[string]*hit{}
	hashed := 0
	for _, o := range objs {
		if o.SHA256 == "" {
			continue
		}
		hashed++
		for _, e := range idx.Lookup(o.SHA256) {
			k := key(e.Name, e.Version)
			if hits[k] == nil {
				hits[k] = &hit{e: e}
			}
			hits[k].n++
		}
	}
	var best *hit
	for _, h := range hits {
		if best == nil || h.n > best.n || (h.n == best.n && key(h.e.Name, h.e.Version) < key(best.e.Name, best.e.Version)) {
			best = h
		}
	}
	if best == nil {
		return Component{}, false
	}
	ev := []string{fmt.Sprintf("%d of %d linked members match fingerprints of %s %s byte-for-byte", best.n, hashed, best.e.Name, best.e.Version)}
	if len(hits) > 1 {
		ev = append(ev, fmt.Sprintf("member hashes also match %d other indexed release(s); picked the one with most matches", len(hits)-1))
	}
	return Component{
		Name: best.e.Name, Version: best.e.Version, Supplier: best.e.Supplier,
		PURL: best.e.PURL, CPE: best.e.CPE, License: best.e.License,
		Method: MethodHashIndex, Confidence: 0.5 + 0.45*float64(best.n)/float64(hashed),
		Evidence: ev,
	}, true
}

var printable = regexp.MustCompile(`[\x20-\x7e]{4,}`)

// matchSignatures checks version banners across ALL members (the banner often
// lives in a version.o that was not linked, but it still identifies the
// archive's release) and exported symbols of the LINKED members.
func matchSignatures(sigs []signature, all, linked []ar.Member) (Component, bool) {
	versions := map[string]map[string]int{} // sig name -> version -> count
	for _, m := range all {
		for _, s := range printable.FindAll(m.Data, -1) {
			for _, sig := range sigs {
				for _, re := range sig.res {
					if sm := re.FindSubmatch(s); sm != nil {
						if versions[sig.Name] == nil {
							versions[sig.Name] = map[string]int{}
						}
						versions[sig.Name][string(sm[1])]++
					}
				}
			}
		}
	}
	defined := map[string]bool{}
	for _, m := range linked {
		for _, s := range definedSymbols(m.Data) {
			defined[s] = true
		}
	}

	type cand struct {
		sig      signature
		symHits  []string
		version  string
		verVotes map[string]int
	}
	var best *cand
	for _, sig := range sigs {
		c := &cand{sig: sig, verVotes: versions[sig.Name]}
		for sym := range defined {
			for _, p := range sig.Symbols {
				if (strings.HasSuffix(p, "*") && strings.HasPrefix(sym, p[:len(p)-1])) || sym == p {
					c.symHits = append(c.symHits, sym)
					break
				}
			}
		}
		symOK := len(c.symHits) >= sig.MinMatches
		if !symOK && len(c.verVotes) == 0 {
			continue
		}
		for v, n := range c.verVotes {
			if c.version == "" || n > c.verVotes[c.version] || (n == c.verVotes[c.version] && v > c.version) {
				c.version = v
			}
		}
		if best == nil || len(c.symHits) > len(best.symHits) {
			best = c
		}
	}
	if best == nil {
		return Component{}, false
	}
	sort.Strings(best.symHits)
	comp := Component{
		Name: best.sig.Name, Version: best.version, Supplier: best.sig.Supplier, License: best.sig.License,
		PURL: fill(best.sig.PURL, best.version, false), CPE: fill(best.sig.CPE, best.version, true),
	}
	if len(best.symHits) > 0 {
		ex := best.symHits
		if len(ex) > 5 {
			ex = ex[:5]
		}
		comp.Evidence = append(comp.Evidence, fmt.Sprintf("%d exported symbols match %s (e.g. %s)", len(best.symHits), best.sig.Name, strings.Join(ex, ", ")))
	}
	if best.version != "" {
		comp.Method, comp.Confidence = MethodVersionString, 0.8
		comp.Evidence = append(comp.Evidence, fmt.Sprintf("version banner for %s %s found in archive", best.sig.Name, best.version))
		if len(best.verVotes) > 1 {
			comp.Evidence = append(comp.Evidence, fmt.Sprintf("WARNING: %d different version banners in archive", len(best.verVotes)))
			comp.Confidence = 0.6
		}
	} else {
		comp.Method, comp.Confidence = MethodSymbols, 0.6
		comp.Evidence = append(comp.Evidence, "version unknown: pin it in silk.json or fingerprint the SDK release with 'silk index'")
	}
	return comp, true
}

func definedSymbols(obj []byte) []string {
	f, err := elf.NewFile(bytes.NewReader(obj))
	if err != nil {
		return nil
	}
	defer f.Close()
	syms, err := f.Symbols()
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range syms {
		bind := elf.ST_BIND(s.Info)
		typ := elf.ST_TYPE(s.Info)
		if s.Section == elf.SHN_UNDEF || (bind != elf.STB_GLOBAL && bind != elf.STB_WEAK) {
			continue
		}
		if typ != elf.STT_FUNC && typ != elf.STT_OBJECT {
			continue
		}
		out = append(out, s.Name)
	}
	return out
}

func resolve(p string, dirs []string) (string, bool) {
	p = filepath.FromSlash(manifest.Normalize(p))
	if filepath.IsAbs(p) {
		_, err := os.Stat(p)
		return p, err == nil
	}
	for _, d := range dirs {
		c := filepath.Join(d, p)
		if _, err := os.Stat(c); err == nil {
			return c, true
		}
	}
	return p, false
}

// isOutside reports whether an absolute path lies outside every search dir.
func isOutside(p string, dirs []string) bool {
	p = filepath.FromSlash(manifest.Normalize(p))
	if !filepath.IsAbs(p) {
		return false
	}
	for _, d := range dirs {
		abs, err := filepath.Abs(d)
		if err != nil {
			continue
		}
		if rel, err := filepath.Rel(abs, p); err == nil && !strings.HasPrefix(rel, "..") {
			return false
		}
	}
	return true
}

func appendUnique(dst []string, src ...string) []string {
	for _, s := range src {
		found := false
		for _, d := range dst {
			if d == s {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, s)
		}
	}
	return dst
}
