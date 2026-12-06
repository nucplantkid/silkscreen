// Package cdx writes and reads the subset of CycloneDX 1.6 JSON that Silkscreen uses.
package cdx

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/nucplantkid/silkscreen/internal/identify"
)

// Property namespace used by Silkscreen.
const NS = "silkscreen:"

type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      *Tools     `json:"tools,omitempty"`
	Component  *Component `json:"component,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

type Tools struct {
	Components []Component `json:"components"`
}

type Supplier struct {
	Name string `json:"name"`
}

type License struct {
	License *LicenseID `json:"license,omitempty"`
}

type LicenseID struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Method struct {
	Technique  string  `json:"technique"`
	Confidence float64 `json:"confidence"`
	Value      string  `json:"value,omitempty"`
}

type Identity struct {
	Field      string   `json:"field"`
	Confidence float64  `json:"confidence"`
	Methods    []Method `json:"methods,omitempty"`
}

type Occurrence struct {
	Location string `json:"location"`
}

type Evidence struct {
	Identity    []Identity   `json:"identity,omitempty"`
	Occurrences []Occurrence `json:"occurrences,omitempty"`
}

type Component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref,omitempty"`
	Supplier   *Supplier  `json:"supplier,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	Licenses   []License  `json:"licenses,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	CPE        string     `json:"cpe,omitempty"`
	Hashes     []Hash     `json:"hashes,omitempty"`
	Properties []Property `json:"properties,omitempty"`
	Evidence   *Evidence  `json:"evidence,omitempty"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Options describe the product build the SBOM is for.
type Options struct {
	ProductName     string
	ProductVersion  string
	ProductSupplier string
	SKU             string
	MapFile         string
	ImageSHA256     string            // optional hash of the firmware image
	BuildParams     map[string]string // defines / Kconfig values for this SKU
	ToolVersion     string
	Now             time.Time
}

var techniques = map[identify.Method]string{
	identify.MethodManifest:      "manifest-analysis",
	identify.MethodHashIndex:     "hash-comparison",
	identify.MethodVersionString: "binary-analysis",
	identify.MethodSymbols:       "binary-analysis",
	identify.MethodToolchain:     "filename",
	identify.MethodUnidentified:  "filename",
}

var spdxID = regexp.MustCompile(`^[A-Za-z0-9.+-]+$`)

var refUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Build converts an identification result into a CycloneDX BOM.
func Build(res *identify.Result, o Options) *BOM {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	rootRef := "firmware"
	root := &Component{
		Type:    "firmware",
		BOMRef:  rootRef,
		Name:    o.ProductName,
		Version: o.ProductVersion,
	}
	if o.ProductSupplier != "" {
		root.Supplier = &Supplier{Name: o.ProductSupplier}
	}
	if o.ImageSHA256 != "" {
		root.Hashes = []Hash{{Alg: "SHA-256", Content: o.ImageSHA256}}
	}
	if o.SKU != "" {
		root.Properties = append(root.Properties, Property{NS + "sku", o.SKU})
	}
	root.Properties = append(root.Properties,
		Property{NS + "first-party:size", fmt.Sprint(res.FirstPartySize)},
		Property{NS + "first-party:objects", fmt.Sprint(len(res.FirstParty))},
	)

	var meta []Property
	if o.MapFile != "" {
		meta = append(meta, Property{NS + "source:mapfile", o.MapFile})
	}
	keys := make([]string, 0, len(o.BuildParams))
	for k := range o.BuildParams {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		meta = append(meta, Property{NS + "build:" + k, o.BuildParams[k]})
	}
	for _, w := range res.Warnings {
		meta = append(meta, Property{NS + "warning", w})
	}

	bom := &BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uuid4(),
		Version:      1,
		Metadata: Metadata{
			Timestamp: o.Now.UTC().Format(time.RFC3339),
			Tools: &Tools{Components: []Component{{
				Type: "application", Name: "silkscreen", Version: o.ToolVersion,
			}}},
			Component:  root,
			Properties: meta,
		},
		Components: []Component{},
	}

	used := map[string]int{}
	dep := Dependency{Ref: rootRef}
	for _, c := range res.Components {
		ref := "comp:" + refUnsafe.ReplaceAllString(c.Name, "_")
		if c.Version != "" {
			ref += "@" + refUnsafe.ReplaceAllString(c.Version, "_")
		}
		if n := used[ref]; n > 0 {
			ref = fmt.Sprintf("%s#%d", ref, n+1)
		}
		used[ref]++

		cc := Component{
			Type: "library", BOMRef: ref, Name: c.Name, Version: c.Version,
			PURL: c.PURL, CPE: c.CPE,
		}
		if c.Supplier != "" {
			cc.Supplier = &Supplier{Name: c.Supplier}
		}
		if c.License != "" {
			if spdxID.MatchString(c.License) {
				cc.Licenses = []License{{License: &LicenseID{ID: c.License}}}
			} else {
				cc.Licenses = []License{{License: &LicenseID{Name: c.License}}}
			}
		}
		cc.Properties = []Property{
			{NS + "identification", string(c.Method)},
			{NS + "linked-size", fmt.Sprint(c.Size)},
		}
		for _, a := range c.Archives {
			cc.Properties = append(cc.Properties, Property{NS + "archive", a})
		}
		ev := &Evidence{}
		ev.Identity = []Identity{{
			Field: "name", Confidence: round2(c.Confidence),
			Methods: []Method{{Technique: techniques[c.Method], Confidence: round2(c.Confidence), Value: strings.Join(c.Evidence, " | ")}},
		}}
		for _, ob := range c.Objects {
			ev.Occurrences = append(ev.Occurrences, Occurrence{Location: ob.Ref})
			if ob.SHA256 != "" {
				cc.Properties = append(cc.Properties, Property{NS + "object-sha256:" + ob.Ref, ob.SHA256})
			}
		}
		cc.Evidence = ev
		bom.Components = append(bom.Components, cc)
		dep.DependsOn = append(dep.DependsOn, ref)
	}
	bom.Dependencies = []Dependency{dep}
	return bom
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Write encodes a BOM as indented JSON. path "-" writes to stdout.
func Write(b *BOM, path string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if path == "" || path == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// Read decodes a CycloneDX JSON file.
func Read(path string) (*BOM, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b BOM
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if b.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("%s: not a CycloneDX document", path)
	}
	return &b, nil
}

// Prop returns the first property value with the given name.
func Prop(props []Property, name string) string {
	for _, p := range props {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}
