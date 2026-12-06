// Command silk (Silkscreen) generates CycloneDX SBOMs for embedded firmware from the
// linker map file, so the SBOM lists what was actually linked into each
// SKU rather than what the source tree or package manager claims.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nucplantkid/silkscreen/internal/cdx"
	"github.com/nucplantkid/silkscreen/internal/diff"
	"github.com/nucplantkid/silkscreen/internal/identify"
	"github.com/nucplantkid/silkscreen/internal/manifest"
	"github.com/nucplantkid/silkscreen/internal/mapfile"
)

// toolVersion is overridden at release time:
//
//	go build -ldflags "-X main.toolVersion=v0.2.0"
var toolVersion = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		printOverview(newUI(false))
		os.Exit(2)
	}
	name := os.Args[1]
	switch name {
	case "-h", "--help":
		name = "help"
	case "-v", "--version":
		name = "version"
	}
	cmd := findCommand(name)
	if cmd == nil {
		fmt.Fprintf(os.Stderr, "silk: unknown command %q\n\n", name)
		printOverview(newUI(false))
		os.Exit(2)
	}
	if err := cmd.run(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "silkscreen:", err)
		os.Exit(1)
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

// ---------------------------------------------------------------- scan

type scanArgs struct {
	mapPath, manPath, idxPath, sku, product, version, image, out *string
	strict                                                       *bool
	searchDirs, configs, defines                                 multi
}

func scanFlags() (*flag.FlagSet, *scanArgs) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	a := &scanArgs{}
	a.mapPath = fs.String("map", "", "GNU ld map `file` (required); link with -Wl,-Map=build/app.map")
	a.manPath = fs.String("manifest", "", "silk.json `file` with declared components")
	a.idxPath = fs.String("index", "", "fingerprint index `file` built with 'silk index'")
	a.sku = fs.String("sku", "", "SKU / variant `name`, e.g. pro-eu")
	a.product = fs.String("product", "", "product `name` (overrides the manifest)")
	a.version = fs.String("product-version", "", "firmware `version` (overrides the manifest)")
	a.image = fs.String("image", "", "firmware image `file` (.elf/.bin/.hex) to hash into the SBOM")
	a.out = fs.String("o", "-", "output `file`, '-' for stdout")
	a.strict = fs.Bool("strict", false, "exit with code 3 if any component has no version")
	fs.Var(&a.searchDirs, "search-dir", "`dir` to search for archives named in the map (repeatable; default: map dir and .)")
	fs.Var(&a.configs, "build-config", "KEY=VALUE `file` such as .config, sdkconfig or a defines list (repeatable)")
	fs.Var(&a.defines, "define", "build parameter `KEY=VALUE` recorded for this SKU (repeatable)")
	return fs, a
}

func runScan(args []string) error {
	fs, a := scanFlags()
	if err := parseFlags(fs, "scan", args); err != nil {
		return err
	}
	if *a.mapPath == "" {
		return fmt.Errorf("--map is required (see 'silk help scan')")
	}
	m, err := mapfile.ParseFile(*a.mapPath)
	if err != nil {
		return err
	}
	contribs := m.Contributions()
	if len(contribs) == 0 {
		return fmt.Errorf("%s: no linked input sections found; is this a GNU ld map file?", *a.mapPath)
	}
	man, err := manifest.Load(*a.manPath)
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	idx, err := identify.LoadIndex(*a.idxPath, false)
	if err != nil {
		return fmt.Errorf("index: %w", err)
	}
	searchDirs := a.searchDirs
	if len(searchDirs) == 0 {
		searchDirs = multi{filepath.Dir(*a.mapPath), "."}
	}

	res, err := identify.Run(identify.Inputs{
		Contributions: contribs, Manifest: man, Index: idx, SearchDirs: searchDirs,
	})
	if err != nil {
		return err
	}

	params := map[string]string{}
	for _, c := range a.configs {
		if err := readKV(c, params); err != nil {
			return err
		}
	}
	for _, d := range a.defines {
		k, v, _ := strings.Cut(d, "=")
		params[k] = v
	}

	opts := cdx.Options{
		ProductName: man.Product.Name, ProductVersion: man.Product.Version,
		ProductSupplier: man.Product.Supplier, SKU: *a.sku, MapFile: *a.mapPath,
		BuildParams: params, ToolVersion: toolVersion,
	}
	if *a.product != "" {
		opts.ProductName = *a.product
	}
	if opts.ProductName == "" {
		opts.ProductName = strings.TrimSuffix(filepath.Base(*a.mapPath), filepath.Ext(*a.mapPath))
	}
	if *a.version != "" {
		opts.ProductVersion = *a.version
	}
	if *a.image != "" {
		b, err := os.ReadFile(*a.image)
		if err != nil {
			return err
		}
		opts.ImageSHA256 = identify.SHA256(b)
	}
	if err := cdx.Write(cdx.Build(res, opts), *a.out); err != nil {
		return err
	}
	return summarize(res, *a.strict)
}

// summarize prints a short report to stderr so stdout stays clean JSON.
func summarize(res *identify.Result, strict bool) error {
	w := os.Stderr
	fmt.Fprintf(w, "\n%-28s %-14s %-15s %10s  %s\n", "COMPONENT", "VERSION", "IDENTIFIED BY", "BYTES", "OBJECTS")
	gaps := 0
	for _, c := range res.Components {
		ver := c.Version
		if ver == "" {
			ver = "?"
			gaps++
		}
		fmt.Fprintf(w, "%-28s %-14s %-15s %10d  %d\n", c.Name, ver, c.Method, c.Size, len(c.Objects))
	}
	fmt.Fprintf(w, "%-28s %-14s %-15s %10d  %d\n", "(first-party code)", "", "", res.FirstPartySize, len(res.FirstParty))
	for _, warn := range res.Warnings {
		fmt.Fprintln(w, "warning:", warn)
	}
	if gaps > 0 {
		fmt.Fprintf(w, "\n%d component(s) without a version; they cannot be matched against vulnerability data. Pin them in silk.json or fingerprint the SDK with 'silk index'.\n", gaps)
		if strict {
			os.Exit(3)
		}
	}
	return nil
}

func readKV(path string, into map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") ||
			(strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#define ")) {
			continue
		}
		line = strings.TrimPrefix(line, "-D")
		line = strings.TrimPrefix(line, "#define ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			// "#define FOO 1" style
			if f := strings.Fields(line); len(f) >= 1 {
				k = f[0]
				v = strings.Join(f[1:], " ")
			}
		}
		into[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return sc.Err()
}

// ---------------------------------------------------------------- index

type indexArgs struct {
	out   *string
	entry identify.IndexEntry
}

func indexFlags() (*flag.FlagSet, *indexArgs) {
	fs := flag.NewFlagSet("index", flag.ContinueOnError)
	a := &indexArgs{}
	a.out = fs.String("o", "silk-index.json", "index `file` to create or extend")
	fs.StringVar(&a.entry.Name, "name", "", "component `name` (required)")
	fs.StringVar(&a.entry.Version, "version", "", "release `version` (required)")
	fs.StringVar(&a.entry.Supplier, "supplier", "", "supplier / vendor `name`")
	fs.StringVar(&a.entry.PURL, "purl", "", "package `URL`, e.g. pkg:generic/acme/acme-hal@2.4.0")
	fs.StringVar(&a.entry.CPE, "cpe", "", "CPE 2.3 `name`")
	fs.StringVar(&a.entry.License, "license", "", "SPDX license `id`")
	return fs, a
}

func runIndex(args []string) error {
	fs, a := indexFlags()
	if err := parseFlags(fs, "index", args); err != nil {
		return err
	}
	e := a.entry
	if e.Name == "" || e.Version == "" || fs.NArg() == 0 {
		return fmt.Errorf("need --name, --version and at least one .a file (see 'silk help index')")
	}
	idx, err := identify.LoadIndex(*a.out, true)
	if err != nil {
		return err
	}
	total := 0
	for _, path := range fs.Args() {
		n, err := idx.AddArchive(path, e)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintf(os.Stderr, "%s: %d new member fingerprints\n", path, n)
		total += n
	}
	if err := idx.Save(*a.out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s: %d entries (%d added)\n", *a.out, len(idx.Entries), total)
	return nil
}

// ---------------------------------------------------------------- diff

func diffFlags() (*flag.FlagSet, *bool) {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	return fs, fs.Bool("json", false, "machine-readable output")
}

func runDiff(args []string) error {
	fs, asJSON := diffFlags()
	pos, err := parseInterspersed(fs, "diff", args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return fmt.Errorf("need exactly two SBOM files (see 'silk help diff')")
	}
	a, err := cdx.Read(pos[0])
	if err != nil {
		return err
	}
	b, err := cdx.Read(pos[1])
	if err != nil {
		return err
	}
	r := diff.Compare(a, b, pos[0], pos[1])
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	r.WriteText(os.Stdout)
	return nil
}

// ---------------------------------------------------------------- flag helpers

// parseFlags parses flags and turns -h into the rich per-command help.
func parseFlags(fs *flag.FlagSet, name string, args []string) error {
	fs.SetOutput(new(strings.Builder)) // we print our own help
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			printCommandHelp(newUI(false), findCommand(name))
			os.Exit(0)
		}
		return fmt.Errorf("%w (see 'silk help %s')", err, name)
	}
	return nil
}

// parseInterspersed allows flags before and after positional arguments.
func parseInterspersed(fs *flag.FlagSet, name string, args []string) ([]string, error) {
	var pos []string
	for {
		if err := parseFlags(fs, name, args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}
