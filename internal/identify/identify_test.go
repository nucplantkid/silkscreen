package identify

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nucplantkid/silkscreen/internal/manifest"
	"github.com/nucplantkid/silkscreen/internal/mapfile"
)

// buildArchive compiles C snippets into objects and archives them.
func buildArchive(t *testing.T, dir, lib string, srcs map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not installed")
	}
	var objs []string
	for name, src := range srcs {
		c := filepath.Join(dir, name+".c")
		o := filepath.Join(dir, name+".o")
		if err := os.WriteFile(c, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("gcc", "-c", "-O1", c, "-o", o).CombinedOutput(); err != nil {
			t.Fatalf("gcc: %v %s", err, out)
		}
		objs = append(objs, o)
	}
	a := filepath.Join(dir, lib)
	args := append([]string{"rcs", a}, objs...)
	if out, err := exec.Command("ar", args...).CombinedOutput(); err != nil {
		t.Fatalf("ar: %v %s", err, out)
	}
	return a
}

func contrib(archive string, members ...string) []mapfile.Contribution {
	var out []mapfile.Contribution
	for _, m := range members {
		out = append(out, mapfile.Contribution{File: archive + "(" + m + ")", Archive: archive, Member: m, Size: 16})
	}
	return out
}

func TestPipeline(t *testing.T) {
	dir := t.TempDir()
	zlib := buildArchive(t, dir, "libz.a", map[string]string{
		"deflate": `const char deflate_copyright[] = " deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler ";
		            int deflateInit_(void){return 0;}`,
		"inflate": `int inflateInit_(void){return 0;}`,
	})
	rtos := buildArchive(t, dir, "librtos.a", map[string]string{
		"tasks": `int xTaskCreate(void){return 0;} void vTaskStartScheduler(void){}`,
	})
	blob := buildArchive(t, dir, "libblob.a", map[string]string{"blob": `int blob_fn(void){return 1;}`})
	pinned := buildArchive(t, dir, "libpinned.a", map[string]string{"p": `int p_fn(void){return 1;}`})

	var cs []mapfile.Contribution
	cs = append(cs, contrib(zlib, "deflate.o", "inflate.o")...)
	cs = append(cs, contrib(rtos, "tasks.o")...)
	cs = append(cs, contrib(blob, "blob.o")...)
	cs = append(cs, contrib(pinned, "p.o")...)
	cs = append(cs, mapfile.Contribution{File: "src/main.o", Size: 100})

	mf := filepath.Join(dir, "silk.json")
	os.WriteFile(mf, []byte(`{"components":[{"match":["**/libpinned.a"],"name":"pinned","version":"9.9"}]}`), 0o644)
	man, err := manifest.Load(mf)
	if err != nil {
		t.Fatal(err)
	}

	res, err := Run(Inputs{Contributions: cs, Manifest: man, SearchDirs: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Component{}
	for _, c := range res.Components {
		got[c.Name] = c
	}
	if c := got["zlib"]; c.Version != "1.3.1" || c.Method != MethodVersionString || c.CPE == "" {
		t.Errorf("zlib: %+v", c)
	}
	if c := got["freertos-kernel"]; c.Version != "" || c.Method != MethodSymbols || c.CPE != "" {
		t.Errorf("freertos: %+v", c)
	}
	if c := got["blob"]; c.Method != MethodUnidentified {
		t.Errorf("blob: %+v", c)
	}
	if c := got["pinned"]; c.Version != "9.9" || c.Method != MethodManifest {
		t.Errorf("pinned: %+v", c)
	}
	if res.FirstPartySize != 100 {
		t.Errorf("first party size %d", res.FirstPartySize)
	}

	// Fingerprinting the blob turns it into an identified, versioned component.
	idx, _ := LoadIndex("", true)
	if _, err := idx.AddArchive(blob, IndexEntry{Name: "vendor-blob", Version: "1.2.0"}); err != nil {
		t.Fatal(err)
	}
	res, _ = Run(Inputs{Contributions: cs, Manifest: man, Index: idx, SearchDirs: []string{dir}})
	found := false
	for _, c := range res.Components {
		if c.Name == "vendor-blob" && c.Version == "1.2.0" && c.Method == MethodHashIndex {
			found = true
		}
	}
	if !found {
		t.Errorf("fingerprinted blob not identified: %+v", res.Components)
	}
}
