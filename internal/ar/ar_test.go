package ar

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func header(name string, size int) string {
	return fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "644", size)
}

func TestParseGNULongNames(t *testing.T) {
	long := "a_very_long_object_file_name.o/\n"
	b := "!<arch>\n" +
		header("/", 4) + "\x00\x00\x00\x00" +
		header("//", len(long)) + long +
		header("short.o/", 3) + "abc" + "\n" + // odd size -> padding byte
		header("/0", 2) + "xy"
	ms, err := Parse([]byte(b))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].Name != "short.o" || string(ms[0].Data) != "abc" ||
		ms[1].Name != "a_very_long_object_file_name.o" || string(ms[1].Data) != "xy" {
		t.Fatalf("unexpected members: %+v", ms)
	}
}

func TestParseBSD(t *testing.T) {
	b := "!<arch>\n" + header("#1/12", 12+2) + "bsd_named.o\x00" + "hi"
	ms, err := Parse([]byte(b))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].Name != "bsd_named.o" || string(ms[0].Data) != "hi" {
		t.Fatalf("unexpected: %+v", ms)
	}
}

// Cross-check against the system ar if available.
func TestAgainstSystemAr(t *testing.T) {
	if _, err := exec.LookPath("ar"); err != nil {
		t.Skip("ar not installed")
	}
	dir := t.TempDir()
	files := map[string]string{"one.o": "1111", "two_with_a_long_name_exceeding_16.o": "22"}
	for n, c := range files {
		os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644)
	}
	lib := filepath.Join(dir, "libx.a")
	cmd := exec.Command("ar", "rcs", lib, "one.o", "two_with_a_long_name_exceeding_16.o")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ar: %v %s", err, out)
	}
	ms, err := ReadFile(lib)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 {
		t.Fatalf("got %d members", len(ms))
	}
	for _, m := range ms {
		if files[m.Name] != string(m.Data) {
			t.Errorf("member %q: got %q", m.Name, m.Data)
		}
	}
}
