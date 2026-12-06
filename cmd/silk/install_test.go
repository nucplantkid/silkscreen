package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfileBlock(t *testing.T) {
	rc := filepath.Join(t.TempDir(), ".bashrc")
	orig := "alias ll='ls -l'\n"
	os.WriteFile(rc, []byte(orig), 0o644)

	added, err := appendBlock(rc, `export PATH="$PATH:$HOME/.local/bin"`)
	if err != nil || !added {
		t.Fatalf("append: %v %v", added, err)
	}
	// Same line again: no duplicate.
	if added, _ := appendBlock(rc, `export PATH="$PATH:$HOME/.local/bin"`); added {
		t.Fatal("block added twice")
	}
	// Different directory: block is replaced, not duplicated.
	if added, _ := appendBlock(rc, `export PATH="$PATH:/opt/silk"`); !added {
		t.Fatal("changed dir not written")
	}
	b, _ := os.ReadFile(rc)
	if strings.Count(string(b), rcBegin) != 1 || !strings.Contains(string(b), "/opt/silk") || strings.Contains(string(b), ".local/bin") {
		t.Fatalf("unexpected profile:\n%s", b)
	}

	if removed, err := removeBlock(rc); err != nil || !removed {
		t.Fatalf("remove: %v %v", removed, err)
	}
	b, _ = os.ReadFile(rc)
	if string(b) != orig {
		t.Fatalf("profile not restored exactly:\n%q", b)
	}
}

func TestOnPathAndExpand(t *testing.T) {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".local", "bin")
	t.Setenv("PATH", "/usr/bin"+string(os.PathListSeparator)+"~/.local/bin")
	if !onPath(dir) {
		t.Error("~ in PATH entry not expanded")
	}
	if onPath("/nowhere") {
		t.Error("false positive")
	}
}
