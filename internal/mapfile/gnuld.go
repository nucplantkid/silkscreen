// Package mapfile parses linker map files produced by GNU ld
// (arm-none-eabi-gcc, riscv-none-elf-gcc, host gcc, ...).
//
// It extracts which input files (loose object files and archive members)
// actually contributed bytes to allocatable output sections of the final
// image. That is the ground truth for "what shipped", independent of what
// the build system or a package manifest claims.
package mapfile

import (
	"bufio"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

// InputSection is one input section placed into the output image.
type InputSection struct {
	OutputSection string
	Name          string
	Addr          uint64
	Size          uint64
	File          string // raw file reference, e.g. "lib/libfoo.a(bar.o)" or "main.o"
}

// Inclusion records why the linker pulled a member out of an archive.
type Inclusion struct {
	Archive      string
	Member       string
	ReferencedBy string
	Symbol       string
}

// Map is the parsed content of a map file.
type Map struct {
	Sections   []InputSection
	Inclusions []Inclusion
	Loaded     []string // files from LOAD lines
}

// Contribution aggregates all input sections coming from one file.
type Contribution struct {
	File     string // raw reference as written in the map
	Archive  string // archive path if File is an archive member, else ""
	Member   string // member name if File is an archive member, else ""
	Size     uint64
	Sections []string
}

// SplitArchiveRef splits "path/libfoo.a(bar.o)" into ("path/libfoo.a", "bar.o").
// For a plain object file it returns ("", "").
func SplitArchiveRef(ref string) (archive, member string) {
	if !strings.HasSuffix(ref, ")") {
		return "", ""
	}
	i := strings.LastIndex(ref, "(")
	if i <= 0 {
		return "", ""
	}
	return ref[:i], ref[i+1 : len(ref)-1]
}

// nonImageSections are output sections that never end up in flash/RAM.
var nonImageSections = []string{
	".debug", ".comment", ".ARM.attributes", ".riscv.attributes",
	".stab", "/DISCARD/", ".gnu.attributes", ".gnu.build.attributes",
	".symtab", ".strtab", ".shstrtab",
}

// IsImageSection reports whether an output section contributes to the image.
func IsImageSection(name string) bool {
	for _, p := range nonImageSections {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

type state int

const (
	stPreamble state = iota
	stArchiveMembers
	stDiscarded
	stMemory
	stLinkerScript
	stOther
)

func parseHex(s string) (uint64, bool) {
	if !strings.HasPrefix(s, "0x") {
		return 0, false
	}
	v, err := strconv.ParseUint(s[2:], 16, 64)
	return v, err == nil
}

// ParseFile parses a GNU ld map file from disk.
func ParseFile(path string) (*Map, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}

// Parse parses a GNU ld map file.
func Parse(r io.Reader) (*Map, error) {
	m := &Map{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)

	st := stPreamble
	var (
		outSec        string // current output section
		pendingInput  string // input section name whose address line wrapped
		pendingMember string // archive member whose "referenced by" line wrapped
	)

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)

		// Section headers switch the parser state.
		switch {
		case strings.HasPrefix(line, "Archive member included"):
			st = stArchiveMembers
			continue
		case line == "Discarded input sections":
			st = stDiscarded
			continue
		case line == "Memory Configuration":
			st = stMemory
			continue
		case line == "Linker script and memory map":
			st = stLinkerScript
			continue
		case line == "Allocating common symbols" || line == "Cross Reference Table":
			st = stOther
			continue
		}
		if trimmed == "" {
			continue
		}

		switch st {
		case stArchiveMembers:
			// "libfoo.a(bar.o)    main.o (bar_func)"  or wrapped onto two lines.
			if line[0] != ' ' && line[0] != '\t' {
				fields := strings.Fields(line)
				pendingMember = fields[0]
				if len(fields) > 1 {
					m.addInclusion(pendingMember, strings.Join(fields[1:], " "))
					pendingMember = ""
				}
			} else if pendingMember != "" {
				m.addInclusion(pendingMember, trimmed)
				pendingMember = ""
			}

		case stLinkerScript:
			if strings.HasPrefix(line, "LOAD ") {
				m.Loaded = append(m.Loaded, strings.TrimSpace(line[5:]))
				continue
			}
			// Output section: starts in column 0.
			if line[0] != ' ' && line[0] != '\t' {
				f := strings.Fields(line)
				name := f[0]
				if strings.HasPrefix(name, "OUTPUT(") || name == "START" || name == "END" || strings.HasPrefix(name, "INPUT(") {
					continue
				}
				outSec = name
				pendingInput = ""
				continue
			}
			// Wrapped continuation of an input section: "   0xADDR 0xSIZE file"
			if pendingInput != "" {
				f := strings.Fields(line)
				if len(f) >= 3 {
					addr, ok1 := parseHex(f[0])
					size, ok2 := parseHex(f[1])
					if ok1 && ok2 {
						m.addSection(outSec, pendingInput, addr, size, strings.Join(f[2:], " "))
					}
				}
				pendingInput = ""
				continue
			}
			// Input section: exactly one leading space, not a pattern (*...) line.
			if len(line) > 1 && line[0] == ' ' && line[1] != ' ' && line[1] != '*' {
				f := strings.Fields(line)
				if len(f) == 1 {
					pendingInput = f[0]
					continue
				}
				if len(f) >= 4 {
					addr, ok1 := parseHex(f[1])
					size, ok2 := parseHex(f[2])
					if ok1 && ok2 {
						m.addSection(outSec, f[0], addr, size, strings.Join(f[3:], " "))
					}
				}
			}
		}
	}
	return m, sc.Err()
}

func (m *Map) addInclusion(member, rest string) {
	arc, mem := SplitArchiveRef(member)
	inc := Inclusion{Archive: arc, Member: mem, ReferencedBy: rest}
	// rest looks like "main.o (bar_func)"
	if i := strings.LastIndex(rest, " ("); i > 0 && strings.HasSuffix(rest, ")") {
		inc.ReferencedBy = rest[:i]
		inc.Symbol = rest[i+2 : len(rest)-1]
	}
	m.Inclusions = append(m.Inclusions, inc)
}

func (m *Map) addSection(out, name string, addr, size uint64, file string) {
	m.Sections = append(m.Sections, InputSection{
		OutputSection: out, Name: name, Addr: addr, Size: size, File: file,
	})
}

// Contributions returns every file that placed at least one byte into an
// image section, sorted by file reference.
func (m *Map) Contributions() []Contribution {
	byFile := map[string]*Contribution{}
	for _, s := range m.Sections {
		if s.Size == 0 || !IsImageSection(s.OutputSection) {
			continue
		}
		c, ok := byFile[s.File]
		if !ok {
			arc, mem := SplitArchiveRef(s.File)
			c = &Contribution{File: s.File, Archive: arc, Member: mem}
			byFile[s.File] = c
		}
		c.Size += s.Size
		c.Sections = append(c.Sections, s.Name)
	}
	out := make([]Contribution, 0, len(byFile))
	for _, c := range byFile {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}
