// Package ar reads Unix static library archives (.a) in GNU/SysV and BSD
// flavour, as written by GNU ar, llvm-ar and most embedded toolchains.
package ar

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Member is one file stored in an archive.
type Member struct {
	Name string
	Data []byte
}

var (
	magic     = []byte("!<arch>\n")
	thinMagic = []byte("!<thin>\n")
	// ErrThin is returned for thin archives, which only reference objects on disk.
	ErrThin = errors.New("thin archive: members are not embedded")
)

// ReadFile reads and parses an archive from disk.
func ReadFile(path string) ([]Member, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse parses archive bytes. Symbol tables and the long-name table are not
// returned as members.
func Parse(b []byte) ([]Member, error) {
	if bytes.HasPrefix(b, thinMagic) {
		return nil, ErrThin
	}
	if !bytes.HasPrefix(b, magic) {
		return nil, errors.New("not an ar archive")
	}
	var (
		members   []Member
		longNames []byte
	)
	off := len(magic)
	for off+60 <= len(b) {
		hdr := b[off : off+60]
		if hdr[58] != '`' || hdr[59] != '\n' {
			return members, fmt.Errorf("bad member header at offset %d", off)
		}
		rawName := strings.TrimRight(string(hdr[0:16]), " ")
		size, err := strconv.Atoi(strings.TrimSpace(string(hdr[48:58])))
		if err != nil || size < 0 || off+60+size > len(b) {
			return members, fmt.Errorf("bad member size at offset %d", off)
		}
		data := b[off+60 : off+60+size]
		off += 60 + size
		if size%2 == 1 {
			off++ // members are 2-byte aligned
		}

		name := rawName
		switch {
		case rawName == "/" || rawName == "/SYM64/" || rawName == "__.SYMDEF" || rawName == "__.SYMDEF SORTED":
			continue // symbol table
		case rawName == "//":
			longNames = data
			continue
		case strings.HasPrefix(rawName, "#1/"): // BSD: name stored before data
			n, err := strconv.Atoi(rawName[3:])
			if err != nil || n > len(data) {
				return members, fmt.Errorf("bad BSD name %q", rawName)
			}
			name = strings.TrimRight(string(data[:n]), "\x00")
			data = data[n:]
			if name == "__.SYMDEF" || name == "__.SYMDEF SORTED" {
				continue
			}
		case strings.HasPrefix(rawName, "/") && len(rawName) > 1: // GNU long name
			n, err := strconv.Atoi(rawName[1:])
			if err != nil || n >= len(longNames) {
				return members, fmt.Errorf("bad long name ref %q", rawName)
			}
			end := bytes.Index(longNames[n:], []byte("/\n"))
			if end < 0 {
				end = bytes.IndexByte(longNames[n:], '\n')
			}
			if end < 0 {
				end = len(longNames) - n
			}
			name = string(longNames[n : n+end])
		default:
			name = strings.TrimSuffix(rawName, "/")
		}
		members = append(members, Member{Name: name, Data: data})
	}
	return members, nil
}
