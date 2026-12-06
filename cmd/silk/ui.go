package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// ui is a tiny terminal helper: colours when attached to a terminal,
// prompts that fall back to defaults on EOF (piped / non-interactive input).
type ui struct {
	in    *bufio.Reader
	out   io.Writer
	color bool
	yes   bool // accept all defaults without asking
}

func newUI(yes bool) *ui {
	return &ui{
		in:    bufio.NewReader(os.Stdin),
		out:   os.Stdout,
		color: isTerminal(os.Stdout) && os.Getenv("NO_COLOR") == "" && runtime.GOOS != "windows",
		yes:   yes,
	}
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func (u *ui) paint(code, s string) string {
	if !u.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (u *ui) bold(s string) string  { return u.paint("1", s) }
func (u *ui) dim(s string) string   { return u.paint("2", s) }
func (u *ui) green(s string) string { return u.paint("32", s) }
func (u *ui) yellow(s string) string {
	return u.paint("33", s)
}
func (u *ui) cyan(s string) string { return u.paint("36", s) }

func (u *ui) printf(format string, a ...any) { fmt.Fprintf(u.out, format, a...) }

func (u *ui) ok(format string, a ...any) {
	u.printf("%s %s\n", u.green("✓"), fmt.Sprintf(format, a...))
}
func (u *ui) warn(format string, a ...any) {
	u.printf("%s %s\n", u.yellow("!"), fmt.Sprintf(format, a...))
}
func (u *ui) step(format string, a ...any) {
	u.printf("%s %s\n", u.cyan("→"), fmt.Sprintf(format, a...))
}

func (u *ui) readLine() (string, bool) {
	line, err := u.in.ReadString('\n')
	if err != nil && line == "" {
		return "", false
	}
	return strings.TrimSpace(line), true
}

// confirm asks a yes/no question.
func (u *ui) confirm(question string, def bool) bool {
	hint := "[Y/n]"
	if !def {
		hint = "[y/N]"
	}
	if u.yes {
		u.printf("%s %s %s\n", question, u.dim(hint), u.dim(map[bool]string{true: "yes", false: "no"}[def]))
		return def
	}
	for {
		u.printf("%s %s ", question, u.dim(hint))
		s, ok := u.readLine()
		if !ok {
			u.printf("\n")
			return def
		}
		switch strings.ToLower(s) {
		case "":
			return def
		case "y", "yes", "j", "ja":
			return true
		case "n", "no", "nein":
			return false
		}
		u.warn("please answer y or n")
	}
}

// choose shows a numbered menu and returns the 0-based index.
func (u *ui) choose(question string, options []string, def int) int {
	u.printf("%s\n", u.bold(question))
	for i, o := range options {
		u.printf("  %s %s\n", u.cyan(strconv.Itoa(i+1)+")"), o)
	}
	if u.yes {
		u.printf("Choice %s %d\n", u.dim(fmt.Sprintf("[%d]", def+1)), def+1)
		return def
	}
	for {
		u.printf("Choice %s ", u.dim(fmt.Sprintf("[%d]", def+1)))
		s, ok := u.readLine()
		if !ok {
			u.printf("\n")
			return def
		}
		if s == "" {
			return def
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(options) {
			return n - 1
		}
		u.warn("please enter a number between 1 and %d", len(options))
	}
}

// ask reads free text with a default.
func (u *ui) ask(question, def string) string {
	if u.yes {
		u.printf("%s %s\n", question, u.dim(def))
		return def
	}
	u.printf("%s %s ", question, u.dim("["+def+"]"))
	s, ok := u.readLine()
	if !ok || s == "" {
		if !ok {
			u.printf("\n")
		}
		return def
	}
	return s
}
