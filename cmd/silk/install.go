package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	rcBegin = "# >>> silkscreen installer >>>"
	rcEnd   = "# <<< silkscreen installer <<<"
)

type installArgs struct {
	dir         *string
	yes, noPath *bool
}

func installFlags() (*flag.FlagSet, *installArgs) {
	fset := flag.NewFlagSet("install", flag.ContinueOnError)
	a := &installArgs{}
	a.dir = fset.String("dir", "", "install `dir` (skips the location question)")
	a.yes = fset.Bool("yes", false, "accept all defaults, no questions (for scripts and CI)")
	a.noPath = fset.Bool("no-path", false, "do not modify shell profiles or the user PATH")
	return fset, a
}

func uninstallFlags() (*flag.FlagSet, *bool) {
	fset := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	return fset, fset.Bool("yes", false, "remove everything found without asking")
}

func exeName() string {
	if runtime.GOOS == "windows" {
		return "silk.exe"
	}
	return "silk"
}

// defaultDirs returns the per-user and the system-wide install directory.
func defaultDirs() (user, system string) {
	if runtime.GOOS == "windows" {
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			home, _ := os.UserHomeDir()
			local = filepath.Join(home, "AppData", "Local")
		}
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		return filepath.Join(local, "Programs", "Silkscreen"), filepath.Join(pf, "Silkscreen")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "bin"), "/usr/local/bin"
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, _ := os.UserHomeDir()
		if len(p) < 2 {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
}

// pretty shortens paths under the home directory to ~/...
func pretty(p string) string {
	home, err := os.UserHomeDir()
	if err == nil && home != "" && strings.HasPrefix(p, home+string(os.PathSeparator)) {
		return "~" + p[len(home):]
	}
	return p
}

func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func onPath(dir string) bool {
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if p != "" && samePath(expandHome(p), dir) {
			return true
		}
	}
	return false
}

func selfPath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p, nil
}

func installedVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "(unknown version)"
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "silk"))
}

// copyExecutable writes src to dst atomically (temp file + rename).
func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".silk-install-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil && runtime.GOOS != "windows" {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func runInstall(args []string) error {
	fset, a := installFlags()
	if err := parseFlags(fset, "install", args); err != nil {
		return err
	}
	u := newUI(*a.yes)
	self, err := selfPath()
	if err != nil {
		return err
	}

	u.printf("\n%s %s\n", u.bold("silk installer"), u.dim(toolVersion))
	u.printf("%s %s/%s, running from %s\n\n", u.dim("Detected"), runtime.GOOS, runtime.GOARCH, pretty(self))

	dir := *a.dir
	if dir == "" {
		userDir, sysDir := defaultDirs()
		sysHint := "needs sudo"
		if runtime.GOOS == "windows" {
			sysHint = "needs an Administrator terminal"
		}
		choice := u.choose("Where should Silkscreen be installed?", []string{
			fmt.Sprintf("Just for me   %-28s %s", pretty(userDir), u.dim("recommended, no admin rights")),
			fmt.Sprintf("All users     %-28s %s", sysDir, u.dim(sysHint)),
			"Custom directory",
			"Don't install, just show me how to use Silkscreen",
		}, 0)
		switch choice {
		case 0:
			dir = userDir
		case 1:
			dir = sysDir
		case 2:
			dir = u.ask("Directory:", pretty(userDir))
		case 3:
			u.printf("\n")
			showUsage(u)
			return nil
		}
		u.printf("\n")
	}
	dir, err = filepath.Abs(expandHome(dir))
	if err != nil {
		return err
	}
	target := filepath.Join(dir, exeName())

	if samePath(self, target) {
		u.ok("Silkscreen is already running from %s", pretty(target))
	} else {
		if _, err := os.Stat(target); err == nil {
			q := fmt.Sprintf("Silkscreen %s is already installed at %s. Replace it with %s?",
				installedVersion(target), pretty(target), toolVersion)
			if !u.confirm(q, true) {
				u.printf("Nothing changed.\n")
				return nil
			}
		}
		u.step("Copying to %s", pretty(target))
		err := os.MkdirAll(dir, 0o755)
		if err == nil {
			err = copyExecutable(self, target)
		}
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				u.warn("No permission to write to %s.", dir)
				if runtime.GOOS == "windows" {
					u.printf("  Open a terminal as Administrator and run:\n    %s install --dir \"%s\"\n", self, dir)
				} else {
					u.printf("  Run it with sudo:\n    sudo %s install --dir %s\n", self, dir)
				}
				u.printf("  Or install just for yourself:\n    %s install\n", self)
				return errors.New("installation aborted")
			}
			return err
		}
		u.ok("Installed Silkscreen %s", toolVersion)
	}

	pathChanged := false
	switch {
	case onPath(dir):
		u.ok("%s is already on your PATH", pretty(dir))
	case *a.noPath:
		u.warn("%s is not on your PATH (left unchanged because of --no-path)", pretty(dir))
	default:
		pathChanged = addToPath(u, dir)
	}

	u.printf("\n%s Silkscreen is ready.", u.green("✓"))
	if pathChanged {
		u.printf(" Open a new terminal, then try: %s\n", u.bold("silk version"))
	} else {
		u.printf(" Try: %s\n", u.bold("silk version"))
	}
	if u.yes {
		u.printf("Run %s for a walkthrough, %s for all options.\n", u.bold("silk examples"), u.bold("silk help"))
		return nil
	}
	u.printf("\n")
	showUsage(u)
	return nil
}

// showUsage offers the walkthrough and the full reference.
func showUsage(u *ui) {
	if u.confirm("Show quick-start examples?", true) {
		u.printf("\n")
		printExamples(u)
	}
	if u.confirm("Show all commands and options?", true) {
		u.printf("\n")
		printReference(u)
	}
	u.printf("\nHelp is always available with %s.\n", u.bold("silk help <command>"))
}

// ---------------------------------------------------------------- PATH handling

type shellProfile struct {
	file  string // profile to edit
	line  string // PATH line to add
	shell string
}

func profileFor(dir string) shellProfile {
	home, _ := os.UserHomeDir()
	shown := dir
	if strings.HasPrefix(dir, home+string(os.PathSeparator)) {
		shown = "$HOME" + dir[len(home):]
	}
	shell := filepath.Base(os.Getenv("SHELL"))
	switch shell {
	case "zsh":
		return shellProfile{filepath.Join(home, ".zshrc"), fmt.Sprintf(`export PATH="$PATH:%s"`, shown), shell}
	case "bash":
		f := ".bashrc"
		if runtime.GOOS == "darwin" {
			f = ".bash_profile"
		}
		return shellProfile{filepath.Join(home, f), fmt.Sprintf(`export PATH="$PATH:%s"`, shown), shell}
	case "fish":
		return shellProfile{filepath.Join(home, ".config", "fish", "config.fish"), fmt.Sprintf(`set -gx PATH $PATH "%s"`, shown), shell}
	default:
		return shellProfile{filepath.Join(home, ".profile"), fmt.Sprintf(`export PATH="$PATH:%s"`, shown), "sh"}
	}
}

// addToPath asks before touching anything. Returns true if PATH was changed.
func addToPath(u *ui, dir string) bool {
	u.warn("%s is not on your PATH yet.", pretty(dir))
	if runtime.GOOS == "windows" {
		if !u.confirm("Add it to your user PATH?", true) {
			u.printf("  Add it yourself: Settings → System → About → Advanced system settings → Environment Variables\n")
			return false
		}
		if err := windowsPath(dir, true); err != nil {
			u.warn("Could not update PATH automatically (%v).", err)
			u.printf("  Add %s to your user PATH via Environment Variables.\n", dir)
			return false
		}
		u.ok("Added to your user PATH")
		return true
	}

	p := profileFor(dir)
	if !u.confirm(fmt.Sprintf("Add it to %s?", pretty(p.file)), true) {
		u.printf("  Add this line to your shell profile yourself:\n    %s\n", p.line)
		return false
	}
	added, err := appendBlock(p.file, p.line)
	if err != nil {
		u.warn("Could not edit %s: %v", pretty(p.file), err)
		u.printf("  Add this line yourself:\n    %s\n", p.line)
		return false
	}
	if added {
		u.ok("Added to %s  %s", pretty(p.file), u.dim("(or run: source "+pretty(p.file)+")"))
	} else {
		u.ok("%s already contains the Silkscreen PATH entry", pretty(p.file))
	}
	return true
}

// appendBlock adds a marked block to a profile unless one is already there.
func appendBlock(file, line string) (bool, error) {
	old, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if strings.Contains(string(old), rcBegin) {
		if strings.Contains(string(old), rcBegin+"\n"+line+"\n") {
			return false, nil
		}
		// An entry for a different directory: replace it.
		if _, err := removeBlock(file); err != nil {
			return false, err
		}
		if old, err = os.ReadFile(file); err != nil {
			return false, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return false, err
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return false, err
	}
	defer f.Close()
	prefix := "\n"
	if len(old) == 0 || strings.HasSuffix(string(old), "\n\n") {
		prefix = ""
	} else if !strings.HasSuffix(string(old), "\n") {
		prefix = "\n\n"
	}
	_, err = fmt.Fprintf(f, "%s%s\n%s\n%s\n", prefix, rcBegin, line, rcEnd)
	return err == nil, err
}

// removeBlock deletes the marked block. Returns true if something was removed.
func removeBlock(file string) (bool, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	s := string(b)
	i := strings.Index(s, rcBegin)
	if i < 0 {
		return false, nil
	}
	j := strings.Index(s[i:], rcEnd)
	if j < 0 {
		return false, fmt.Errorf("found %q without end marker; edit it by hand", rcBegin)
	}
	end := i + j + len(rcEnd)
	if end < len(s) && s[end] == '\n' {
		end++
	}
	start := i
	if start > 0 && s[start-1] == '\n' && (start < 2 || s[start-2] == '\n') {
		start-- // drop the blank line we added before the block
	}
	return true, os.WriteFile(file, []byte(s[:start]+s[end:]), 0o644)
}

// windowsPath adds or removes dir from the per-user PATH via PowerShell.
func windowsPath(dir string, add bool) error {
	q := strings.ReplaceAll(dir, "'", "''")
	var script string
	if add {
		script = fmt.Sprintf(`$d='%s'; $p=[Environment]::GetEnvironmentVariable('Path','User'); `+
			`if(-not $p){$p=''}; if(-not (($p -split ';') -contains $d)){ `+
			`[Environment]::SetEnvironmentVariable('Path', (($p.TrimEnd(';') + ';' + $d).TrimStart(';')), 'User') }`, q)
	} else {
		script = fmt.Sprintf(`$d='%s'; $p=[Environment]::GetEnvironmentVariable('Path','User'); `+
			`if($p){ [Environment]::SetEnvironmentVariable('Path', (($p -split ';' | Where-Object { $_ -and $_ -ne $d }) -join ';'), 'User') }`, q)
	}
	return exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Run()
}

// ---------------------------------------------------------------- uninstall

func runUninstall(args []string) error {
	fset, yes := uninstallFlags()
	if err := parseFlags(fset, "uninstall", args); err != nil {
		return err
	}
	u := newUI(*yes)
	self, _ := selfPath()
	userDir, sysDir := defaultDirs()

	var found []string
	addFound := func(p string) {
		if p == "" {
			return
		}
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		} else {
			return
		}
		for _, f := range found {
			if samePath(f, p) {
				return
			}
		}
		found = append(found, p)
	}
	addFound(filepath.Join(userDir, exeName()))
	addFound(filepath.Join(sysDir, exeName()))
	if p, err := exec.LookPath("silk"); err == nil {
		addFound(p)
	}

	u.printf("\n%s\n\n", u.bold("silk uninstaller"))
	if len(found) == 0 {
		u.printf("No installed Silkscreen found in %s, %s or on your PATH.\n", pretty(userDir), sysDir)
	}
	for _, p := range found {
		if !u.confirm(fmt.Sprintf("Remove %s?", pretty(p)), true) {
			continue
		}
		if runtime.GOOS == "windows" && samePath(p, self) {
			u.warn("Windows cannot delete a running program. Delete %s after this command exits.", p)
			continue
		}
		if err := os.Remove(p); err != nil {
			if errors.Is(err, fs.ErrPermission) {
				u.warn("No permission to remove %s; try: sudo %s uninstall", p, self)
				continue
			}
			return err
		}
		u.ok("Removed %s", pretty(p))
	}

	if runtime.GOOS == "windows" {
		if u.confirm("Remove the Silkscreen directory from your user PATH?", true) {
			if err := windowsPath(userDir, false); err != nil {
				u.warn("Could not update PATH automatically (%v)", err)
			} else {
				u.ok("PATH updated")
			}
		}
		return nil
	}
	home, _ := os.UserHomeDir()
	for _, f := range []string{".bashrc", ".bash_profile", ".zshrc", ".profile", filepath.Join(".config", "fish", "config.fish")} {
		file := filepath.Join(home, f)
		b, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(b), rcBegin) {
			continue
		}
		if !u.confirm(fmt.Sprintf("Remove the Silkscreen PATH entry from %s?", pretty(file)), true) {
			continue
		}
		if _, err := removeBlock(file); err != nil {
			u.warn("%s: %v", pretty(file), err)
			continue
		}
		u.ok("Cleaned %s", pretty(file))
	}
	return nil
}
