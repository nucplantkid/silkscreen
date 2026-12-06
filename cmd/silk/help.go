package main

import (
	"flag"
	"fmt"
	"strings"
)

type example struct{ desc, cmd string }

type command struct {
	name     string
	summary  string
	usage    string
	details  string
	flags    func() *flag.FlagSet
	examples []example
	run      func(args []string) error
}

var commands []*command

func init() {
	commands = []*command{
		{
			name:    "scan",
			summary: "Generate a CycloneDX SBOM for one SKU from a linker map file",
			usage:   "silk scan --map <file.map> [options]",
			details: "Reads the GNU ld map file of a firmware build and lists every third-party\n" +
				"component that was actually linked, down to the object file. Writes CycloneDX 1.6\n" +
				"JSON to -o (stdout by default) and a summary table to stderr.\n\n" +
				"Add this to your link flags first:  -Wl,-Map=build/app.map",
			flags: func() *flag.FlagSet { fs, _ := scanFlags(); return fs },
			examples: []example{
				{"Minimal: SBOM for the default build", "silk scan --map build/app.map -o app.cdx.json"},
				{"One SKU with manifest, SDK fingerprints and its build settings",
					"silk scan --map build/pro/app.map --manifest silk.json --index sdk-index.json \\\n" +
						"           --sku pro --build-config build/pro/.config --image build/pro/app.elf -o pro.cdx.json"},
				{"CI gate: fail when a component has no version", "silk scan --map build/app.map --strict -o app.cdx.json"},
			},
			run: runScan,
		},
		{
			name:    "index",
			summary: "Fingerprint a known SDK / vendor library release",
			usage:   "silk index --name <name> --version <ver> [options] <lib.a>...",
			details: "Hashes every object file inside the given static libraries and stores them\n" +
				"under one release name. Later scans recognise those objects byte-for-byte, which\n" +
				"identifies prebuilt vendor libraries that carry no version information.",
			flags: func() *flag.FlagSet { fs, _ := indexFlags(); return fs },
			examples: []example{
				{"Fingerprint a vendor HAL from the official SDK download",
					"silk index -o sdk-index.json --name acme-hal --version 2.4.0 \\\n" +
						"            --supplier \"ACME Semiconductors\" sdk/lib/libacme_hal.a"},
				{"Add several libraries of one release at once",
					"silk index -o sdk-index.json --name stm32cube-f4 --version 1.28.1 sdk/lib/*.a"},
			},
			run: runIndex,
		},
		{
			name:    "diff",
			summary: "Compare two SBOMs (two SKUs or two releases)",
			usage:   "silk diff <a.cdx.json> <b.cdx.json> [--json]",
			details: "Shows components that were added, removed or changed version, and for shared\n" +
				"components which object files are linked in only one of the two builds.",
			flags: func() *flag.FlagSet { fs, _ := diffFlags(); return fs },
			examples: []example{
				{"What does the pro SKU link that basic doesn't?", "silk diff basic.cdx.json pro.cdx.json"},
				{"Release-to-release comparison as JSON", "silk diff v1.3.cdx.json v1.4.cdx.json --json"},
			},
			run: runDiff,
		},
		{
			name:    "install",
			summary: "Install Silkscreen on this computer (guided)",
			usage:   "silk install [--dir <path>] [--yes] [--no-path]",
			details: "Copies this Silkscreen binary to a directory on your PATH. Asks whether to install\n" +
				"for your user only or for all users, offers to add the directory to your PATH,\n" +
				"then shows examples and the command reference.",
			flags: func() *flag.FlagSet { fs, _ := installFlags(); return fs },
			examples: []example{
				{"Guided installation", "./silk install"},
				{"Unattended (CI, scripts): install to ~/.local/bin with defaults", "./silk install --yes"},
				{"System-wide on Linux/macOS", "sudo ./silk install --dir /usr/local/bin --yes"},
			},
			run: runInstall,
		},
		{
			name:    "uninstall",
			summary: "Remove an installed Silkscreen and its PATH entry",
			usage:   "silk uninstall [--yes]",
			flags:   func() *flag.FlagSet { fs, _ := uninstallFlags(); return fs },
			run:     runUninstall,
		},
		{
			name:    "examples",
			summary: "Show a quick-start walkthrough",
			usage:   "silk examples",
			run:     func([]string) error { printExamples(newUI(false)); return nil },
		},
		{
			name:    "help",
			summary: "Show help for Silkscreen or one command",
			usage:   "silk help [command]",
			run:     runHelp,
		},
		{
			name:    "version",
			summary: "Print the version",
			usage:   "silk version",
			run:     func([]string) error { fmt.Println("silk", toolVersion); return nil },
		},
	}
}

func findCommand(name string) *command {
	for _, c := range commands {
		if c.name == name {
			return c
		}
	}
	return nil
}

func runHelp(args []string) error {
	u := newUI(false)
	if len(args) == 0 {
		printOverview(u)
		return nil
	}
	c := findCommand(args[0])
	if c == nil {
		return fmt.Errorf("no help for unknown command %q", args[0])
	}
	printCommandHelp(u, c)
	return nil
}

func printOverview(u *ui) {
	u.printf("%s %s — Silkscreen: firmware SBOMs from linker map files\n\n", u.bold("silk"), toolVersion)
	u.printf("%s\n  silk <command> [options]\n\n", u.bold("USAGE"))
	u.printf("%s\n", u.bold("COMMANDS"))
	for _, c := range commands {
		u.printf("  %-10s %s\n", u.cyan(c.name), c.summary)
	}
	u.printf("\nRun %s for options and examples of one command,\nor %s for a quick-start walkthrough.\n",
		u.bold("silk help <command>"), u.bold("silk examples"))
}

func printCommandHelp(u *ui, c *command) {
	u.printf("%s — %s\n\n", u.bold("silk "+c.name), c.summary)
	u.printf("%s\n  %s\n", u.bold("USAGE"), c.usage)
	if c.details != "" {
		u.printf("\n%s\n", indent(c.details, "  "))
	}
	if c.flags != nil {
		u.printf("\n%s\n", u.bold("OPTIONS"))
		printFlags(u, c.flags())
	}
	if len(c.examples) > 0 {
		u.printf("\n%s\n", u.bold("EXAMPLES"))
		for _, e := range c.examples {
			u.printf("  %s\n  %s\n\n", u.dim("# "+e.desc), e.cmd)
		}
	}
}

// printFlags renders flags as "  --name <type>   usage (default x)".
func printFlags(u *ui, fs *flag.FlagSet) {
	type row struct{ left, right string }
	var rows []row
	width := 0
	fs.VisitAll(func(f *flag.Flag) {
		name, usage := flag.UnquoteUsage(f)
		left := "--" + f.Name
		if len(f.Name) == 1 {
			left = "-" + f.Name
		}
		if name != "" {
			left += " <" + name + ">"
		}
		if f.DefValue != "" && f.DefValue != "false" {
			usage += u.dim(" (default " + f.DefValue + ")")
		}
		if len(left) > width {
			width = len(left)
		}
		rows = append(rows, row{left, usage})
	})
	for _, r := range rows {
		u.printf("  %s%s  %s\n", u.cyan(r.left), strings.Repeat(" ", width-len(r.left)), r.right)
	}
}

func printExamples(u *ui) {
	u.printf("%s\n\n", u.bold("Quick start"))
	steps := []example{
		{"1. Make your linker write a map file (GCC / arm-none-eabi-gcc)",
			"LDFLAGS += -Wl,-Map=build/app.map"},
		{"2. Generate an SBOM for the build",
			"silk scan --map build/app.map -o app.cdx.json"},
		{"3. Declare components Silkscreen cannot identify (optional) in silk.json",
			`{ "product":    { "name": "my-device-fw", "version": "1.0.0" },
  "components": [ { "match": ["**/libvendor_hal.a"], "name": "vendor-hal", "version": "2.4.0" } ] }`},
		{"4. Or fingerprint the vendor SDK once, then scan with the index",
			"silk index -o sdk-index.json --name vendor-hal --version 2.4.0 sdk/lib/libvendor_hal.a\n" +
				"silk scan --map build/app.map --manifest silk.json --index sdk-index.json -o app.cdx.json"},
		{"5. One SBOM per SKU, then compare them",
			"silk scan --map build/basic/app.map --sku basic -o basic.cdx.json\n" +
				"silk scan --map build/pro/app.map   --sku pro   -o pro.cdx.json\n" +
				"silk diff basic.cdx.json pro.cdx.json"},
	}
	for _, s := range steps {
		u.printf("%s\n%s\n\n", u.bold(s.desc), indent(s.cmd, "  "))
	}
}

func printReference(u *ui) {
	u.printf("%s\n\n", u.bold("Command reference"))
	for _, c := range commands {
		if c.flags == nil || c.name == "uninstall" {
			continue
		}
		u.printf("%s\n", u.cyan(c.usage))
		printFlags(u, c.flags())
		u.printf("\n")
	}
	u.printf("Other commands: %s\n", "examples, help <command>, version, uninstall")
}

func indent(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}
