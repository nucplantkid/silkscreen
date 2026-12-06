<img src="assets/logo.svg" alt="" width="64" height="64">

# Silkscreen: firmware SBOMs from the linker map

`silk` is the command-line tool of **Silkscreen**, the CI collector for the MVP. It reads the **GNU ld map file** of a firmware build and writes a **CycloneDX 1.6 SBOM per SKU**. The SBOM lists only the code that was actually linked into the image, down to the object file. The firmware never leaves the build machine; only the SBOM does.

It targets the three things generic SBOM tools handle badly in embedded work:

| Problem | How Silkscreen handles it |
|---|---|
| Non-standard binary layouts | It doesn't unpack images. It reads the linker's own record of what went where, so layout doesn't matter. |
| Unversioned static libraries | Tries, in order: manifest declaration → byte-exact **fingerprint index** of known SDK releases → version banner anywhere in the archive → exported-symbol signatures (name only) → reported as *unidentified*, with hashes. |
| SKU-specific conditional compilation | One SBOM per SKU, with the build parameters recorded. `silk diff` shows which **object files** of a shared component differ between SKUs. That is the input for per-SKU VEX ("SKU basic does not link `x509_crt.o`, not affected"). |

## Installation

No Go needed. The guided installer asks where to install (just for you, all users, or a custom directory), offers to add that directory to your PATH, then shows examples and the command reference.

```sh
# Linux / macOS, from the Silkscreen folder (uses the prebuilt binary in dist/)
sh install.sh

# Windows (PowerShell), from the Silkscreen folder
powershell -ExecutionPolicy Bypass -File .\install.ps1

# Once releases are published on GitHub
curl -fsSL https://raw.githubusercontent.com/nucplantkid/silkscreen/main/install.sh | sh
irm https://raw.githubusercontent.com/nucplantkid/silkscreen/main/install.ps1 | iex

# Already have the binary? Run the installer directly
./silk install            # guided
./silk install --yes      # unattended: ~/.local/bin, PATH entry added
silk uninstall            # removes the binary and the PATH entry again
```

The scripts verify each binary against `checksums.txt` before running it. Without a terminal (e.g. in CI), they install with the defaults.

**For Silkscreen developers (needs Go 1.21+):**

```sh
sh scripts/build-dist.sh 0.1.0     # rebuild dist/ for Linux, macOS, Windows (amd64/arm64) + checksums
SILK_FROM_SOURCE=1 sh install.sh  # install your working copy instead of dist/
```

**Releases:** `git tag v0.2.0 && git push --tags` triggers `.github/workflows/release.yml`. GoReleaser builds the same binaries, writes `checksums.txt` and signs it with Sigstore cosign, keyless. Install one-liners download from the latest GitHub release; set `SILK_REPO` to use a fork.

## Quick start

```sh
silk examples                       # walkthrough
silk help scan                      # options + examples for one command
sh examples/demo/demo.sh             # builds 2 demo SKUs with host gcc and runs everything
go test ./...
```

Demo output (step 4):

```
~ acme-hal                 same version 2.4.0, different code linked
      only in B: libacme_hal.a(hal_radio.o)
~ mbedtls                  same version 3.6.2, different code linked
      only in B: libmbedtls.a(ssl_tls.o)
      only in B: libmbedtls.a(x509_crt.o)
```

## Commands

```sh
# In the firmware build: add -Wl,-Map=build/app.map to the link flags, then
silk scan --map build/app.map --manifest silk.json --index sdk-index.json \
           --sku pro-eu --build-config build/.config --image build/app.elf -o pro-eu.cdx.json

# Once per vendor SDK release: fingerprint its prebuilt libraries
silk index -o sdk-index.json --name acme-hal --version 2.4.0 --supplier "ACME" path/to/libacme_hal.a

# Compare SKUs or releases
silk diff basic.cdx.json pro.cdx.json [--json]
```

`scan` writes JSON to `-o` (stdout by default) and a summary table to stderr. With `--strict`, it exits with code 3 if any component has no version, which is useful as a CI gate.

## silk.json (optional manifest)

```json
{
  "product": { "name": "acme-sensor-fw", "version": "1.4.0", "supplier": "Example Devices GmbH" },
  "components": [
    { "match": ["third_party/FreeRTOS-Kernel/**", "**/libfreertos.a"],
      "name": "freertos-kernel", "version": "11.1.0",
      "purl": "pkg:github/FreeRTOS/FreeRTOS-Kernel@11.1.0", "license": "MIT" }
  ]
}
```

Patterns match the paths as written in the map file (`**` crosses directories). Loose `.o` files that match no pattern count as first-party code.

## What's in the SBOM

- `metadata.component`: the firmware (type `firmware`), image SHA-256 and `silkscreen:sku`
- `metadata.properties`: `silkscreen:build:<KEY>` for every define or Kconfig value of this SKU, plus warnings
- per component: name, version, purl, CPE (only when the version is known), license, supplier
- `evidence.identity`: how it was identified and how confident the identification is
- `evidence.occurrences`: every linked object (`libmbedtls.a(ssl_tls.o)`)
- `silkscreen:object-sha256:*`: hash of each linked archive member

## Layout

```
cmd/silk            CLI: scan, index, diff, guided install/uninstall, help
internal/mapfile     GNU ld map parser (handles wrapped lines, ignores debug/discarded sections)
internal/ar          .a reader (GNU + BSD long names)
internal/identify    identification pipeline, fingerprint index, signatures.json
internal/manifest    silk.json + glob matching
internal/cdx         CycloneDX 1.6 writer/reader
internal/diff        SKU/release comparison
examples/demo        two-SKU demo with a stand-in TLS library and a "vendor blob"
```

## Known limits (next steps)

- Only GNU ld map files are supported. IAR (`.map`) and Keil/armlink (`--map` / `.htm`) parsers are the next ones to add, behind the same `Map` interface.
- With LTO, map entries point at `*.ltrans.o` files. Use the pre-LTO archive list (`-Wl,--trace`) or disable LTO for the map.
- Thin archives (`!<thin>`) are not hashed.
- `signatures.json` is a starter set. Check the CPE templates against NVD before relying on them for vulnerability matching.
- The output has not yet been validated against the official CycloneDX JSON schema. Add `cyclonedx-cli validate` to CI.

## License

[MIT](LICENSE)
