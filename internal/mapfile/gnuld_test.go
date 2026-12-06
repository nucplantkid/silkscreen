package mapfile

import (
	"strings"
	"testing"
)

// Trimmed-down map in the format arm-none-eabi-ld writes, including
// wrapped lines for long section names and long archive paths.
const armMap = `Archive member included to satisfy reference by file (symbol)

../vendor/st/libstm32_hal.a(stm32f4xx_hal_uart.o)
                              build/main.o (HAL_UART_Init)
third_party/mbedtls/libmbedcrypto.a(sha256.o)
                              build/app_crypto.o (mbedtls_sha256)
/opt/gcc-arm/arm-none-eabi/lib/thumb/v7e-m/libc_nano.a(lib_a-memcpy.o)
                              build/main.o (memcpy)

Discarded input sections

 .text          0x00000000        0x0 build/main.o
 .text.unused_fn
                0x00000000       0x40 build/main.o

Memory Configuration

Name             Origin             Length             Attributes
FLASH            0x08000000         0x00100000         xr
RAM              0x20000000         0x00020000         xrw

Linker script and memory map

LOAD build/main.o
LOAD build/app_crypto.o
LOAD ../vendor/st/libstm32_hal.a
LOAD third_party/mbedtls/libmbedcrypto.a

.isr_vector     0x08000000      0x188
                0x08000000                . = ALIGN (0x4)
 *(.isr_vector)
 .isr_vector    0x08000000      0x188 build/startup.o
                0x08000000                g_pfnVectors

.text           0x08000188     0x1000
 *(.text)
 .text          0x08000188       0x80 build/main.o
                0x08000188                main
 .text.HAL_UART_Init
                0x08000208      0x120 ../vendor/st/libstm32_hal.a(stm32f4xx_hal_uart.o)
                0x08000208                HAL_UART_Init
 .text.mbedtls_sha256
                0x08000328      0x400 third_party/mbedtls/libmbedcrypto.a(sha256.o)
 .text.memcpy   0x08000728       0x20 /opt/gcc-arm/arm-none-eabi/lib/thumb/v7e-m/libc_nano.a(lib_a-memcpy.o)
 *fill*         0x08000748        0x8
 .text.empty    0x08000750        0x0 build/app_crypto.o

.data           0x20000000       0x10 load address 0x08001188
 .data.cfg      0x20000000       0x10 build/main.o

.debug_info     0x00000000     0x9000
 .debug_info    0x00000000     0x9000 build/app_crypto.o

/DISCARD/
 libc_nano.a(lib_a-abort.o)
OUTPUT(build/fw.elf elf32-littlearm)
`

func TestParseARMMap(t *testing.T) {
	m, err := Parse(strings.NewReader(armMap))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Inclusions) != 3 {
		t.Fatalf("inclusions: got %d want 3: %+v", len(m.Inclusions), m.Inclusions)
	}
	if inc := m.Inclusions[1]; inc.Archive != "third_party/mbedtls/libmbedcrypto.a" || inc.Member != "sha256.o" || inc.Symbol != "mbedtls_sha256" || inc.ReferencedBy != "build/app_crypto.o" {
		t.Errorf("unexpected inclusion: %+v", inc)
	}
	if len(m.Loaded) != 4 {
		t.Errorf("loaded: got %d", len(m.Loaded))
	}

	got := map[string]uint64{}
	for _, c := range m.Contributions() {
		got[c.File] = c.Size
	}
	want := map[string]uint64{
		"build/startup.o": 0x188,
		"build/main.o":    0x80 + 0x10,
		"../vendor/st/libstm32_hal.a(stm32f4xx_hal_uart.o)":                      0x120,
		"third_party/mbedtls/libmbedcrypto.a(sha256.o)":                          0x400,
		"/opt/gcc-arm/arm-none-eabi/lib/thumb/v7e-m/libc_nano.a(lib_a-memcpy.o)": 0x20,
	}
	for f, sz := range want {
		if got[f] != sz {
			t.Errorf("%s: size got %#x want %#x", f, got[f], sz)
		}
	}
	// Debug info, zero-size sections and discarded sections must not count.
	if _, ok := got["build/app_crypto.o"]; ok {
		t.Errorf("app_crypto.o only has debug/zero-size sections and must not be a contribution")
	}
	if len(got) != len(want) {
		t.Errorf("contributions: got %v", got)
	}
}

func TestSplitArchiveRef(t *testing.T) {
	a, m := SplitArchiveRef("lib/libfoo.a(bar.o)")
	if a != "lib/libfoo.a" || m != "bar.o" {
		t.Errorf("got %q %q", a, m)
	}
	if a, _ := SplitArchiveRef("main.o"); a != "" {
		t.Errorf("plain object misdetected as archive")
	}
}
