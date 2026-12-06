#!/bin/sh
# Builds two SKUs of a freestanding demo firmware with GNU toolchain map files.
# Works with host gcc; for real targets set CC=arm-none-eabi-gcc and adjust flags.
set -eu
cd "$(dirname "$0")"
CC=${CC:-gcc}
AR=${AR:-ar}
CFLAGS="-Os -ffreestanding -fno-builtin -ffunction-sections -fdata-sections -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables"

rm -rf build
mkdir -p build/obj/hal build/obj/mbedtls build/lib

# "Vendor blob": compiled once, as if received prebuilt from the chip vendor.
for f in vendor/acme_hal/*.c; do $CC $CFLAGS -c "$f" -o "build/obj/hal/$(basename "${f%.c}").o"; done
$AR rcs build/lib/libacme_hal.a build/obj/hal/*.o

for f in third_party/mbedtls/*.c; do $CC $CFLAGS -c "$f" -o "build/obj/mbedtls/$(basename "${f%.c}").o"; done
$AR rcs build/lib/libmbedtls.a build/obj/mbedtls/*.o

for sku in basic pro; do
  defs=""
  [ "$sku" = pro ] && defs="-DSKU_PRO=1"
  mkdir -p "build/$sku"
  $CC $CFLAGS $defs -c src/main.c -o "build/$sku/main.o"
  $CC -nostdlib -static -no-pie -Wl,--gc-sections -Wl,-e,_start \
      -Wl,-Map="build/$sku/app.map" -o "build/$sku/app.elf" \
      "build/$sku/main.o" -Lbuild/lib -lmbedtls -lacme_hal
  echo "$defs" > "build/$sku/defines.txt"
done
echo "built: build/basic/app.elf build/pro/app.elf (+ app.map)"
