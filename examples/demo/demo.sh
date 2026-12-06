#!/bin/sh
# End-to-end demo: build two SKUs, generate SBOMs, fingerprint the vendor blob,
# and show what differs between the SKUs.
set -eu
cd "$(dirname "$0")"
SILK=${SILK:-../../bin/silk}

./build.sh

echo "\n== 1. Scan without any knowledge of the vendor HAL"
$SILK scan --map build/pro/app.map --manifest silk.json --sku pro -o build/pro.cdx.json

echo "\n== 2. Fingerprint the vendor's HAL release once (normally from the official SDK download)"
rm -f build/sdk-index.json
$SILK index -o build/sdk-index.json --name acme-hal --version 2.4.0 \
  --supplier "ACME Semiconductors" --purl "pkg:generic/acme/acme-hal@2.4.0" build/lib/libacme_hal.a

echo "\n== 3. Scan both SKUs with the index"
for sku in basic pro; do
  $SILK scan --map build/$sku/app.map --manifest silk.json --index build/sdk-index.json \
    --sku $sku --build-config build/$sku/defines.txt --image build/$sku/app.elf \
    -o build/$sku.cdx.json
done

echo "\n== 4. What differs between the SKUs?"
$SILK diff build/basic.cdx.json build/pro.cdx.json
