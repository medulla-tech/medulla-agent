#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Compile medulla.exe et medullaw.exe (x86-64) avec mingw-w64.
# Usage : build-launcher.sh <version> <dossier_sortie>
#   Prérequis Debian : apt install gcc-mingw-w64-x86-64
# CC / WINDRES peuvent être surchargés (ex. tests avec zig).
set -euo pipefail

VERSION="${1:?version}"
OUT="${2:?dossier de sortie}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CC="${CC:-x86_64-w64-mingw32-gcc}"
WINDRES="${WINDRES:-x86_64-w64-mingw32-windres}"
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT

# 5.6.6 -> 5,6,6,0 ; les parties non numériques sont ignorées
IFS=. read -r v1 v2 v3 v4 <<< "${VERSION//[^0-9.]/}"
printf '#define VER_STR "%s"\n#define VER_COMMA %d,%d,%d,%d\n' \
    "$VERSION" "${v1:-0}" "${v2:-0}" "${v3:-0}" "${v4:-0}" > "$BUILD/version.h"

mkdir -p "$OUT"
CFLAGS=(-O2 -s -municode -static -Wall -Wextra
        -fstack-protector-strong -D_FORTIFY_SOURCE=2
        -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va)

build() { # $1 nom, $2 options ressource+compilation, $3 options compilation seule
    local name="$1" defs="$2" ldextra="$3"
    # shellcheck disable=SC2086
    "$WINDRES" -I "$BUILD" -I "$HERE" -I "$HERE/.." $defs -O coff \
        -i "$HERE/medulla-launcher.rc" -o "$BUILD/$name.res"
    # shellcheck disable=SC2086
    "$CC" "${CFLAGS[@]}" $defs $ldextra -o "$OUT/$name.exe" \
        "$HERE/medulla-launcher.c" "$BUILD/$name.res" -ladvapi32
}

build medulla "" ""
build medullaw "-DMEDULLA_GUI" "-Wl,--subsystem,windows"
echo "Lanceurs compilés dans $OUT : medulla.exe medullaw.exe"
