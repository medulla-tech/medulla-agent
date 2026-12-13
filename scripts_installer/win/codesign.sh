#!/bin/bash
# SPDX-FileCopyrightText: 2026 NATSU SAS (Medulla-Tech)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Signature Authenticode des binaires Windows de Medulla (lanceurs, installeur,
# désinstalleur, scripts PowerShell) avec le certificat EV NATSU SAS.
#
#   codesign.sh fichier [fichier...]
#
# Configuration : fichier désigné par $CODESIGN_CONF (défaut /etc/medulla/codesign.conf).
# Sans configuration, le script ne fait rien et sort en 0 : une construction
# hors de la chaîne officielle reste possible, mais non signée.
#
# Variables du fichier de configuration :
#   CODESIGN_CERT           chaîne de certificats PEM (certificat NATSU SAS + intermédiaires)
#   --- clé sur token matériel ou DigiCert KeyLocker (cas du certificat EV) ---
#   CODESIGN_PKCS11_MODULE  module PKCS#11 (ex. /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so,
#                           ou smpkcs11.so pour KeyLocker)
#   CODESIGN_PKCS11_ENGINE  (facultatif) moteur OpenSSL PKCS#11 si osslsigncode < 2.8
#   CODESIGN_KEY            URI de la clé, ex. "pkcs11:object=NATSU;type=private"
#   CODESIGN_PIN_FILE       (facultatif) fichier contenant le PIN, droits 0600
#   --- ou, uniquement pour les tests ---
#   CODESIGN_PFX / CODESIGN_PFX_PASS_FILE
#   --- commun ---
#   CODESIGN_TIMESTAMP      défaut http://timestamp.digicert.com
#   CODESIGN_URL            défaut https://www.medulla-tech.io
#
# La clé privée ne doit jamais être copiée sur les serveurs des clients.
set -euo pipefail

CONF="${CODESIGN_CONF:-/etc/medulla/codesign.conf}"
if [ ! -r "$CONF" ]; then
    echo "codesign: pas de configuration ($CONF), fichiers laissés non signés" >&2
    exit 0
fi
# shellcheck disable=SC1090
. "$CONF"

command -v osslsigncode >/dev/null || {
    echo "codesign: osslsigncode absent (apt install osslsigncode)" >&2
    exit 1
}
: "${CODESIGN_CERT:?CODESIGN_CERT manquant dans $CONF}"
TS="${CODESIGN_TIMESTAMP:-http://timestamp.digicert.com}"
URL="${CODESIGN_URL:-https://www.medulla-tech.io}"

key_args=()
if [ -n "${CODESIGN_PKCS11_MODULE:-}" ]; then
    : "${CODESIGN_KEY:?CODESIGN_KEY manquant dans $CONF}"
    key_args+=(-pkcs11module "$CODESIGN_PKCS11_MODULE" -key "$CODESIGN_KEY" -certs "$CODESIGN_CERT")
    [ -n "${CODESIGN_PKCS11_ENGINE:-}" ] && key_args+=(-pkcs11engine "$CODESIGN_PKCS11_ENGINE")
    [ -n "${CODESIGN_PIN_FILE:-}" ] && key_args+=(-readpass "$CODESIGN_PIN_FILE")
elif [ -n "${CODESIGN_PFX:-}" ]; then
    key_args+=(-pkcs12 "$CODESIGN_PFX")
    [ -n "${CODESIGN_PFX_PASS_FILE:-}" ] && key_args+=(-readpass "$CODESIGN_PFX_PASS_FILE")
else
    echo "codesign: ni CODESIGN_PKCS11_MODULE ni CODESIGN_PFX dans $CONF" >&2
    exit 1
fi

for f in "$@"; do
    [ -f "$f" ] || { echo "codesign: $f introuvable" >&2; exit 1; }
    tmp="$(mktemp "${f}.signing.XXXXXX")"
    osslsigncode sign "${key_args[@]}" -h sha256 \
        -n "Medulla" -i "$URL" -ts "$TS" \
        -in "$f" -out "$tmp" >/dev/null
    mv -f "$tmp" "$f"
    echo "codesign: signé $f"
done
