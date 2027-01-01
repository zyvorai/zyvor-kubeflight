#!/bin/sh
# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# Update the installed env file without losing what is already in it. Run as root on the host.
#   merge-env.sh <installed-env> <new-settings> <output>
# Settings in <new-settings> replace the installed ones; every other line is kept.
# A KUBEFLIGHT_API_TOKEN is generated when neither file has one.
set -eu
installed=$1 new=$2 out=$3
umask 077
: > "$out"
if [ -e "$installed" ]; then
    awk 'NR == FNR { if (match($0, /^[A-Za-z_][A-Za-z0-9_]*=/)) set[substr($0, 1, RLENGTH)] = 1; next }
         { if (match($0, /^[A-Za-z_][A-Za-z0-9_]*=/) && substr($0, 1, RLENGTH) in set) next; print }' \
        "$new" "$installed" > "$out"
fi
cat "$new" >> "$out"
if ! grep -q '^KUBEFLIGHT_API_TOKEN=.' "$out"; then
    token=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    [ -n "$token" ]
    printf 'KUBEFLIGHT_API_TOKEN=%s\n' "$token" >> "$out"
fi
