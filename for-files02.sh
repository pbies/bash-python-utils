#!/usr/bin/env bash
set -euo pipefail

script_name="$(basename "$0")"

for file in *; do
	[ -f "$file" ] || continue
	[ "$file" = "$script_name" ] && continue
	case "$file" in
		*.txt) continue ;;
	esac
	echo "$file"
	./electrum-wallet-export01.py -p qq "$file" > "${file}.txt"
done