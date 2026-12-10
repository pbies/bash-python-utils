#!/usr/bin/env python3
# Rozszerza listę kandydatów na hasła do pliku .zip.
# Wejście: plik tekstowy, jedna fraza bazowa na linię.
# Wyjście: zmutowana lista (wariant wielkości liter, separatory,
#          leet, przyrostki/przedrostki liczbowe i znakowe, odwrócenie).
# Użycie: python3 expand_pwds.py pwds.txt pwds_expanded.txt

import sys
import itertools

# ---- konfiguracja mutacji (wyłącz, ustawiając False) ----
DO_CASE      = True
DO_SEP       = True
DO_LEET      = True
DO_NUM_SUF   = True
DO_NUM_PRE   = True
DO_SYM_SUF   = True
DO_SYM_PRE   = False
DO_REVERSE   = True
DO_NUM_SYM   = True   # kombinacja liczba+znak na końcu

# lata istotne dla tych filmów + zakres ogólny
YEARS = [str(y) for y in range(1990, 2027)]
NUM_SUFFIXES = ["", "1", "12", "123", "1234", "0", "00", "01", "007",
		"69", "69", "321", "11", "22", "99", "100", "666", "777"] + YEARS
NUM_PREFIXES = ["1", "123", "007", "0"]
SYM_SUFFIXES = ["!", "!!", "@", "#", "$", ".", "..", "...", "?", "*",
		"_", "-", "123!", "!@#"]
SYM_PREFIXES = ["!", "@", "#", "."]
SEPARATORS   = ["", " ", "_", "-", ".", "+"]

LEET_MAP = {
	"a": "@", "A": "@",
	"e": "3", "E": "3",
	"i": "1", "I": "1",
	"o": "0", "O": "0",
	"s": "5", "S": "5",
	"t": "7", "T": "7",
	"l": "1", "L": "1",
}

def case_variants(s):
	out = {s, s.lower(), s.upper()}
	out.add(s.title())
	if s:
		out.add(s[0].upper() + s[1:])
		out.add(s[0].lower() + s[1:])
	return out

def sep_variants(s):
	# podmienia istniejące separatory (spacja/_/-/./+) na każdy inny
	out = {s}
	marks = [" ", "_", "-", ".", "+"]
	if any(m in s for m in marks):
		# normalizacja do spacji, potem ponowny podział
		norm = s
		for m in marks:
			norm = norm.replace(m, " ")
		parts = [p for p in norm.split(" ") if p != ""]
		if len(parts) > 1:
			for sep in SEPARATORS:
				out.add(sep.join(parts))
	return out

def leet_variant(s):
	return "".join(LEET_MAP.get(ch, ch) for ch in s)

def mutate(base):
	results = set()
	cores = case_variants(base) if DO_CASE else {base}

	seps = set()
	for c in cores:
		seps |= sep_variants(c) if DO_SEP else {c}

	stage = set(seps)
	if DO_LEET:
		stage |= {leet_variant(x) for x in seps}

	for s in stage:
		results.add(s)
		if DO_REVERSE:
			results.add(s[::-1])
		if DO_NUM_SUF:
			for n in NUM_SUFFIXES:
				if n:
					results.add(s + n)
		if DO_NUM_PRE:
			for n in NUM_PREFIXES:
				results.add(n + s)
		if DO_SYM_SUF:
			for sym in SYM_SUFFIXES:
				results.add(s + sym)
		if DO_SYM_PRE:
			for sym in SYM_PREFIXES:
				results.add(sym + s)
		if DO_NUM_SYM:
			for n in ["1", "123", "2012", "2009"]:
				for sym in ["!", ".", "@"]:
					results.add(s + n + sym)
	return results

def main():
	if len(sys.argv) < 2:
		print("Użycie: python3 expand_pwds.py <wejscie> [wyjscie]", file=sys.stderr)
		sys.exit(1)
	inp = sys.argv[1]
	out = sys.argv[2] if len(sys.argv) > 2 else "pwds_expanded.txt"

	with open(inp, "r", encoding="utf-8") as f:
		bases = []
		seen_b = set()
		for line in f:
			b = line.strip()
			if b and b not in seen_b:
				seen_b.add(b)
				bases.append(b)

	allp = set()
	for b in bases:
		allp |= mutate(b)

	# krótsze hasła najpierw — zip zwykle ma ograniczenie długości i prostsze trafia szybciej
	ordered = sorted(allp, key=lambda x: (len(x), x))
	with open(out, "w", encoding="utf-8") as f:
		f.write("\n".join(ordered))
		f.write("\n")

	print(f"bazowych fraz: {len(bases)}")
	print(f"wygenerowanych kandydatów: {len(ordered)}")
	print(f"zapis: {out}")

if __name__ == "__main__":
	main()
