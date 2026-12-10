#!/usr/bin/env python3

# Export PuTTY saved sessions from the Windows registry.
# Output:
#   putty_sessions.txt  - human-readable blocks, one per session
#   putty_sessions.csv  - one row per session (for import/spreadsheet)
#   putty_ssh_config    - OpenSSH config format (importable by most SSH clients)

import csv
import sys
import winreg
from urllib.parse import unquote

try:
	from tqdm import tqdm
except ImportError:
	tqdm = None

SESSIONS_KEY = r"Software\SimonTatham\PuTTY\Sessions"
TXT_OUT = "putty_sessions.txt"
CSV_OUT = "putty_sessions.csv"
SSH_OUT = "putty_ssh_config"

# Fields worth carrying over to another client
FIELDS = [
	"HostName",
	"PortNumber",
	"Protocol",
	"UserName",
	"PublicKeyFile",
	"DetachedCertificate",
	"ProxyMethod",
	"ProxyHost",
	"ProxyPort",
	"ProxyUsername",
	"ProxyTelnetCommand",
	"PortForwardings",
	"AgentFwd",
	"X11Forward",
	"Compression",
	"RemoteCommand",
	"TerminalType",
	"LineCodePage",
	"PingInterval",
	"PingIntervalSecs",
	"TCPKeepalives",
]

PROXY_TYPES = {0: "none", 1: "socks4", 2: "socks5", 3: "http", 4: "telnet", 5: "local", 6: "ssh"}


def read_values(key):
	# Read all values of a registry key into a dict
	values = {}
	i = 0
	while True:
		try:
			name, data, _ = winreg.EnumValue(key, i)
		except OSError:
			break
		values[name] = data
		i += 1
	return values


def list_sessions():
	try:
		root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, SESSIONS_KEY)
	except FileNotFoundError:
		print(f"Registry key not found: HKCU\\{SESSIONS_KEY}", file=sys.stderr)
		sys.exit(1)
	names = []
	i = 0
	while True:
		try:
			names.append(winreg.EnumKey(root, i))
		except OSError:
			break
		i += 1
	return root, names


def forwardings(raw):
	# PuTTY format: "L8080=host:80,R2222=localhost:22,D1080"
	out = []
	for item in str(raw or "").split(","):
		item = item.strip()
		if not item:
			continue
		kind = item[0]
		rest = item[1:]
		if kind in "46":
			kind = rest[0]
			rest = rest[1:]
		if "=" in rest:
			src, dst = rest.split("=", 1)
		else:
			src, dst = rest, ""
		out.append((kind, src, dst.replace(":", " ", 1) if dst else ""))
	return out


def ssh_config_block(alias, v):
	lines = [f"Host {alias.replace(' ', '_')}"]
	lines.append(f"\tHostName {v.get('HostName', '')}")
	if v.get("PortNumber") not in (None, "", 22):
		lines.append(f"\tPort {v['PortNumber']}")
	if v.get("UserName"):
		lines.append(f"\tUser {v['UserName']}")
	if v.get("PublicKeyFile"):
		lines.append(f"\t# PuTTY key (.ppk) - convert with puttygen to OpenSSH format")
		lines.append(f"\tIdentityFile \"{v['PublicKeyFile']}\"")
	if v.get("AgentFwd") == 1:
		lines.append("\tForwardAgent yes")
	if v.get("X11Forward") == 1:
		lines.append("\tForwardX11 yes")
	if v.get("Compression") == 1:
		lines.append("\tCompression yes")
	ping = v.get("PingIntervalSecs") or v.get("PingInterval")
	if ping:
		lines.append(f"\tServerAliveInterval {ping}")
	if v.get("RemoteCommand"):
		lines.append(f"\tRemoteCommand {v['RemoteCommand']}")
		lines.append("\tRequestTTY yes")
	for kind, src, dst in forwardings(v.get("PortForwardings")):
		if kind == "L":
			lines.append(f"\tLocalForward {src} {dst}")
		elif kind == "R":
			lines.append(f"\tRemoteForward {src} {dst}")
		elif kind == "D":
			lines.append(f"\tDynamicForward {src}")
	proxy = PROXY_TYPES.get(v.get("ProxyMethod", 0), "none")
	if proxy != "none" and v.get("ProxyHost"):
		lines.append(f"\t# Proxy in PuTTY: {proxy} {v['ProxyHost']}:{v.get('ProxyPort', '')}")
	return "\n".join(lines) + "\n\n"


def main():
	root, names = list_sessions()
	iterator = tqdm(names, unit="session") if tqdm else names

	count = 0
	with open(TXT_OUT, "w", encoding="utf-8") as ftxt, \
		open(CSV_OUT, "w", encoding="utf-8-sig", newline="") as fcsv, \
		open(SSH_OUT, "w", encoding="utf-8") as fssh:

		writer = csv.writer(fcsv)
		writer.writerow(["SessionName"] + FIELDS)

		for n, raw_name in enumerate(iterator, 1):
			name = unquote(raw_name)
			with winreg.OpenKey(root, raw_name) as k:
				v = read_values(k)

			# Skip empty template session with no host
			if name == "Default Settings" and not v.get("HostName"):
				continue

			if "ProxyMethod" in v:
				v["ProxyMethod"] = PROXY_TYPES.get(v["ProxyMethod"], v["ProxyMethod"])

			ftxt.write(f"[{name}]\n")
			for f in FIELDS:
				val = v.get(f)
				if val not in (None, "", 0) or f in ("HostName", "PortNumber", "Protocol", "UserName"):
					ftxt.write(f"  {f:<20} {val if val is not None else ''}\n")
			ftxt.write("\n")

			writer.writerow([name] + ["" if v.get(f) is None else v.get(f) for f in FIELDS])

			if str(v.get("Protocol", "ssh")).lower() == "ssh":
				v_ssh = dict(v)
				v_ssh["ProxyMethod"] = {b: a for a, b in PROXY_TYPES.items()}.get(v.get("ProxyMethod"), 0)
				fssh.write(ssh_config_block(name, v_ssh))

			count += 1
			if not tqdm:
				print(f"\r{n}/{len(names)} sessions", end="", file=sys.stderr)

	winreg.CloseKey(root)
	if not tqdm:
		print(file=sys.stderr)
	print(f"Exported {count} sessions -> {TXT_OUT}, {CSV_OUT}, {SSH_OUT}")
	print('\a', end='', file=sys.stderr)


if __name__ == "__main__":
	main()
