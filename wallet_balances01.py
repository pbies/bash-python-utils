#!/usr/bin/env python3

# Reports balances of Bitcoin Core wallet .dat files (Berkeley DB) using the chainstate LevelDB.
# Wallets are opened read-only. The chainstate directory is never written to: every worker opens
# a temporary directory with symlinks to the live .ldb files and private copies of the small files.
# No private keys are printed or saved.
#
# Linux / WSL2:
#   sudo apt install libdb-dev libleveldb-dev python3-dev build-essential
#   pip install bsddb3 plyvel tqdm pycryptodome
#
# Usage:
#   ./wallet_balances.py WALLET_DIR --chainstate /mnt/d/Bitcoin/chainstate
#   ./wallet_balances.py WALLET_DIR                (inventory only, no balances)

import argparse
import csv
import fcntl
import hashlib
import mmap
import multiprocessing as mp
import os
import pickle
import re
import shutil
import signal
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

from tqdm import tqdm

COIN = 100_000_000
RANGES = 1024
# Seconds allowed for libdb per file, plus one second per MB. Damaged files can loop forever.
PARSE_TIMEOUT = 10
CLASSES = ('key', 'script', 'watch')

BDB_MAGIC = (b'\x62\x31\x05\x00', b'\x00\x05\x31\x62')
SQLITE_MAGIC = b'SQLite format 3\x00'
OBFUSCATE_KEY = b'\x0e\x00obfuscate_key'

RAW_KEY_RE = re.compile(rb'(?:\x03|\x04c|\x04w)key(?:\x21([\x02\x03].{32})|\x41(\x04.{64}))', re.DOTALL)
RAW_WATCH_RE = re.compile(rb'\x06watchs([\x01-\xfc])', re.DOTALL)

B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

g_targets = {}
g_db = None
g_error = ''
g_xor = b''
g_masks = {}


# ---------- hashing and addresses ----------

def sha256(b):
	return hashlib.sha256(b).digest()


try:
	hashlib.new('ripemd160')

	def hash160(b):
		return hashlib.new('ripemd160', sha256(b)).digest()
except ValueError:
	from Crypto.Hash import RIPEMD160

	def hash160(b):
		return RIPEMD160.new(sha256(b)).digest()


def b58check(payload):
	raw = payload + sha256(sha256(payload))[:4]
	n = int.from_bytes(raw, 'big')
	s = ''
	while n:
		n, r = divmod(n, 58)
		s = B58[r] + s
	return '1' * (len(raw) - len(raw.lstrip(b'\0'))) + s


def segwit_address(version, program, hrp='bc'):
	data = [version]
	acc = bits = 0
	for byte in program:
		acc = (acc << 8) | byte
		bits += 8
		while bits >= 5:
			bits -= 5
			data.append((acc >> bits) & 31)
	if bits:
		data.append((acc << (5 - bits)) & 31)
	chk = 1
	for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data + [0] * 6:
		top = chk >> 25
		chk = (chk & 0x1ffffff) << 5 ^ v
		for i, gen in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
			if (top >> i) & 1:
				chk ^= gen
	chk ^= 0x2bc830a3 if version else 1
	data += [(chk >> 5 * (5 - i)) & 31 for i in range(6)]
	return hrp + '1' + ''.join(B32[d] for d in data)


def script_address(s):
	n = len(s)
	if n == 25 and s[:3] == b'\x76\xa9\x14' and s[23:] == b'\x88\xac':
		return b58check(b'\x00' + s[3:23])
	if n == 23 and s[:2] == b'\xa9\x14' and s[22] == 0x87:
		return b58check(b'\x05' + s[2:22])
	if 4 <= n <= 42 and (s[0] == 0 or 0x51 <= s[0] <= 0x60) and s[1] == n - 2:
		return segwit_address(s[0] and s[0] - 0x50, s[2:])
	if n in (35, 67) and s[0] == n - 2 and s[-1] == 0xac:
		return 'P2PK:' + s[1:-1].hex()
	return 'SCRIPT:' + s.hex()


# ---------- script construction ----------

def key_scripts(pub):
	h = hash160(pub)
	yield b'\x76\xa9\x14' + h + b'\x88\xac'
	yield bytes([len(pub)]) + pub + b'\xac'
	if len(pub) == 33:
		wpkh = b'\x00\x14' + h
		yield wpkh
		yield b'\xa9\x14' + hash160(wpkh) + b'\x87'


def redeem_scripts(redeem):
	yield b'\xa9\x14' + hash160(redeem) + b'\x87'
	wsh = b'\x00\x20' + sha256(redeem)
	yield wsh
	yield b'\xa9\x14' + hash160(wsh) + b'\x87'


# ---------- Bitcoin Core serialization ----------

def read_varstr(b, pos=0):
	n = b[pos]
	pos += 1
	if n >= 253:
		size = {253: 2, 254: 4, 255: 8}[n]
		n = int.from_bytes(b[pos:pos + size], 'little')
		pos += size
	if pos + n > len(b):
		raise ValueError('truncated record')
	return b[pos:pos + n], pos + n


def write_varint(n):
	out = [n & 0x7f]
	while n > 0x7f:
		n = (n >> 7) - 1
		out.append((n & 0x7f) | 0x80)
	return bytes(reversed(out))


def read_varint(b, pos):
	n = 0
	while True:
		c = b[pos]
		pos += 1
		n = (n << 7) | (c & 0x7f)
		if not c & 0x80:
			return n, pos
		n += 1


def compress_script(s):
	# The same form in which chainstate stores scriptPubKeys.
	n = len(s)
	if n == 25 and s[:3] == b'\x76\xa9\x14' and s[23:] == b'\x88\xac':
		return b'\x00' + s[3:23]
	if n == 23 and s[:2] == b'\xa9\x14' and s[22] == 0x87:
		return b'\x01' + s[2:22]
	if n == 35 and s[0] == 33 and s[1] in (2, 3) and s[34] == 0xac:
		return s[1:34]
	if n == 67 and s[0] == 65 and s[1] == 4 and s[66] == 0xac:
		return bytes([4 | (s[65] & 1)]) + s[2:34]
	return write_varint(n + 6) + s


def decompress_amount(x):
	if x == 0:
		return 0
	x -= 1
	e = x % 10
	x //= 10
	if e < 9:
		d = x % 9 + 1
		n = x // 9 * 10 + d
	else:
		n = x + 1
	return n * 10 ** e


# ---------- wallet parsing ----------

def parse_bdb(path):
	from bsddb3 import db
	pubs, redeems, watch = set(), set(), set()
	encrypted = False
	bad = 0
	d = db.DB()
	d.open(path, dbname='main', dbtype=db.DB_BTREE, flags=db.DB_RDONLY)
	cur = d.cursor()
	rec = cur.first()
	while rec:
		k, v = rec
		try:
			kind, pos = read_varstr(k)
			if kind in (b'key', b'ckey', b'wkey'):
				pub, _ = read_varstr(k, pos)
				if len(pub) in (33, 65):
					pubs.add(pub)
				else:
					bad += 1
			elif kind == b'cscript':
				redeems.add(read_varstr(v)[0])
			elif kind == b'watchs':
				watch.add(read_varstr(k, pos)[0])
			elif kind == b'mkey':
				encrypted = True
		except (ValueError, IndexError):
			bad += 1
		rec = cur.next()
	cur.close()
	d.close()
	return pubs, redeems, watch, encrypted, bad


def parse_bdb_isolated(path):
	# A damaged file can crash or hang libdb. The child process absorbs that.
	r, w = os.pipe()
	pid = os.fork()
	if pid == 0:
		os.close(r)
		signal.alarm(PARSE_TIMEOUT + os.path.getsize(path) // 1_000_000)
		try:
			res = ('ok', parse_bdb(path))
		except BaseException as e:
			res = ('error', f'{type(e).__name__}: {e}')
		try:
			with os.fdopen(w, 'wb') as f:
				pickle.dump(res, f)
		finally:
			os._exit(0)
	os.close(w)
	with os.fdopen(r, 'rb') as f:
		data = f.read()
	_, status = os.waitpid(pid, 0)
	if os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGALRM:
		return 'error', 'libdb timed out on damaged pages'
	if os.WIFSIGNALED(status):
		return 'error', f'libdb killed by signal {os.WTERMSIG(status)}'
	try:
		return pickle.loads(data)
	except (EOFError, pickle.UnpicklingError):
		return 'error', 'libdb parser returned no data'


def parse_raw(path):
	pubs, watch = set(), set()
	with open(path, 'rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
		for x in RAW_KEY_RE.finditer(m):
			pubs.add(x[1] or x[2])
		for x in RAW_WATCH_RE.finditer(m):
			watch.add(m[x.end():x.end() + x[1][0]])
		encrypted = m.find(b'\x04mkey') >= 0
	return pubs, set(), watch, encrypted, 0


def load_wallet(job):
	idx, path = job
	empty = (set(), set(), set(), False, 0)
	try:
		size = os.path.getsize(path)
		if size == 0:
			return idx, 'EMPTY_FILE', '', empty
		with open(path, 'rb') as f:
			head = f.read(16)
		if head == SQLITE_MAGIC:
			return idx, 'SQLITE_UNSUPPORTED', 'descriptor wallet, not Berkeley DB', empty
		note = 'no Berkeley DB header'
		if head[12:16] in BDB_MAGIC:
			state, res = parse_bdb_isolated(path)
			if state == 'ok':
				if not (res[0] or res[1] or res[2]):
					return idx, 'NO_KEYS', '', res
				if not res[4]:
					return idx, 'OK', '', res
				note = f'{res[4]} malformed records'
				raw = parse_raw(path)
				return idx, 'PARTIAL', note, (res[0] | raw[0], res[1], res[2] | raw[2], res[3], res[4])
			note = res
		raw = parse_raw(path)
		if raw[0] or raw[2]:
			return idx, 'RAW_SCAN', note, raw
		return idx, 'UNREADABLE' if head[12:16] in BDB_MAGIC else 'NOT_WALLET', note, empty
	except Exception as e:
		return idx, 'ERROR', f'{type(e).__name__}: {e}', empty


# ---------- chainstate ----------

def log_records(data):
	# LevelDB log format: 32 KiB blocks, records with 7-byte headers (crc32c, length, type).
	pos = 0
	buf = b''
	while pos + 7 <= len(data):
		left = 32768 - pos % 32768
		if left < 7:
			pos += left
			continue
		size = int.from_bytes(data[pos + 4:pos + 6], 'little')
		kind = data[pos + 6]
		part = data[pos + 7:pos + 7 + size]
		if not 1 <= kind <= 4 or len(part) < size:
			return
		pos += 7 + size
		buf = part if kind in (1, 2) else buf + part
		if kind in (1, 4):
			yield buf


def live_tables(src):
	# Returns {file number: size} of the tables that belong to the current database version.
	name = Path(src, 'CURRENT').read_text().strip()
	live = {}
	for rec in log_records(Path(src, name).read_bytes()):
		pos = 0

		def num():
			nonlocal pos
			n = shift = 0
			while True:
				c = rec[pos]
				pos += 1
				n |= (c & 0x7f) << shift
				shift += 7
				if not c & 0x80:
					return n

		def skip():
			nonlocal pos
			n = num()
			pos += n

		added, deleted = {}, []
		while pos < len(rec):
			tag = num()
			if tag == 1:
				skip()
			elif tag in (2, 3, 4, 9):
				num()
			elif tag == 5:
				num()
				skip()
			elif tag == 6:
				num()
				deleted.append(num())
			elif tag == 7:
				num()
				n = num()
				added[n] = num()
				skip()
				skip()
			else:
				raise ValueError(f'{name}: unknown tag {tag}')
		# A file moved between levels is deleted and added in the same record.
		for n in deleted:
			live.pop(n, None)
		live.update(added)
	return live


def open_snapshot(src, tmp_root):
	import plyvel
	dst = tempfile.mkdtemp(dir=tmp_root)
	# Link only live tables. LevelDB can reuse the number of an orphan table left by a crash,
	# and would then write through its symlink into the source directory.
	for n, size in live_tables(src).items():
		for ext in ('ldb', 'sst'):
			path = os.path.join(os.path.abspath(src), f'{n:06d}.{ext}')
			if os.path.exists(path):
				break
		else:
			raise FileNotFoundError(f'{src}: table {n:06d}.ldb is missing')
		if os.path.getsize(path) != size:
			raise ValueError(f'{path}: size differs from MANIFEST')
		os.symlink(path, os.path.join(dst, os.path.basename(path)))
	for e in os.scandir(src):
		if e.name == 'CURRENT' or e.name.startswith('MANIFEST-') or e.name.endswith('.log'):
			shutil.copyfile(e.path, os.path.join(dst, e.name))
	return plyvel.DB(dst, create_if_missing=False, compression=None, max_open_files=256)


def get_xor_key(db):
	v = db.get(OBFUSCATE_KEY)
	return v[1:1 + v[0]] if v else b''


def xor(v, key):
	return bytes(c ^ key[i % len(key)] for i, c in enumerate(v)) if key else v


def read_chain_meta(job):
	db = open_snapshot(*job)
	key = get_xor_key(db)
	best = db.get(b'B')
	heads = db.get(b'H')
	db.close()
	return xor(best, key)[::-1].hex() if best else '', bool(heads)


def init_chain_worker(src, tmp_root):
	global g_db, g_xor, g_error
	signal.signal(signal.SIGINT, signal.SIG_IGN)
	# Pool restarts a worker forever when its initializer raises, so report the error from the first task.
	try:
		g_db = open_snapshot(src, tmp_root)
		g_xor = get_xor_key(g_db)
	except Exception as e:
		g_error = f'{type(e).__name__}: {e}'


def scan_range(n):
	if g_error:
		raise RuntimeError(f'cannot open chainstate: {g_error}')
	step = 65536 // RANGES
	start = b'C' + (n * step).to_bytes(2, 'big')
	stop = b'C' + ((n + 1) * step).to_bytes(2, 'big') if n + 1 < RANGES else b'D'
	targets = g_targets
	masks = g_masks
	key = g_xor
	from_bytes = int.from_bytes
	hits = []
	count = 0
	with g_db.iterator(start=start, stop=stop, fill_cache=False) as it:
		for k, v in it:
			count += 1
			if key:
				size = len(v)
				mask = masks.get(size)
				if mask is None:
					mask = masks[size] = from_bytes((key * (size // len(key) + 1))[:size], 'little')
				v = (from_bytes(v, 'little') ^ mask).to_bytes(size, 'little')
			# Skip two varints: height/coinbase code and compressed amount.
			i = 0
			while v[i] & 0x80:
				i += 1
			i += 1
			while v[i] & 0x80:
				i += 1
			i += 1
			if v[i:] in targets:
				code, p = read_varint(v, 0)
				amount, _ = read_varint(v, p)
				vout, _ = read_varint(k, 33)
				hits.append((k[1:33][::-1].hex(), vout, code >> 1, code & 1, decompress_amount(amount), v[i:]))
	return count, hits


def check_chainstate(path):
	p = Path(path)
	if not (p / 'CURRENT').is_file() and (p / 'chainstate' / 'CURRENT').is_file():
		p = p / 'chainstate'
	if not (p / 'CURRENT').is_file():
		sys.exit(f'ERROR: no LevelDB database in {p}')
	lock = p / 'LOCK'
	if lock.exists():
		try:
			with open(lock, 'rb') as f:
				fcntl.lockf(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
		except OSError as e:
			sys.exit(f'ERROR: {lock} is locked ({e}). Stop Bitcoin Core first.')
	return str(p)


# ---------- main ----------

def btc(sat):
	return f'{sat // COIN}.{sat % COIN:08d}'


def main():
	ap = argparse.ArgumentParser(description='Balances of Bitcoin Core wallet .dat files from chainstate')
	ap.add_argument('wallet_dir')
	ap.add_argument('--chainstate', help='chainstate directory or Bitcoin Core data directory')
	ap.add_argument('--out', default='.', help='output directory')
	ap.add_argument('--pattern', default='*.dat', help='wallet file name pattern, searched recursively')
	ap.add_argument('--threads', type=int, default=os.cpu_count())
	ap.add_argument('--tmp', help='directory for temporary LevelDB snapshots (Linux filesystem)')
	a = ap.parse_args()

	t0 = time.time()
	stamp = time.strftime('%Y%m%d_%H%M%S', time.localtime(t0))
	out_bal = Path(a.out) / f'wallet_balances_{stamp}.csv'
	out_utxo = Path(a.out) / f'wallet_utxos_{stamp}.csv'

	if sys.stdout.isatty():
		print('\033[2J\033[H', end='')
	print(f'Script:     {os.path.abspath(__file__)}')
	print(f'Threads:    {a.threads}')
	print(f'Wallets:    {os.path.abspath(a.wallet_dir)} ({a.pattern})')
	print(f'Chainstate: {a.chainstate or "not given, inventory only"}')
	print(f'Output:     {out_bal}')
	if a.chainstate:
		print(f'Output:     {out_utxo}')
	print(f'Start:      {time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0))}', flush=True)

	if not os.path.isdir(a.wallet_dir):
		sys.exit(f'ERROR: not a directory: {a.wallet_dir}')
	chainstate = check_chainstate(a.chainstate) if a.chainstate else None
	os.makedirs(a.out, exist_ok=True)
	files = sorted(str(p) for p in Path(a.wallet_dir).rglob(a.pattern) if p.is_file())
	if not files:
		sys.exit('ERROR: no matching files')

	# fork: workers share the target table without copying it.
	ctx = mp.get_context('fork')
	# No tqdm monitor thread: threads and fork do not mix.
	tqdm.monitor_interval = 0
	print(f'Loading public keys and scripts from {len(files)} files in {a.wallet_dir} into memory', flush=True)
	info = [None] * len(files)
	owners = defaultdict(dict)
	sizes = [os.path.getsize(f) for f in files]
	with ctx.Pool(a.threads) as pool, tqdm(total=sum(sizes), unit='B', unit_scale=True, desc='Wallets') as bar:
		for idx, status, note, (pubs, redeems, watch, enc, _) in pool.imap_unordered(load_wallet, enumerate(files)):
			info[idx] = (status, note, enc, len(pubs), len(redeems), len(watch))
			# First class wins: key, then script, then watch-only.
			for cls, scripts in (
				('key', (s for p in pubs for s in key_scripts(p))),
				('script', (s for r in redeems for s in redeem_scripts(r))),
				('watch', watch),
			):
				for s in scripts:
					c = compress_script(s)
					g_targets.setdefault(c, s)
					owners[c].setdefault(idx, cls)
			if status != 'OK':
				tqdm.write(f'{status}: {files[idx]} {note}')
				sys.stdout.flush()
			bar.update(sizes[idx])
		pool.close()
		pool.join()
	print(f'Unique scripts to look up: {len(g_targets)}', flush=True)

	balance = defaultdict(Counter)
	utxos = Counter()
	unique = Counter()
	coins = found = 0
	if chainstate and g_targets:
		with tempfile.TemporaryDirectory(prefix='wallet_balances_', dir=a.tmp) as tmp:
			# LevelDB must not be opened in this process: its background thread does not survive fork
			# and workers would wait for it forever.
			with ctx.Pool(1) as pool:
				best, heads = pool.apply(read_chain_meta, ((chainstate, tmp),))
				pool.close()
				pool.join()
			print(f'Chainstate best block: {best or "MISSING"}', flush=True)
			if heads or not best:
				print('WARNING: chainstate flush was interrupted, balances can be wrong. Start and stop Bitcoin Core cleanly.', flush=True)
			total = sum(e.stat().st_size for e in os.scandir(chainstate) if e.name.endswith(('.ldb', '.sst')))
			pool = ctx.Pool(a.threads, init_chain_worker, (chainstate, tmp))
			try:
				with open(out_utxo, 'w', newline='') as f, tqdm(total=total, unit='B', unit_scale=True, desc='Chainstate') as bar:
					wr = csv.writer(f)
					wr.writerow(('wallet', 'class', 'address', 'txid', 'vout', 'height', 'coinbase', 'btc'))
					f.flush()
					done = 0
					for n, (count, hits) in enumerate(pool.imap_unordered(scan_range, range(RANGES)), 1):
						coins += count
						for txid, vout, height, coinbase, sat, c in hits:
							found += 1
							addr = script_address(g_targets[c])
							own = owners[c]
							unique[min(own.values(), key=CLASSES.index)] += sat
							for idx, cls in own.items():
								balance[idx][cls] += sat
								utxos[idx] += 1
								wr.writerow((files[idx], cls, addr, txid, vout, height, coinbase, btc(sat)))
							f.flush()
							more = f' (+{len(own) - 1} more)' if len(own) > 1 else ''
							tqdm.write(f'FOUND {btc(sat)} BTC {addr} {txid}:{vout} {files[min(own)]}{more}')
							sys.stdout.flush()
						# txids are uniformly distributed, so every range is an equal share of bytes.
						pos = total * n // RANGES
						bar.set_postfix(found=found, coins=coins, refresh=False)
						bar.update(pos - done)
						done = pos
				pool.close()
			except BaseException:
				pool.terminate()
				raise
			finally:
				pool.join()
		if coins == 0:
			sys.exit('ERROR: no coin records in this database. It is not a chainstate directory.')

	known = bool(chainstate)
	readable = ('OK', 'PARTIAL', 'RAW_SCAN', 'NO_KEYS')
	order = sorted(range(len(files)), key=lambda i: (-sum(balance[i].values()), files[i]))
	with open(out_bal, 'w', newline='') as f:
		wr = csv.writer(f)
		wr.writerow(('wallet', 'status', 'encrypted', 'keys', 'redeem_scripts', 'watch_scripts', 'utxos', 'btc_key', 'btc_script', 'btc_watch', 'note'))
		for i in order:
			status, note, enc, nk, nr, nw = info[i]
			# Unknown stays empty. Zero is written only for wallets that were really checked.
			ok = known and status in readable
			vals = [btc(balance[i][c]) if ok else '' for c in CLASSES]
			wr.writerow((files[i], status, int(enc), nk, nr, nw, utxos[i] if ok else '', *vals, note))

	print()
	print(f'{"KEY BTC":>18} {"SCRIPT BTC":>18} {"WATCH BTC":>18} {"UTXOS":>7} {"KEYS":>7} {"ENC":>3}  {"STATUS":<18} WALLET')
	for i in order:
		status, note, enc, nk, nr, nw = info[i]
		ok = known and status in readable
		vals = [btc(balance[i][c]) if ok else '?' for c in CLASSES]
		print(f'{vals[0]:>18} {vals[1]:>18} {vals[2]:>18} {utxos[i] if ok else "?":>7} {nk:>7} {"yes" if enc else "no":>3}  {status:<18} {files[i]}')
	print()
	print('Files by status: ' + ', '.join(f'{k}={v}' for k, v in sorted(Counter(x[0] for x in info).items())))
	if known:
		print(f'Coins scanned: {coins}, matched: {found}')
		print('Unique total (coins shared by several wallet copies counted once): ' + ', '.join(f'{c}={btc(unique[c])}' for c in CLASSES))
	t1 = time.time()
	print(f'Start:   {time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0))}')
	print(f'End:     {time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t1))}')
	print(f'Elapsed: {t1 - t0:.1f} s', flush=True)
	print('\a', end='', file=sys.stderr, flush=True)


if __name__ == '__main__':
	main()

