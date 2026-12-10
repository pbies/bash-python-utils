#!/usr/bin/env python3
"""Script template with argparse, JSON config loading, and execution timer."""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import time
from functools import wraps
from pathlib import Path
from typing import Any, Callable, TypeVar

F = TypeVar("F", bound=Callable[..., Any])


def _is_verbose_enabled(verbose_flag: Any) -> bool:
	"""Evaluate whether verbose timing output should be printed."""
	if verbose_flag is None:
		return True
	if isinstance(verbose_flag, bool):
		return verbose_flag
	if isinstance(verbose_flag, (list, tuple)):
		return bool(verbose_flag and verbose_flag[0])
	return bool(verbose_flag)


def timer(
	func_or_flag: F | Any = None,
	*,
	verbose_flag: Any = None,
) -> F | Callable[[F], F]:
	"""Decorator measuring function execution time when verbose mode is active.

	Supports both `@timer` and `@timer(verbose_flag=args.verbose)` / `@timer(flag_list)`.
	"""
	if callable(func_or_flag) and verbose_flag is None:
		func = func_or_flag
		flag: Any = True

		@wraps(func)
		def direct_wrapper(*args: Any, **kwargs: Any) -> Any:
			start = time.perf_counter()
			try:
				return func(*args, **kwargs)
			finally:
				if _is_verbose_enabled(flag):
					elapsed = time.perf_counter() - start
					print(f"  [{func.__name__}] took {elapsed:.4f}s")

		return direct_wrapper  # type: ignore[return-value]

	effective_flag = func_or_flag if verbose_flag is None and func_or_flag is not None else verbose_flag

	def decorator(func: F) -> F:
		@wraps(func)
		def wrapper(*args: Any, **kwargs: Any) -> Any:
			start = time.perf_counter()
			try:
				return func(*args, **kwargs)
			finally:
				if _is_verbose_enabled(effective_flag):
					elapsed = time.perf_counter() - start
					print(f"  [{func.__name__}] took {elapsed:.4f}s")

		return wrapper  # type: ignore[return-value]

	return decorator


def log_step(message: str) -> None:
	"""Print a timestamped step message."""
	timestamp = datetime.datetime.now().strftime("%H:%M:%S")
	print(f"[{timestamp}] {message}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
	"""Parse command-line arguments."""
	parser = argparse.ArgumentParser(description="Extended template script")
	parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
	parser.add_argument("-c", "--config", type=Path, help="Path to config JSON file")
	parser.add_argument("--version", action="version", version="%(prog)s 1.0.0")
	return parser.parse_args(argv)


def load_config(config_path: Path | str | None, verbose: bool = False) -> dict[str, Any]:
	"""Load configuration dictionary from a JSON file."""
	if not config_path:
		return {}

	path = Path(config_path)
	if not path.is_file():
		print(f"Warning: config file not found: {path}", file=sys.stderr)
		return {}

	start = time.perf_counter()
	try:
		with path.open(encoding="utf-8") as handle:
			data = json.load(handle)
	except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
		print(f"Warning: failed to load config '{path}': {exc}", file=sys.stderr)
		return {}

	if not isinstance(data, dict):
		print(f"Warning: config root in '{path}' must be a JSON object", file=sys.stderr)
		return {}

	if verbose:
		elapsed = time.perf_counter() - start
		print(f"  [load_config] took {elapsed:.4f}s")

	return data


def format_elapsed(seconds: float) -> str:
	"""Format elapsed seconds as H:MM:SS.mmm."""
	total_seconds = max(0.0, seconds)
	hours = int(total_seconds // 3600)
	minutes = int((total_seconds % 3600) // 60)
	rem_seconds = total_seconds % 60
	return f"{hours}:{minutes:02d}:{rem_seconds:06.3f}"


def print_summary(start_msg: str, start_monotonic: float, *, ring_bell: bool = True) -> None:
	"""Print start/stop timestamps, total duration, and optional terminal bell."""
	elapsed = time.perf_counter() - start_monotonic
	stop_msg = "Stopped: " + datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
	print(start_msg)
	print(stop_msg)
	print(f"Execution took: {format_elapsed(elapsed)}")
	if ring_bell and sys.stdout.isatty():
		sys.stdout.write("\a")
	sys.stdout.flush()


def clear_screen() -> None:
	"""Clear terminal screen when attached to an interactive TTY."""
	if sys.stdout.isatty():
		sys.stdout.write("\033[2J\033[H")
		sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
	"""Main script entry point."""
	clear_screen()
	print(f"{Path(__file__).name} = {sys.argv[0]}")

	start_msg = "Started: " + datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
	start_monotonic = time.perf_counter()
	print(start_msg)

	args = parse_args(argv)
	config = load_config(args.config, verbose=args.verbose)

	if args.verbose:
		log_step("Verbose mode enabled")
		if config:
			log_step(f"Loaded config: {json.dumps(config, ensure_ascii=False)}")

	try:
		# your code here
		pass
	except KeyboardInterrupt:
		print("\nKeyboard break!")
		print_summary(start_msg, start_monotonic)
		return 130

	print_summary(start_msg, start_monotonic)
	return 0


if __name__ == "__main__":
	sys.exit(main())
