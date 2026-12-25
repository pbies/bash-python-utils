// Fast streaming byte-by-byte comparison of two files using multiple threads.

// Exit codes: 0 = files are the same, 1 = files differ, 2 = error.

// g++ -O3 -std=c++17 -pthread fc.cpp -o fc

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

constexpr std::size_t CHUNK = 8 * 1024 * 1024;
constexpr int EXIT_SAME = 0;
constexpr int EXIT_DIFF = 1;
constexpr int EXIT_ERROR = 2;

static std::atomic<bool> g_interrupted{false};

static void sigint_handler(int) {
	g_interrupted.store(true);
}

struct State {
	std::mutex mtx;
	std::uint64_t read_a = 0;
	std::uint64_t read_b = 0;
	std::atomic<bool> stop{false};
	bool has_diff = false;
	std::uint64_t diff_offset = 0;
	std::string error;

	void add(std::uint64_t na, std::uint64_t nb) {
		std::lock_guard<std::mutex> lock(mtx);
		read_a += na;
		read_b += nb;
	}

	void set_diff(std::uint64_t offset) {
		{
			std::lock_guard<std::mutex> lock(mtx);
			if (!has_diff || offset < diff_offset) {
				diff_offset = offset;
				has_diff = true;
			}
		}
		stop.store(true);
	}

	void set_error(const std::string& msg) {
		{
			std::lock_guard<std::mutex> lock(mtx);
			if (error.empty()) {
				error = msg;
			}
		}
		stop.store(true);
	}
};

static std::size_t first_mismatch(const char* a, std::size_t len_a, const char* b, std::size_t len_b) {
	std::size_t lo = 0;
	std::size_t hi = std::min(len_a, len_b);
	while (hi - lo > 4096) {
		std::size_t mid = (lo + hi) / 2;
		if (std::memcmp(a + lo, b + lo, mid - lo) != 0) {
			hi = mid;
		} else {
			lo = mid;
		}
	}
	for (std::size_t i = lo; i < hi; ++i) {
		if (a[i] != b[i]) {
			return i;
		}
	}
	return hi;
}

static void worker(const std::string& path_a, const std::string& path_b,
                   std::uint64_t start, std::uint64_t end,
                   State& state, std::atomic<int>& active) {
	struct ActiveGuard {
		std::atomic<int>& c;
		~ActiveGuard() { c.fetch_sub(1); }
	} guard{active};

	std::ifstream fa(path_a, std::ios::binary);
	if (!fa) {
		state.set_error("Failed to open " + path_a);
		return;
	}
	std::ifstream fb(path_b, std::ios::binary);
	if (!fb) {
		state.set_error("Failed to open " + path_b);
		return;
	}

	fa.rdbuf()->pubsetbuf(nullptr, 0);
	fb.rdbuf()->pubsetbuf(nullptr, 0);

	fa.seekg(static_cast<std::streamoff>(start));
	fb.seekg(static_cast<std::streamoff>(start));
	if (!fa || !fb) {
		state.set_error("Failed to seek input files");
		return;
	}

	std::vector<char> buf_a(CHUNK);
	std::vector<char> buf_b(CHUNK);

	std::uint64_t pos = start;
	while (pos < end && !state.stop.load()) {
		std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(CHUNK, end - pos));

		fa.read(buf_a.data(), static_cast<std::streamsize>(n));
		std::size_t na = static_cast<std::size_t>(fa.gcount());
		if (fa.bad()) {
			state.set_error("Read error on " + path_a);
			return;
		}

		fb.read(buf_b.data(), static_cast<std::streamsize>(n));
		std::size_t nb = static_cast<std::size_t>(fb.gcount());
		if (fb.bad()) {
			state.set_error("Read error on " + path_b);
			return;
		}

		state.add(na, nb);

		if (na != nb || std::memcmp(buf_a.data(), buf_b.data(), na) != 0) {
			state.set_diff(pos + first_mismatch(buf_a.data(), na, buf_b.data(), nb));
			return;
		}
		if (na < n) {
			state.set_diff(pos + na);
			return;
		}
		pos += n;
	}
}

static std::string fmt_size(double n) {
	static const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
	std::ostringstream oss;
	for (int i = 0; i < 5; ++i) {
		if (n < 1024.0 || i == 4) {
			if (i == 0) {
				oss << static_cast<std::uint64_t>(n) << " B";
			} else {
				oss << std::fixed << std::setprecision(1) << n << " " << units[i];
			}
			return oss.str();
		}
		n /= 1024.0;
	}
	return oss.str();
}

static void print_progress(State& state, std::uint64_t size,
                           std::chrono::steady_clock::time_point t0, bool final_line = false) {
	std::uint64_t ra = 0, rb = 0;
	{
		std::lock_guard<std::mutex> lock(state.mtx);
		ra = state.read_a;
		rb = state.read_b;
	}
	double pa = size ? (100.0 * static_cast<double>(ra) / static_cast<double>(size)) : 100.0;
	double pb = size ? (100.0 * static_cast<double>(rb) / static_cast<double>(size)) : 100.0;
	double el = std::max(std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(), 1e-9);
	double speed = static_cast<double>(ra + rb) / el;

	std::ostringstream oss;
	oss << "A: " << std::fixed << std::setprecision(2) << std::setw(6) << pa << "% (" << fmt_size(static_cast<double>(ra)) << ")  "
	    << "B: " << std::fixed << std::setprecision(2) << std::setw(6) << pb << "% (" << fmt_size(static_cast<double>(rb)) << ")  "
	    << fmt_size(speed) << "/s  " << std::fixed << std::setprecision(1) << el << "s";

	std::string line = oss.str();
	if (line.size() < 90) {
		line.append(90 - line.size(), ' ');
	}
	std::cerr << "\r" << line;
	if (final_line) {
		std::cerr << "\n";
	}
	std::cerr.flush();
}

static void print_usage(const char* prog) {
	std::cout << "usage: " << prog << " [-h] [-t THREADS] [-q] file_a file_b\n\n"
	          << "Compare two files byte by byte.\n\n"
	          << "options:\n"
	          << "  -h, --help            show this help message and exit\n"
	          << "  -t, --threads THREADS worker threads (default 4)\n"
	          << "  -q, --quiet           no progress output\n";
}

int main(int argc, char* argv[]) {
	std::string file_a;
	std::string file_b;
	int req_threads = 4;
	bool quiet = false;
	std::vector<std::string> positional;

	for (int i = 1; i < argc; ++i) {
		std::string arg = argv[i];
		if (arg == "-h" || arg == "--help") {
			print_usage(argv[0]);
			return 0;
		} else if (arg == "-q" || arg == "--quiet") {
			quiet = true;
		} else if (arg == "-t" || arg == "--threads") {
			if (i + 1 >= argc) {
				std::cerr << "Error: " << arg << " requires an argument\n";
				return EXIT_ERROR;
			}
			try {
				req_threads = std::stoi(argv[++i]);
			} catch (...) {
				std::cerr << "Error: invalid thread count\n";
				return EXIT_ERROR;
			}
		} else if (arg.rfind("--threads=", 0) == 0) {
			try {
				req_threads = std::stoi(arg.substr(10));
			} catch (...) {
				std::cerr << "Error: invalid thread count\n";
				return EXIT_ERROR;
			}
		} else {
			positional.push_back(arg);
		}
	}

	if (positional.size() != 2) {
		print_usage(argv[0]);
		return EXIT_ERROR;
	}
	file_a = positional[0];
	file_b = positional[1];

	std::uint64_t size_a = 0;
	std::uint64_t size_b = 0;
	try {
		size_a = fs::file_size(file_a);
		size_b = fs::file_size(file_b);
		if (size_a == size_b && fs::equivalent(file_a, file_b)) {
			std::cout << "Files are the same\n";
			return EXIT_SAME;
		}
	} catch (const fs::filesystem_error& e) {
		std::cerr << "Error: " << e.what() << "\n";
		return EXIT_ERROR;
	}

	if (size_a != size_b) {
		std::cout << "Size A: " << size_a << " bytes, size B: " << size_b << " bytes\n";
		std::cout << "Files differ\n";
		return EXIT_DIFF;
	}

	std::uint64_t size = size_a;
	std::uint64_t max_chunks = size / CHUNK;
	if (max_chunks == 0) {
		max_chunks = 1;
	}
	int threads = std::max(1, static_cast<int>(std::min<std::uint64_t>(req_threads > 0 ? req_threads : 1, max_chunks)));
	std::uint64_t part = size / static_cast<std::uint64_t>(threads);

	State state;
	std::atomic<int> active{threads};
	std::vector<std::thread> pool;
	pool.reserve(static_cast<std::size_t>(threads));

	std::signal(SIGINT, sigint_handler);
	auto t0 = std::chrono::steady_clock::now();

	for (int i = 0; i < threads; ++i) {
		std::uint64_t start = static_cast<std::uint64_t>(i) * part;
		std::uint64_t end = (i == threads - 1) ? size : static_cast<std::uint64_t>(i + 1) * part;
		pool.emplace_back(worker, std::cref(file_a), std::cref(file_b), start, end, std::ref(state), std::ref(active));
	}

	while (active.load() > 0) {
		if (g_interrupted.load()) {
			state.stop.store(true);
			std::cerr << "\nInterrupted\n";
			for (auto& t : pool) {
				if (t.joinable()) t.detach();
			}
			return EXIT_ERROR;
		}
		if (!quiet) {
			print_progress(state, size, t0);
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(200));
	}

	for (auto& t : pool) {
		if (t.joinable()) t.join();
	}

	if (!quiet) {
		print_progress(state, size, t0, true);
	}

	if (!state.error.empty()) {
		std::cerr << "Error: " << state.error << "\n";
		return EXIT_ERROR;
	}
	if (state.has_diff) {
		std::cout << "First difference at offset " << state.diff_offset
		          << " (0x" << std::uppercase << std::hex << state.diff_offset << std::dec << ")\n";
		std::cout << "Files differ\n";
		return EXIT_DIFF;
	}
	std::cout << "Files are the same\n";
	return EXIT_SAME;
}
