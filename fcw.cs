// Fast byte-by-byte comparison of two files using multiple threads, with a small progress/result window.
// Intended as the external compare tool of Total Commander: fcw.exe [-t THREADS] file_a file_b

// Exit codes: 0 = files are the same, 1 = files differ, 2 = error or cancelled.

// %WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /optimize+ /target:winexe /out:fcw.exe fcw.cs

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("File compare")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]

static class Native
{
	[DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl)]
	public static extern int memcmp(byte[] a, byte[] b, UIntPtr count);

	[DllImport("user32.dll")]
	public static extern bool SetProcessDPIAware();
}

enum Outcome
{
	Same = 0,
	Different = 1,
	Error = 2
}

sealed class Comparer
{
	const int Chunk = 8 * 1024 * 1024;

	readonly string pathA;
	readonly string pathB;
	readonly int requestedThreads;
	readonly object sync = new object();
	readonly Stopwatch clock = new Stopwatch();

	long nextChunk;
	long bytesDone;
	long diffOffset = long.MaxValue;
	int active;
	volatile bool stop;
	volatile bool finished;
	string error;

	public long SizeA { get; private set; }
	public long SizeB { get; private set; }

	public Comparer(string a, string b, int threads)
	{
		pathA = a;
		pathB = b;
		requestedThreads = Math.Max(1, Math.Min(threads, 64));
	}

	public bool Finished { get { return finished; } }
	public long BytesDone { get { return Interlocked.Read(ref bytesDone); } }
	public TimeSpan Elapsed { get { return clock.Elapsed; } }
	public string Error { get { return error; } }
	public long DiffOffset { get { return Interlocked.Read(ref diffOffset); } }

	public Outcome Result
	{
		get
		{
			if (error != null)
				return Outcome.Error;
			if (SizeA != SizeB || DiffOffset != long.MaxValue)
				return Outcome.Different;
			return Outcome.Same;
		}
	}

	public void Start()
	{
		clock.Start();
		StartThread(Prepare);
	}

	public void Cancel()
	{
		stop = true;
	}

	static void StartThread(ThreadStart body)
	{
		Thread t = new Thread(body);
		t.IsBackground = true;
		t.Start();
	}

	static FileStream Open(string path)
	{
		return new FileStream(path, FileMode.Open, FileAccess.Read,
			FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
	}

	void Prepare()
	{
		try
		{
			// Sizes come from open handles, so symbolic links report the size of their target.
			using (FileStream a = Open(pathA))
				SizeA = a.Length;
			using (FileStream b = Open(pathB))
				SizeB = b.Length;

			if (SizeA != SizeB || SizeA == 0 ||
				string.Equals(Path.GetFullPath(pathA), Path.GetFullPath(pathB), StringComparison.Ordinal))
			{
				Finish();
				return;
			}
		}
		catch (Exception e)
		{
			SetError(e.Message);
			Finish();
			return;
		}

		long chunks = (SizeA + Chunk - 1) / Chunk;
		int threads = (int)Math.Min(requestedThreads, chunks);
		active = threads;
		for (int i = 0; i < threads; i++)
			StartThread(Worker);
	}

	void Worker()
	{
		try
		{
			CompareChunks();
		}
		catch (Exception e)
		{
			SetError(e.Message);
		}
		finally
		{
			if (Interlocked.Decrement(ref active) == 0)
				Finish();
		}
	}

	// Threads take chunks in file order. After a mismatch, chunks before it are still
	// completed, so the reported offset is always the first difference.
	void CompareChunks()
	{
		using (FileStream a = Open(pathA))
		using (FileStream b = Open(pathB))
		{
			int bufferSize = (int)Math.Min(Chunk, SizeA);
			byte[] bufA = new byte[bufferSize];
			byte[] bufB = new byte[bufferSize];

			while (!stop)
			{
				long pos = (Interlocked.Increment(ref nextChunk) - 1) * Chunk;
				if (pos >= SizeA || pos >= DiffOffset)
					return;

				int n = (int)Math.Min(Chunk, SizeA - pos);
				ReadFull(a, bufA, pos, n, pathA);
				ReadFull(b, bufB, pos, n, pathB);
				Interlocked.Add(ref bytesDone, n);

				if (Native.memcmp(bufA, bufB, (UIntPtr)(uint)n) != 0)
				{
					int i = 0;
					while (bufA[i] == bufB[i])
						i++;
					SetDiff(pos + i);
					return;
				}
			}
		}
	}

	static void ReadFull(FileStream f, byte[] buffer, long pos, int count, string path)
	{
		f.Position = pos;
		int total = 0;
		while (total < count)
		{
			int got = f.Read(buffer, total, count - total);
			if (got == 0)
				throw new IOException("File was shortened during comparison: " + path);
			total += got;
		}
	}

	void SetDiff(long offset)
	{
		lock (sync)
		{
			if (offset < diffOffset)
				Interlocked.Exchange(ref diffOffset, offset);
		}
	}

	void SetError(string message)
	{
		lock (sync)
		{
			if (error == null)
				error = message;
		}
		stop = true;
	}

	void Finish()
	{
		clock.Stop();
		finished = true;
	}
}

// Single-line label that shortens long paths in the middle, keeping the file name visible.
sealed class PathLabel : Label
{
	protected override void OnPaint(PaintEventArgs e)
	{
		TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, ForeColor,
			TextFormatFlags.PathEllipsis | TextFormatFlags.NoPrefix |
			TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter);
	}
}

sealed class MainForm : Form
{
	const int BarMax = 1000;

	readonly Comparer comparer;
	readonly ProgressBar bar = new ProgressBar();
	readonly Label stats = new Label();
	readonly Label result = new Label();
	readonly Label detail = new Label();
	readonly Button close = new Button();
	readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();

	public int ExitCode { get; private set; }

	public MainForm(string pathA, string pathB, int threads)
	{
		ExitCode = (int)Outcome.Error;
		comparer = new Comparer(pathA, pathB, threads);

		SuspendLayout();
		AutoScaleDimensions = new SizeF(96F, 96F);
		AutoScaleMode = AutoScaleMode.Dpi;
		Font = SystemFonts.MessageBoxFont;
		ClientSize = new Size(480, 204);
		FormBorderStyle = FormBorderStyle.FixedSingle;
		MaximizeBox = false;
		StartPosition = FormStartPosition.CenterScreen;
		Text = "Comparing...";

		AddPath("A:", pathA, 10);
		AddPath("B:", pathB, 32);

		bar.SetBounds(12, 60, 456, 18);
		bar.Maximum = BarMax;
		bar.Style = ProgressBarStyle.Continuous;

		stats.SetBounds(12, 84, 456, 20);
		stats.UseMnemonic = false;

		result.SetBounds(12, 108, 456, 26);
		result.Font = new Font(Font.FontFamily, 12F, FontStyle.Bold);
		result.Text = "Comparing...";

		detail.SetBounds(12, 134, 362, 62);
		detail.UseMnemonic = false;
		detail.AutoEllipsis = true;

		close.SetBounds(382, 166, 86, 28);
		close.Text = "Close";
		close.Enabled = false;
		close.Click += delegate { Close(); };
		AcceptButton = close;

		Controls.AddRange(new Control[] { bar, stats, result, detail, close });
		ResumeLayout(false);

		timer.Interval = 50;
		timer.Tick += delegate { UpdateView(); };
	}

	void AddPath(string caption, string path, int y)
	{
		Label name = new Label();
		name.SetBounds(12, y, 22, 20);
		name.Text = caption;
		name.TextAlign = ContentAlignment.MiddleLeft;

		PathLabel value = new PathLabel();
		value.SetBounds(34, y, 434, 20);
		value.Text = path;

		Controls.Add(name);
		Controls.Add(value);
	}

	protected override void OnShown(EventArgs e)
	{
		base.OnShown(e);
		Activate();
		comparer.Start();
		timer.Start();
	}

	protected override void OnFormClosing(FormClosingEventArgs e)
	{
		timer.Stop();
		comparer.Cancel();
		base.OnFormClosing(e);
	}

	// Esc cancels a running comparison or closes the result.
	protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
	{
		if (keyData == Keys.Escape)
		{
			Close();
			return true;
		}
		return base.ProcessCmdKey(ref msg, keyData);
	}

	void UpdateView()
	{
		bool finished = comparer.Finished;
		long done = comparer.BytesDone;
		long size = comparer.SizeA;
		double seconds = comparer.Elapsed.TotalSeconds;
		double fraction = size > 0 ? Math.Min(1.0, (double)done / size) : 0.0;
		double speed = 2.0 * done / Math.Max(seconds, 1e-9);

		string line = string.Format(CultureInfo.InvariantCulture, "{0:0.0}%   {1} / {2}   {3}/s   {4}",
			fraction * 100.0, FormatSize(done), FormatSize(size), FormatSize(speed), FormatTime(seconds));
		if (!finished && done > 0 && seconds > 1.0)
			line += "   left " + FormatTime(seconds * (1.0 - fraction) / fraction);

		bar.Value = (int)(fraction * BarMax);
		stats.Text = line;

		if (finished)
			ShowResult(seconds);
		else
			Text = string.Format(CultureInfo.InvariantCulture, "{0:0}% - Comparing...", Math.Floor(fraction * 100.0));
	}

	void ShowResult(double seconds)
	{
		timer.Stop();
		Outcome outcome = comparer.Result;
		ExitCode = (int)outcome;

		if (outcome == Outcome.Error)
		{
			result.Text = "Error";
			result.ForeColor = Color.DarkOrange;
			detail.Text = comparer.Error;
		}
		else if (outcome == Outcome.Same)
		{
			result.Text = "Files are the same";
			result.ForeColor = Color.Green;
			detail.Text = "Size: " + FormatBytes(comparer.SizeA);
			// No data is read for empty files or when both paths are the same file.
			bar.Value = BarMax;
			if (comparer.BytesDone == 0)
				stats.Text = "Time: " + FormatTime(seconds);
		}
		else
		{
			result.Text = "Files differ";
			result.ForeColor = Color.Firebrick;
			if (comparer.SizeA != comparer.SizeB)
			{
				stats.Text = "Sizes differ, content not read";
				detail.Text = "Size A: " + FormatBytes(comparer.SizeA) + "\nSize B: " + FormatBytes(comparer.SizeB);
			}
			else
			{
				detail.Text = string.Format(CultureInfo.InvariantCulture,
					"First difference at offset {0}\n(0x{0:X})\nSize: {1}",
					comparer.DiffOffset, FormatBytes(comparer.SizeA));
			}
		}

		Text = result.Text;
		close.Enabled = true;
		close.Focus();
	}

	static string FormatBytes(long n)
	{
		return n.ToString(CultureInfo.InvariantCulture) + " bytes";
	}

	static string FormatSize(double n)
	{
		string[] units = { "B", "KiB", "MiB", "GiB", "TiB" };
		int i = 0;
		while (n >= 1024.0 && i < units.Length - 1)
		{
			n /= 1024.0;
			i++;
		}
		return n.ToString(i == 0 ? "0" : "0.0", CultureInfo.InvariantCulture) + " " + units[i];
	}

	static string FormatTime(double seconds)
	{
		if (seconds < 60.0)
			return seconds.ToString("0.0", CultureInfo.InvariantCulture) + " s";
		TimeSpan t = TimeSpan.FromSeconds(seconds);
		return string.Format(CultureInfo.InvariantCulture, "{0}:{1:00}:{2:00}", (int)t.TotalHours, t.Minutes, t.Seconds);
	}
}

static class Program
{
	const string Usage = "Usage: fcw.exe [-t THREADS] file_a file_b\n\n-t, --threads   worker threads (default 4)";

	[STAThread]
	static int Main(string[] args)
	{
		try
		{
			Native.SetProcessDPIAware();
		}
		catch (Exception)
		{
			// Only affects sharpness on scaled displays.
		}
		Application.EnableVisualStyles();
		Application.SetCompatibleTextRenderingDefault(false);

		int threads = 4;
		List<string> files = new List<string>();
		for (int i = 0; i < args.Length; i++)
		{
			string value = null;
			if (args[i] == "-t" || args[i] == "--threads")
				value = i + 1 < args.Length ? args[++i] : "";
			else if (args[i].StartsWith("--threads=", StringComparison.Ordinal))
				value = args[i].Substring(10);

			if (value == null)
				files.Add(args[i]);
			else if (!int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out threads))
				return Fail("Invalid thread count.\n\n" + Usage);
		}
		if (files.Count != 2)
			return Fail(Usage);

		using (MainForm form = new MainForm(files[0], files[1], threads))
		{
			Application.Run(form);
			return form.ExitCode;
		}
	}

	static int Fail(string message)
	{
		MessageBox.Show(message, "File compare", MessageBoxButtons.OK, MessageBoxIcon.Error);
		return (int)Outcome.Error;
	}
}
