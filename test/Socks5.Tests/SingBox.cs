using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Text;

namespace Socks5.Tests;

// A sing-box process with one inbound on loopback, reading its configuration from standard input.
internal sealed class SingBox : IAsyncDisposable
{
	private const string Started = "tcp server started at ";

	private static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(10);

	private static readonly Lazy<Task<bool>> Available = new(CheckAvailableAsync);

	private readonly Process _process;

	private readonly StringBuilder _log = new();

	private readonly Lock _logLock = new();

	// Null when sing-box exits before it listens.
	private readonly TaskCompletionSource<IPEndPoint?> _started = new(TaskCreationOptions.RunContinuationsAsynchronously);

	private SingBox(Process process)
	{
		_process = process;
		_process.OutputDataReceived += (_, e) => OnLine(e.Data);
		_process.ErrorDataReceived += (_, e) => OnLine(e.Data);
	}

	// The listening address of the inbound.
	public IPEndPoint EndPoint { get => field ?? throw new InvalidOperationException("sing-box has not started."); private set; }

	public static Task<bool> IsAvailableAsync()
	{
		return Available.Value;
	}

	// Starts sing-box with the given inbound (listening on 127.0.0.1, port 0) and outbound, as JSON objects.
	public static async Task<SingBox> StartAsync(string inbound, string outbound, CancellationToken cancellationToken)
	{
		SingBox singBox = new(CreateProcess("--disable-color", "run", "-c", "stdin"));

		try
		{
			singBox._process.Start();
			singBox._process.BeginOutputReadLine();
			singBox._process.BeginErrorReadLine();
			await singBox._process.StandardInput.WriteAsync($$"""{ "log": { "level": "info" }, "inbounds": [{{inbound}}], "outbounds": [{{outbound}}] }""".AsMemory(), cancellationToken);
			singBox._process.StandardInput.Close();
			singBox.EndPoint = await singBox._started.Task.WaitAsync(StartTimeout, cancellationToken) ?? throw new InvalidOperationException($"sing-box exited:\n{singBox.Log}");
			return singBox;
		}
		catch (TimeoutException)
		{
			await singBox.DisposeAsync();
			throw new TimeoutException($"sing-box did not start within {StartTimeout}:\n{singBox.Log}");
		}
		catch
		{
			await singBox.DisposeAsync();
			throw;
		}
	}

	public async ValueTask DisposeAsync()
	{
		try
		{
			_process.Kill(entireProcessTree: true);
			await _process.WaitForExitAsync();
		}
		catch (InvalidOperationException)
		{
			// Not started.
		}

		_process.Dispose();

		// TUnit shows the output of a test that fails.
		Console.WriteLine(Log);
	}

	private string Log
	{
		get
		{
			lock (_logLock)
			{
				return _log.ToString();
			}
		}
	}

	private static Process CreateProcess(params IEnumerable<string> arguments)
	{
		return new Process
		{
			StartInfo = new ProcessStartInfo("sing-box", arguments)
			{
				RedirectStandardInput = true,
				RedirectStandardOutput = true,
				RedirectStandardError = true
			}
		};
	}

	private static async Task<bool> CheckAvailableAsync()
	{
		using Process process = CreateProcess("version");

		try
		{
			process.Start();
		}
		catch (Win32Exception)
		{
			return false;
		}

		// The output is read to its end, so that a full pipe cannot hold the process up.
		Task exited = Task.WhenAll(process.StandardOutput.ReadToEndAsync(), process.WaitForExitAsync());

		try
		{
			await exited.WaitAsync(StartTimeout);
			return process.ExitCode is 0;
		}
		catch (TimeoutException)
		{
			process.Kill(entireProcessTree: true);
			await exited;
			throw new TimeoutException($"sing-box version did not exit within {StartTimeout}.");
		}
	}

	private void OnLine(string? line)
	{
		// The end of either output means that sing-box exited.
		if (line is null)
		{
			_started.TrySetResult(null);
			return;
		}

		lock (_logLock)
		{
			_log.AppendLine(line);
		}

		int index = line.IndexOf(Started, StringComparison.Ordinal);

		if (index < 0)
		{
			return;
		}

		// An exception thrown here would crash the test host from the thread pool, so an unexpected format fails only the test that starts sing-box.
		if (IPEndPoint.TryParse(line.AsSpan(index + Started.Length), out IPEndPoint? endPoint))
		{
			_started.TrySetResult(endPoint);
		}
		else
		{
			_started.TrySetException(new FormatException($"Unexpected sing-box output: {line}"));
		}
	}
}
