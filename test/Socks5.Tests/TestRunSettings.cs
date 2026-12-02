namespace Socks5.Tests;

// Set here rather than on the command line, so that they hold however the tests are run, the NativeAOT executable included.
public static class TestRunSettings
{
	[Before(HookType.TestDiscovery)]
	public static void Configure(BeforeTestDiscoveryContext context)
	{
		// A task that faulted with no one to observe it lost an exception of the code or of its test.
		context.Settings.Execution.FailOnUnobservedTaskExceptions = true;

		// A hung handshake fails its test instead of holding the run until CI cancels the job; a test can set its own [Timeout].
		context.Settings.Timeouts.DefaultTestTimeout = TimeSpan.FromMinutes(1);
	}
}
