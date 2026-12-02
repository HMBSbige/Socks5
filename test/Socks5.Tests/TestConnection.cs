using System.IO.Pipelines;

namespace Socks5.Tests;

// An in-memory connection between a client end and a server end. Bytewise, the Stream of each end reads and writes one byte at a time,
// and the pipes hold the bytes in small segments, so that a message read from the IDuplexPipe of an end spans several.
internal sealed class TestConnection : IAsyncDisposable
{
	public TestConnection(TransportKind clientKind, TransportKind serverKind, bool bytewise)
	{
		PipeOptions options = new(minimumSegmentSize: bytewise ? 1 : -1);
		Pipe toServer = new(options);
		Pipe toClient = new(options);
		int chunkLength = bytewise ? 1 : int.MaxValue;
		Client = new TestEnd(new DuplexPipe(toClient.Reader, toServer.Writer), clientKind, chunkLength);
		Server = new TestEnd(new DuplexPipe(toServer.Reader, toClient.Writer), serverKind, chunkLength);
	}

	public TestEnd Client { get; }

	public TestEnd Server { get; }

	// The ways to drive one end: through either overload, with whole writes or one byte at a time.
	public static IEnumerable<(TransportKind Kind, bool Bytewise)> Ends()
	{
		return from kind in Enum.GetValues<TransportKind>() from bytewise in (bool[])[false, true] select (kind, bytewise);
	}

	// The ways to drive both ends.
	public static IEnumerable<(TransportKind ClientKind, TransportKind ServerKind, bool Bytewise)> Pairs()
	{
		return from clientKind in Enum.GetValues<TransportKind>() from end in Ends() select (clientKind, end.Kind, end.Bytewise);
	}

	public async ValueTask DisposeAsync()
	{
		await Client.DisposeAsync();
		await Server.DisposeAsync();
	}

	private sealed record DuplexPipe(PipeReader Input, PipeWriter Output) : IDuplexPipe;
}
