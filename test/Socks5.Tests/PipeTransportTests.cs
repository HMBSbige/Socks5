namespace Socks5.Tests;

public sealed class PipeTransportTests
{
	[Test]
	public async Task CanceledReadThrows()
	{
		await using TestConnection connection = new(TransportKind.Stream, TransportKind.Pipe, false);
		connection.Server.Pipe.Input.CancelPendingRead();

		await Assert.That(async () => await connection.Server.ReadRequestAsync()).ThrowsExactly<OperationCanceledException>();
	}

	[Test]
	public async Task CanceledReadWithDataAtHandThrows()
	{
		await using TestConnection connection = new(TransportKind.Stream, TransportKind.Pipe, false);
		await connection.Client.SendAsync("05 01 00");
		connection.Client.CompleteOutput();
		connection.Server.Pipe.Input.CancelPendingRead();

		await Assert.That(async () => await connection.Server.ReadRequestAsync()).ThrowsExactly<OperationCanceledException>();
	}

	[Test]
	public async Task CanceledFlushThrows()
	{
		await using TestConnection connection = new(TransportKind.Stream, TransportKind.Pipe, false);
		connection.Server.Pipe.Output.CancelPendingFlush();
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync();
		await connection.Client.SendAsync("05 01 00");

		await Assert.That(async () => await reading).ThrowsExactly<OperationCanceledException>();
	}

	[Test]
	public async Task CompletedReaderThrows()
	{
		await using TestConnection connection = new(TransportKind.Stream, TransportKind.Pipe, false);
		await connection.Client.Pipe.Input.CompleteAsync();
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync();
		await connection.Client.SendAsync("05 01 00");
		connection.Client.CompleteOutput();

		await Assert.That(async () => await reading).ThrowsExactly<IOException>();
	}
}
