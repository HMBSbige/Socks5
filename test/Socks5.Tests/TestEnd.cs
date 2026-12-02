using System.Buffers;
using System.IO.Pipelines;

namespace Socks5.Tests;

// One end of an in-memory connection, driven through its Stream or its IDuplexPipe as Kind says.
internal sealed class TestEnd(IDuplexPipe pipe, TransportKind kind, int chunkLength) : IAsyncDisposable
{
	public IDuplexPipe Pipe => pipe;

	public TestStream Stream { get; } = new(pipe, chunkLength);

	public ValueTask<Socks5Address> ConnectAsync(Socks5Address destination, Socks5Credential? credential = null, CancellationToken cancellationToken = default)
	{
		return kind switch
		{
			TransportKind.Stream => Socks5Client.ConnectAsync(Stream, destination, credential, cancellationToken),
			TransportKind.Pipe => Socks5Client.ConnectAsync(pipe, destination, credential, cancellationToken)
		};
	}

	public ValueTask<Socks5Address> UdpAssociateAsync(Socks5Address source = default, Socks5Credential? credential = null, CancellationToken cancellationToken = default)
	{
		return kind switch
		{
			TransportKind.Stream => Socks5Client.UdpAssociateAsync(Stream, source, credential, cancellationToken),
			TransportKind.Pipe => Socks5Client.UdpAssociateAsync(pipe, source, credential, cancellationToken)
		};
	}

	public ValueTask<Socks5ServerRequest> ReadRequestAsync(Socks5ServerOptions? options = null, CancellationToken cancellationToken = default)
	{
		return kind switch
		{
			TransportKind.Stream => Socks5Server.ReadRequestAsync(Stream, options, cancellationToken),
			TransportKind.Pipe => Socks5Server.ReadRequestAsync(pipe, options, cancellationToken)
		};
	}

	public async Task SendAsync(string hex)
	{
		byte[] bytes = TestHex.Parse(hex);

		if (kind is TransportKind.Stream)
		{
			await Stream.WriteAsync(bytes);
			await Stream.FlushAsync();
		}
		else
		{
			await pipe.Output.WriteAsync(bytes);
		}
	}

	// Returns the next count bytes as hex, or fewer if the other end closes first.
	public async Task<string> ReceiveAsync(int count)
	{
		if (kind is TransportKind.Stream)
		{
			byte[] bytes = new byte[count];
			int length = await Stream.ReadAtLeastAsync(bytes, count, throwOnEndOfStream: false);
			return Convert.ToHexString(bytes, 0, length);
		}

		ReadResult result = await pipe.Input.ReadAtLeastAsync(count);
		ReadOnlySequence<byte> received = result.Buffer.Slice(0, Math.Min(count, result.Buffer.Length));
		string hex = Convert.ToHexString(received.ToArray());
		pipe.Input.AdvanceTo(received.End);
		return hex;
	}

	// Returns as hex all that the other end writes until it closes.
	public async Task<string> ReceiveToEndAsync()
	{
		while (true)
		{
			ReadResult result = await pipe.Input.ReadAsync();

			if (result.IsCompleted)
			{
				string hex = Convert.ToHexString(result.Buffer.ToArray());
				pipe.Input.AdvanceTo(result.Buffer.End);
				return hex;
			}

			pipe.Input.AdvanceTo(result.Buffer.Start, result.Buffer.End);
		}
	}

	public void CompleteOutput()
	{
		pipe.Output.Complete();
	}

	public ValueTask DisposeAsync()
	{
		return Stream.DisposeAsync();
	}
}
