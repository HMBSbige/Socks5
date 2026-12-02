using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;

namespace Socks5;

internal readonly struct PipeTransport(IDuplexPipe pipe) : ISocks5Transport
{
	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
	public async ValueTask ReadExactlyAsync(Memory<byte> destination, CancellationToken cancellationToken)
	{
		PipeReader input = pipe.Input;
		ReadResult result = await input.ReadAtLeastAsync(destination.Length, cancellationToken).ConfigureAwait(false);
		ReadOnlySequence<byte> buffer = result.Buffer;

		// A canceled read can bring all that was asked for, and less comes back only when the writer completed or the read was canceled.
		if (result.IsCanceled || buffer.Length < destination.Length)
		{
			input.AdvanceTo(buffer.Start);
			throw result.IsCanceled ? new OperationCanceledException() : new EndOfStreamException();
		}

		// Whatever follows the bytes asked for stays in the pipe.
		buffer.Slice(0, destination.Length).CopyTo(destination.Span);
		input.AdvanceTo(buffer.GetPosition(destination.Length));
	}

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
	public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken)
	{
		FlushResult result = await pipe.Output.WriteAsync(source, cancellationToken).ConfigureAwait(false);

		if (result.IsCanceled)
		{
			throw new OperationCanceledException();
		}

		// A completed reader drops what is written.
		if (result.IsCompleted)
		{
			throw new IOException("The reader of the pipe completed.");
		}
	}
}
