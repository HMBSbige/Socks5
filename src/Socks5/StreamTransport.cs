using System.Runtime.CompilerServices;

namespace Socks5;

internal readonly struct StreamTransport(Stream stream) : ISocks5Transport
{
	public ValueTask ReadExactlyAsync(Memory<byte> destination, CancellationToken cancellationToken)
	{
		return stream.ReadExactlyAsync(destination, cancellationToken);
	}

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
	public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken)
	{
		await stream.WriteAsync(source, cancellationToken).ConfigureAwait(false);
		await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
	}
}
