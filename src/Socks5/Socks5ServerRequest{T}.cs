using System.Buffers;
using System.Runtime.CompilerServices;

namespace Socks5;

// The request of a handshake over T, which it holds unboxed to write the replies.
// ReSharper disable once CapturedPrimaryConstructorParameterIsMutable
internal sealed class Socks5ServerRequest<T>(T transport, Socks5Command command, Socks5Address destination, ReadOnlyMemory<byte> userName) : Socks5ServerRequest(command, destination, userName) where T : struct, ISocks5Transport
{
	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
	private protected override async ValueTask WriteAsync(Socks5Response response, CancellationToken cancellationToken)
	{
		byte[] buffer = ArrayPool<byte>.Shared.Rent(Socks5Response.MaxEncodedLength);

		try
		{
			await transport.WriteAsync(buffer.AsMemory(0, response.Encode(buffer)), cancellationToken).ConfigureAwait(false);
		}
		finally
		{
			ArrayPool<byte>.Shared.Return(buffer);
		}
	}
}
