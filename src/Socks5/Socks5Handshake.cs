using System.Runtime.CompilerServices;

namespace Socks5;

internal static class Socks5Handshake
{
	// The length of the scratch buffer that a handshake reads and writes each message in: that of the longest message, a credential.
	public const int ScratchLength = Socks5Credential.MaxEncodedLength;

	// A request or reply is read through the byte after ATYP before GetRequiredLength takes over: whatever its ATYP, no message is shorter,
	// as two bytes of port follow the address; a read up to the shortest valid length instead would wait on a shorter invalid message
	// (unknown ATYP, empty domain name) for bytes that never come.
	public const int HeadLength = 5;

	extension<T>(T transport) where T : struct, ISocks5Transport
	{
		// Reads the message whose first length bytes are already at the start of buffer, reading only as far as getRequiredLength proves the message reaches,
		// and returns the bytes of the message; these fail to decode if they cannot start a valid message.
		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
		public async ValueTask<ReadOnlyMemory<byte>> ReadMessageAsync(Memory<byte> buffer, int length, Func<ReadOnlySpan<byte>, int> getRequiredLength, CancellationToken cancellationToken)
		{
			for (int required = getRequiredLength(buffer.Span.Slice(0, length)); required > length; required = getRequiredLength(buffer.Span.Slice(0, length)))
			{
				await transport.ReadExactlyAsync(buffer.Slice(length, required - length), cancellationToken).ConfigureAwait(false);
				length = required;
			}

			return buffer.Slice(0, length);
		}
	}
}
