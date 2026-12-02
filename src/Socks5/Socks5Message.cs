using System.Buffers;

namespace Socks5;

internal static class Socks5Message
{
	// VER of the messages of RFC 1928.
	public const byte Version = 0x05;

	// VER of the username/password subnegotiation (RFC 1929).
	public const byte SubnegotiationVersion = 0x01;

	public static int GetRequiredLength<T>(ReadOnlySpan<byte> prefix) where T : struct, ISocks5Message<T>
	{
		int length = T.Scan(prefix);
		return length is 0 ? prefix.Length : length;
	}

	// bytesConsumed is the length of the message when it is complete, and 0 otherwise.
	public static OperationStatus Scan<T>(ReadOnlySpan<byte> source, out int bytesConsumed) where T : struct, ISocks5Message<T>
	{
		int length = T.Scan(source);

		if (length is not 0 && length <= source.Length)
		{
			bytesConsumed = length;
			return OperationStatus.Done;
		}

		bytesConsumed = 0;
		return length is 0 ? OperationStatus.InvalidData : OperationStatus.NeedMoreData;
	}

	public static bool TryEncode<T>(T message, Span<byte> destination, out int bytesWritten) where T : struct, ISocks5Message<T>
	{
		int length = message.EncodedLength;

		if (destination.Length < length)
		{
			bytesWritten = 0;
			return false;
		}

		message.Write(destination.Slice(0, length));
		bytesWritten = length;
		return true;
	}

	public static int Encode<T>(T message, Span<byte> destination) where T : struct, ISocks5Message<T>
	{
		return TryEncode(message, destination, out int bytesWritten) ? bytesWritten : throw new ArgumentException("The destination is shorter than the encoded message.", nameof(destination));
	}
}
