using System.Buffers;

namespace Socks5.Tests;

public delegate OperationStatus MessageDecoder(ReadOnlyMemory<byte> source, out object value, out int bytesConsumed);

public delegate OperationStatus MessageDecoder<T>(ReadOnlyMemory<byte> source, out T value, out int bytesConsumed);

public delegate bool TryEncodeMethod(Span<byte> destination, out int bytesWritten);

public sealed record MessageEncoder(int EncodedLength, Func<Span<byte>, int> Encode, TryEncodeMethod TryEncode);

// The static members of a message type over boxed values, so that one data-driven test covers every type.
public sealed record Codec(string Name, int MaxEncodedLength, object Default, Func<ReadOnlySpan<byte>, int> GetRequiredLength, MessageDecoder Decode)
{
	public static Codec Address { get; } = Create<Socks5Address>(Socks5Address.MaxEncodedLength, Socks5Address.GetRequiredLength, Socks5Address.Decode);

	public static Codec Greeting { get; } = Create<Socks5Greeting>(Socks5Greeting.MaxEncodedLength, Socks5Greeting.GetRequiredLength, Socks5Greeting.Decode);

	public static Codec MethodSelection { get; } = Create<Socks5MethodSelection>(Socks5MethodSelection.MaxEncodedLength, Socks5MethodSelection.GetRequiredLength, static (source, out value, out bytesConsumed) => Socks5MethodSelection.Decode(source.Span, out value, out bytesConsumed));

	public static Codec Credential { get; } = Create<Socks5Credential>(Socks5Credential.MaxEncodedLength, Socks5Credential.GetRequiredLength, Socks5Credential.Decode);

	public static Codec PasswordResponse { get; } = Create<Socks5PasswordResponse>(Socks5PasswordResponse.MaxEncodedLength, Socks5PasswordResponse.GetRequiredLength, static (source, out value, out bytesConsumed) => Socks5PasswordResponse.Decode(source.Span, out value, out bytesConsumed));

	public static Codec Request { get; } = Create<Socks5Request>(Socks5Request.MaxEncodedLength, Socks5Request.GetRequiredLength, Socks5Request.Decode);

	public static Codec Response { get; } = Create<Socks5Response>(Socks5Response.MaxEncodedLength, Socks5Response.GetRequiredLength, Socks5Response.Decode);

	public static Codec UdpHeader { get; } = Create<Socks5UdpHeader>(Socks5UdpHeader.MaxEncodedLength, Socks5UdpHeader.GetRequiredLength, Socks5UdpHeader.Decode);

	public static Codec[] All { get; } = [Address, Greeting, MethodSelection, Credential, PasswordResponse, Request, Response, UdpHeader];

	public static MessageEncoder Encoder(object message)
	{
		return message switch
		{
			Socks5Address m => new MessageEncoder(m.EncodedLength, m.Encode, m.TryEncode),
			Socks5Greeting m => new MessageEncoder(m.EncodedLength, m.Encode, m.TryEncode),
			Socks5MethodSelection m => new MessageEncoder(m.EncodedLength, m.Encode, m.TryEncode),
			Socks5Credential m => new MessageEncoder(m.EncodedLength, m.Encode, m.TryEncode),
			Socks5PasswordResponse m => new MessageEncoder(m.EncodedLength, m.Encode, m.TryEncode),
			Socks5Request m => new MessageEncoder(m.EncodedLength, m.Encode, m.TryEncode),
			Socks5Response m => new MessageEncoder(m.EncodedLength, m.Encode, m.TryEncode),
			Socks5UdpHeader m => new MessageEncoder(m.EncodedLength, m.Encode, m.TryEncode),
			_ => throw new ArgumentException("Not a SOCKS5 message.", nameof(message))
		};
	}

	public override string ToString()
	{
		return Name;
	}

	private static Codec Create<T>(int maxEncodedLength, Func<ReadOnlySpan<byte>, int> getRequiredLength, MessageDecoder<T> decode) where T : struct
	{
		return new Codec(typeof(T).Name, maxEncodedLength, default(T), getRequiredLength, (source, out value, out bytesConsumed) =>
		{
			OperationStatus status = decode(source, out T message, out bytesConsumed);
			value = message;
			return status;
		});
	}
}
