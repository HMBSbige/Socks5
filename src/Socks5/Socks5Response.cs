using System.Buffers;

namespace Socks5;

/// <summary>
/// Represents the reply of a server to a request (VER, REP, RSV, ATYP, BND.ADDR and BND.PORT, RFC 1928, Sec. 6).
/// </summary>
/// <remarks>Decoding ignores RSV; encoding writes it as 0.</remarks>
public readonly record struct Socks5Response : ISocks5Message<Socks5Response>
{
	/// <summary>
	/// The maximum length of an encoded response, in bytes: that of a response with a domain name of 255 bytes.
	/// </summary>
	public const int MaxEncodedLength = HeaderLength + Socks5Address.MaxEncodedLength;

	private const int HeaderLength = 3;

	/// <summary>
	/// Initializes a response with <paramref name="reply" /> and <paramref name="bound" />.
	/// </summary>
	/// <param name="reply">The reply.</param>
	/// <param name="bound">The address that the server bound, whose meaning depends on the command.</param>
	public Socks5Response(Socks5Reply reply, Socks5Address bound)
	{
		Reply = reply;
		Bound = bound;
	}

	/// <summary>
	/// Gets the reply; a value that <see cref="Socks5Reply" /> does not name is kept as decoded.
	/// </summary>
	public Socks5Reply Reply { get; }

	/// <summary>
	/// Gets the address that the server bound, whose meaning depends on the command.
	/// </summary>
	public Socks5Address Bound { get; }

	/// <summary>
	/// Gets the length of the encoded response, in bytes.
	/// </summary>
	public int EncodedLength => HeaderLength + Bound.EncodedLength;

	/// <summary>
	/// Decodes a response from the start of <paramref name="source" />.
	/// </summary>
	/// <param name="source">The bytes to decode; a decoded domain name references them.</param>
	/// <param name="value">The response; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the response; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if <paramref name="source" /> ends before the response does;
	/// or <see cref="OperationStatus.InvalidData" /> as soon as <paramref name="source" /> shows a version other than 5, an unknown address type or an empty domain name.
	/// </returns>
	public static OperationStatus Decode(ReadOnlyMemory<byte> source, out Socks5Response value, out int bytesConsumed)
	{
		OperationStatus status = Socks5Message.Scan<Socks5Response>(source.Span, out bytesConsumed);
		value = status is OperationStatus.Done ? new Socks5Response((Socks5Reply)source.Span[1], Socks5Address.Read(source.Slice(HeaderLength, bytesConsumed - HeaderLength))) : default;
		return status;
	}

	/// <summary>
	/// Returns a lower bound on the length of the response that starts with <paramref name="prefix" />, so that reading up to it never reads past the response.
	/// </summary>
	/// <param name="prefix">The bytes received so far.</param>
	/// <returns>
	/// The length of the response once <paramref name="prefix" /> determines it, otherwise that of the shortest valid response that starts with <paramref name="prefix" />;
	/// the length of <paramref name="prefix" /> if no valid response starts with it.
	/// <see cref="Decode" /> returns <see cref="OperationStatus.NeedMoreData" /> exactly when the result exceeds the length of <paramref name="prefix" />.
	/// </returns>
	public static int GetRequiredLength(ReadOnlySpan<byte> prefix)
	{
		return Socks5Message.GetRequiredLength<Socks5Response>(prefix);
	}

	/// <summary>
	/// Writes the encoded response to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the response.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		return Socks5Message.Encode(this, destination);
	}

	/// <summary>
	/// Tries to write the encoded response to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the response.</param>
	/// <param name="bytesWritten">The number of bytes written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is at least <see cref="EncodedLength" /> bytes long; otherwise, <see langword="false" />, with nothing written.</returns>
	public bool TryEncode(Span<byte> destination, out int bytesWritten)
	{
		return Socks5Message.TryEncode(this, destination, out bytesWritten);
	}

	static int ISocks5Message<Socks5Response>.Scan(ReadOnlySpan<byte> source)
	{
		return source is [not Socks5Message.Version, ..] ? 0 : Socks5Address.Scan(source, HeaderLength);
	}

	void ISocks5Message<Socks5Response>.Write(Span<byte> destination)
	{
		destination[0] = Socks5Message.Version;
		destination[1] = (byte)Reply;
		destination[2] = 0;
		Bound.Encode(destination.Slice(HeaderLength));
	}
}
