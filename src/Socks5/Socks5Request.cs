using System.Buffers;

namespace Socks5;

/// <summary>
/// Represents the request of a client (VER, CMD, RSV, ATYP, DST.ADDR and DST.PORT, RFC 1928, Sec. 4).
/// </summary>
/// <remarks>Decoding ignores RSV; encoding writes it as 0.</remarks>
public readonly record struct Socks5Request : ISocks5Message<Socks5Request>
{
	/// <summary>
	/// The maximum length of an encoded request, in bytes: that of a request for a domain name of 255 bytes.
	/// </summary>
	public const int MaxEncodedLength = HeaderLength + Socks5Address.MaxEncodedLength;

	private const int HeaderLength = 3;

	/// <summary>
	/// Initializes a request for <paramref name="command" /> to <paramref name="destination" />.
	/// </summary>
	/// <param name="command">The command.</param>
	/// <param name="destination">The destination.</param>
	public Socks5Request(Socks5Command command, Socks5Address destination)
	{
		Command = command;
		Destination = destination;
	}

	/// <summary>
	/// Gets the command; a value that <see cref="Socks5Command" /> does not name is kept as decoded.
	/// </summary>
	public Socks5Command Command { get; }

	/// <summary>
	/// Gets the destination.
	/// </summary>
	public Socks5Address Destination { get; }

	/// <summary>
	/// Gets the length of the encoded request, in bytes.
	/// </summary>
	public int EncodedLength => HeaderLength + Destination.EncodedLength;

	/// <summary>
	/// Decodes a request from the start of <paramref name="source" />.
	/// </summary>
	/// <param name="source">The bytes to decode; a decoded domain name references them.</param>
	/// <param name="value">The request; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the request; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if <paramref name="source" /> ends before the request does;
	/// or <see cref="OperationStatus.InvalidData" /> as soon as <paramref name="source" /> shows a version other than 5, an unknown address type or an empty domain name.
	/// </returns>
	public static OperationStatus Decode(ReadOnlyMemory<byte> source, out Socks5Request value, out int bytesConsumed)
	{
		OperationStatus status = Socks5Message.Scan<Socks5Request>(source.Span, out bytesConsumed);
		value = status is OperationStatus.Done ? new Socks5Request((Socks5Command)source.Span[1], Socks5Address.Read(source.Slice(HeaderLength, bytesConsumed - HeaderLength))) : default;
		return status;
	}

	/// <summary>
	/// Returns a lower bound on the length of the request that starts with <paramref name="prefix" />, so that reading up to it never reads past the request.
	/// </summary>
	/// <param name="prefix">The bytes received so far.</param>
	/// <returns>
	/// The length of the request once <paramref name="prefix" /> determines it, otherwise that of the shortest valid request that starts with <paramref name="prefix" />;
	/// the length of <paramref name="prefix" /> if no valid request starts with it.
	/// <see cref="Decode" /> returns <see cref="OperationStatus.NeedMoreData" /> exactly when the result exceeds the length of <paramref name="prefix" />.
	/// </returns>
	public static int GetRequiredLength(ReadOnlySpan<byte> prefix)
	{
		return Socks5Message.GetRequiredLength<Socks5Request>(prefix);
	}

	/// <summary>
	/// Writes the encoded request to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the request.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		return Socks5Message.Encode(this, destination);
	}

	/// <summary>
	/// Tries to write the encoded request to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the request.</param>
	/// <param name="bytesWritten">The number of bytes written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is at least <see cref="EncodedLength" /> bytes long; otherwise, <see langword="false" />, with nothing written.</returns>
	public bool TryEncode(Span<byte> destination, out int bytesWritten)
	{
		return Socks5Message.TryEncode(this, destination, out bytesWritten);
	}

	static int ISocks5Message<Socks5Request>.Scan(ReadOnlySpan<byte> source)
	{
		return source is [not Socks5Message.Version, ..] ? 0 : Socks5Address.Scan(source, HeaderLength);
	}

	void ISocks5Message<Socks5Request>.Write(Span<byte> destination)
	{
		destination[0] = Socks5Message.Version;
		destination[1] = (byte)Command;
		destination[2] = 0;
		Destination.Encode(destination.Slice(HeaderLength));
	}
}
