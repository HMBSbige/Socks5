using System.Buffers;

namespace Socks5;

/// <summary>
/// Represents the header of a UDP datagram that goes through a SOCKS5 relay (RSV, FRAG, ATYP, DST.ADDR and DST.PORT, RFC 1928, Sec. 7).
/// </summary>
/// <remarks>
/// The payload follows the header: it is <c>datagram.Slice(bytesConsumed)</c> after <see cref="Decode" />, and a sender can encode the header into space that it reserved in front of the payload.
/// Decoding ignores RSV; encoding writes it as 0.
/// </remarks>
public readonly record struct Socks5UdpHeader : ISocks5Message<Socks5UdpHeader>
{
	/// <summary>
	/// The maximum length of an encoded header, in bytes: that of a header with a domain name of 255 bytes.
	/// </summary>
	public const int MaxEncodedLength = HeaderLength + Socks5Address.MaxEncodedLength;

	private const int HeaderLength = 3;

	/// <summary>
	/// Initializes a header for a datagram to or from <paramref name="address" />.
	/// </summary>
	/// <param name="address">The destination of a datagram that a client sends, or the source of one that a client receives.</param>
	/// <param name="fragment">The fragment number; 0 for a datagram that is not fragmented.</param>
	public Socks5UdpHeader(Socks5Address address, byte fragment = 0)
	{
		Address = address;
		Fragment = fragment;
	}

	/// <summary>
	/// Gets the destination of a datagram that a client sends, or the source of one that a client receives.
	/// </summary>
	public Socks5Address Address { get; }

	/// <summary>
	/// Gets the fragment number as received; 0 for a datagram that is not fragmented. Dropping fragments is up to the caller.
	/// </summary>
	public byte Fragment { get; }

	/// <summary>
	/// Gets the length of the encoded header, in bytes.
	/// </summary>
	public int EncodedLength => HeaderLength + Address.EncodedLength;

	/// <summary>
	/// Decodes a header from the start of a datagram.
	/// </summary>
	/// <param name="source">The datagram; a decoded domain name references it.</param>
	/// <param name="value">The header; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the header, where the payload starts; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if the datagram is truncated, as it is complete by itself;
	/// or <see cref="OperationStatus.InvalidData" /> as soon as <paramref name="source" /> shows an unknown address type or an empty domain name.
	/// </returns>
	public static OperationStatus Decode(ReadOnlyMemory<byte> source, out Socks5UdpHeader value, out int bytesConsumed)
	{
		OperationStatus status = Socks5Message.Scan<Socks5UdpHeader>(source.Span, out bytesConsumed);
		value = status is OperationStatus.Done ? new Socks5UdpHeader(Socks5Address.Read(source.Slice(HeaderLength, bytesConsumed - HeaderLength)), source.Span[2]) : default;
		return status;
	}

	/// <summary>
	/// Returns a lower bound on the length of the header that starts with <paramref name="prefix" />.
	/// </summary>
	/// <param name="prefix">The bytes received so far.</param>
	/// <returns>
	/// The length of the header once <paramref name="prefix" /> determines it, otherwise that of the shortest valid header that starts with <paramref name="prefix" />;
	/// the length of <paramref name="prefix" /> if no valid header starts with it.
	/// <see cref="Decode" /> returns <see cref="OperationStatus.NeedMoreData" /> exactly when the result exceeds the length of <paramref name="prefix" />.
	/// </returns>
	public static int GetRequiredLength(ReadOnlySpan<byte> prefix)
	{
		return Socks5Message.GetRequiredLength<Socks5UdpHeader>(prefix);
	}

	/// <summary>
	/// Writes the encoded header to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the header.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		return Socks5Message.Encode(this, destination);
	}

	/// <summary>
	/// Tries to write the encoded header to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the header.</param>
	/// <param name="bytesWritten">The number of bytes written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is at least <see cref="EncodedLength" /> bytes long; otherwise, <see langword="false" />, with nothing written.</returns>
	public bool TryEncode(Span<byte> destination, out int bytesWritten)
	{
		return Socks5Message.TryEncode(this, destination, out bytesWritten);
	}

	static int ISocks5Message<Socks5UdpHeader>.Scan(ReadOnlySpan<byte> source)
	{
		return Socks5Address.Scan(source, HeaderLength);
	}

	void ISocks5Message<Socks5UdpHeader>.Write(Span<byte> destination)
	{
		destination[0] = 0;
		destination[1] = 0;
		destination[2] = Fragment;
		Address.Encode(destination.Slice(HeaderLength));
	}
}
