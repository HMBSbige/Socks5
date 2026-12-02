using System.Buffers;

namespace Socks5;

/// <summary>
/// Represents the method that a server selects (VER and METHOD, RFC 1928, Sec. 3).
/// </summary>
public readonly record struct Socks5MethodSelection : ISocks5Message<Socks5MethodSelection>
{
	/// <summary>
	/// The length of an encoded method selection, in bytes.
	/// </summary>
	public const int MaxEncodedLength = 2;

	/// <summary>
	/// Initializes a selection of <paramref name="method" />.
	/// </summary>
	/// <param name="method">The selected method, or <see cref="Socks5Method.NoAcceptableMethods" />.</param>
	public Socks5MethodSelection(Socks5Method method)
	{
		Method = method;
	}

	/// <summary>
	/// Gets the selected method, or <see cref="Socks5Method.NoAcceptableMethods" />; a value that <see cref="Socks5Method" /> does not name is kept as decoded.
	/// </summary>
	public Socks5Method Method { get; }

	/// <summary>
	/// Gets the length of the encoded method selection, in bytes.
	/// </summary>
	public int EncodedLength => MaxEncodedLength;

	/// <summary>
	/// Decodes a method selection from the start of <paramref name="source" />.
	/// </summary>
	/// <param name="source">The bytes to decode.</param>
	/// <param name="value">The method selection; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the method selection; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if <paramref name="source" /> is shorter than 2 bytes;
	/// or <see cref="OperationStatus.InvalidData" /> as soon as <paramref name="source" /> shows a version other than 5.
	/// </returns>
	public static OperationStatus Decode(ReadOnlySpan<byte> source, out Socks5MethodSelection value, out int bytesConsumed)
	{
		OperationStatus status = Socks5Message.Scan<Socks5MethodSelection>(source, out bytesConsumed);
		value = status is OperationStatus.Done ? new Socks5MethodSelection((Socks5Method)source[1]) : default;
		return status;
	}

	/// <summary>
	/// Returns the length of the method selection that starts with <paramref name="prefix" />, so that reading up to it never reads past the method selection.
	/// </summary>
	/// <param name="prefix">The bytes received so far.</param>
	/// <returns>
	/// 2; the length of <paramref name="prefix" /> if no valid method selection starts with it.
	/// <see cref="Decode" /> returns <see cref="OperationStatus.NeedMoreData" /> exactly when the result exceeds the length of <paramref name="prefix" />.
	/// </returns>
	public static int GetRequiredLength(ReadOnlySpan<byte> prefix)
	{
		return Socks5Message.GetRequiredLength<Socks5MethodSelection>(prefix);
	}

	/// <summary>
	/// Writes the encoded method selection to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the method selection.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		return Socks5Message.Encode(this, destination);
	}

	/// <summary>
	/// Tries to write the encoded method selection to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the method selection.</param>
	/// <param name="bytesWritten">The number of bytes written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is at least <see cref="EncodedLength" /> bytes long; otherwise, <see langword="false" />, with nothing written.</returns>
	public bool TryEncode(Span<byte> destination, out int bytesWritten)
	{
		return Socks5Message.TryEncode(this, destination, out bytesWritten);
	}

	static int ISocks5Message<Socks5MethodSelection>.Scan(ReadOnlySpan<byte> source)
	{
		return source is [not Socks5Message.Version, ..] ? 0 : MaxEncodedLength;
	}

	void ISocks5Message<Socks5MethodSelection>.Write(Span<byte> destination)
	{
		destination[0] = Socks5Message.Version;
		destination[1] = (byte)Method;
	}
}
