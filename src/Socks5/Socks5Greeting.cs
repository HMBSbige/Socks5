using System.Buffers;

namespace Socks5;

/// <summary>
/// Represents the methods that a client offers (VER, NMETHODS and METHODS, RFC 1928, Sec. 3).
/// </summary>
/// <remarks>
/// Equality compares the bytes of the methods, not the memory that holds them.
/// RFC 1928 calls for 1 to 255 methods; a greeting of none is encoded and decoded as well, which a strict peer may reject.
/// </remarks>
public readonly record struct Socks5Greeting : ISocks5Message<Socks5Greeting>
{
	/// <summary>
	/// The maximum length of an encoded greeting, in bytes: that of 255 methods.
	/// </summary>
	public const int MaxEncodedLength = 2 + byte.MaxValue;

	/// <summary>
	/// Initializes a greeting that offers <paramref name="methods" />.
	/// </summary>
	/// <param name="methods">The methods, one byte each, which the greeting references and which must not change while it is in use; values that <see cref="Socks5Method" /> does not name are kept.</param>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="methods" /> is longer than 255 bytes.</exception>
	public Socks5Greeting(ReadOnlyMemory<byte> methods)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThan(methods.Length, byte.MaxValue, nameof(methods));
		Methods = methods;
	}

	/// <summary>
	/// Gets the methods, one byte each, which reference the memory that the greeting was created or decoded from.
	/// </summary>
	public ReadOnlyMemory<byte> Methods { get; }

	/// <summary>
	/// Gets the length of the encoded greeting, in bytes.
	/// </summary>
	public int EncodedLength => 2 + Methods.Length;

	/// <summary>
	/// Decodes a greeting from the start of <paramref name="source" />.
	/// </summary>
	/// <param name="source">The bytes to decode; the decoded methods reference them.</param>
	/// <param name="value">The greeting; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the greeting; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if <paramref name="source" /> ends before the greeting does;
	/// or <see cref="OperationStatus.InvalidData" /> as soon as <paramref name="source" /> shows a version other than 5.
	/// </returns>
	public static OperationStatus Decode(ReadOnlyMemory<byte> source, out Socks5Greeting value, out int bytesConsumed)
	{
		OperationStatus status = Socks5Message.Scan<Socks5Greeting>(source.Span, out bytesConsumed);
		value = status is OperationStatus.Done ? new Socks5Greeting(source.Slice(2, bytesConsumed - 2)) : default;
		return status;
	}

	/// <summary>
	/// Returns a lower bound on the length of the greeting that starts with <paramref name="prefix" />, so that reading up to it never reads past the greeting.
	/// </summary>
	/// <param name="prefix">The bytes received so far.</param>
	/// <returns>
	/// The length of the greeting once <paramref name="prefix" /> determines it, otherwise that of the shortest valid greeting that starts with <paramref name="prefix" />;
	/// the length of <paramref name="prefix" /> if no valid greeting starts with it.
	/// <see cref="Decode" /> returns <see cref="OperationStatus.NeedMoreData" /> exactly when the result exceeds the length of <paramref name="prefix" />.
	/// </returns>
	public static int GetRequiredLength(ReadOnlySpan<byte> prefix)
	{
		return Socks5Message.GetRequiredLength<Socks5Greeting>(prefix);
	}

	/// <summary>
	/// Determines whether the greeting offers <paramref name="method" />.
	/// </summary>
	/// <param name="method">The method to look for.</param>
	/// <returns><see langword="true" /> if <see cref="Methods" /> contains <paramref name="method" />; otherwise, <see langword="false" />.</returns>
	public bool Contains(Socks5Method method)
	{
		return Methods.Span.Contains((byte)method);
	}

	/// <summary>
	/// Writes the encoded greeting to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the greeting.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		return Socks5Message.Encode(this, destination);
	}

	/// <summary>
	/// Tries to write the encoded greeting to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the greeting.</param>
	/// <param name="bytesWritten">The number of bytes written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is at least <see cref="EncodedLength" /> bytes long; otherwise, <see langword="false" />, with nothing written.</returns>
	public bool TryEncode(Span<byte> destination, out int bytesWritten)
	{
		return Socks5Message.TryEncode(this, destination, out bytesWritten);
	}

	/// <summary>
	/// Determines whether <paramref name="other" /> offers the same methods in the same order.
	/// </summary>
	/// <param name="other">The greeting to compare with.</param>
	/// <returns><see langword="true" /> if the greetings are equal; otherwise, <see langword="false" />.</returns>
	public bool Equals(Socks5Greeting other)
	{
		return Methods.Span.SequenceEqual(other.Methods.Span);
	}

	/// <summary>
	/// Returns a hash code consistent with <see cref="Equals(Socks5Greeting)" />.
	/// </summary>
	/// <returns>The hash code.</returns>
	public override int GetHashCode()
	{
		HashCode hash = new();
		hash.AddBytes(Methods.Span);
		return hash.ToHashCode();
	}

	static int ISocks5Message<Socks5Greeting>.Scan(ReadOnlySpan<byte> source)
	{
		return source switch
		{
			[not Socks5Message.Version, ..] => 0,
			[_, var count, ..] => 2 + count,
			_ => 2
		};
	}

	void ISocks5Message<Socks5Greeting>.Write(Span<byte> destination)
	{
		destination[0] = Socks5Message.Version;
		destination[1] = (byte)Methods.Length;
		Methods.Span.CopyTo(destination.Slice(2));
	}
}
