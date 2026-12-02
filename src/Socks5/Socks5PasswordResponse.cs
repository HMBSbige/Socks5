using System.Buffers;

namespace Socks5;

/// <summary>
/// Represents the answer of a server to a credential (VER and STATUS, RFC 1929, Sec. 2).
/// </summary>
/// <remarks>Decoding accepts version 1 or 5, as deployed servers send both; encoding writes 1.</remarks>
public readonly record struct Socks5PasswordResponse : ISocks5Message<Socks5PasswordResponse>
{
	/// <summary>
	/// The length of an encoded password response, in bytes.
	/// </summary>
	public const int MaxEncodedLength = 2;

	/// <summary>
	/// Initializes a password response with <paramref name="status" />.
	/// </summary>
	/// <param name="status">The status: 0 for success, any other value for failure.</param>
	public Socks5PasswordResponse(byte status)
	{
		Status = status;
	}

	/// <summary>
	/// Gets the status: 0 for success, any other value for failure.
	/// </summary>
	public byte Status { get; }

	/// <summary>
	/// Gets a value that indicates whether the server accepted the credential, which is whether <see cref="Status" /> is 0.
	/// </summary>
	public bool Succeeded => Status is 0;

	/// <summary>
	/// Gets the length of the encoded password response, in bytes.
	/// </summary>
	public int EncodedLength => MaxEncodedLength;

	/// <summary>
	/// Decodes a password response from the start of <paramref name="source" />.
	/// </summary>
	/// <param name="source">The bytes to decode.</param>
	/// <param name="value">The password response; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the password response; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if <paramref name="source" /> is shorter than 2 bytes;
	/// or <see cref="OperationStatus.InvalidData" /> as soon as <paramref name="source" /> shows a version other than 1 or 5.
	/// </returns>
	public static OperationStatus Decode(ReadOnlySpan<byte> source, out Socks5PasswordResponse value, out int bytesConsumed)
	{
		OperationStatus status = Socks5Message.Scan<Socks5PasswordResponse>(source, out bytesConsumed);
		value = status is OperationStatus.Done ? new Socks5PasswordResponse(source[1]) : default;
		return status;
	}

	/// <summary>
	/// Returns the length of the password response that starts with <paramref name="prefix" />, so that reading up to it never reads past the password response.
	/// </summary>
	/// <param name="prefix">The bytes received so far.</param>
	/// <returns>
	/// 2; the length of <paramref name="prefix" /> if no valid password response starts with it.
	/// <see cref="Decode" /> returns <see cref="OperationStatus.NeedMoreData" /> exactly when the result exceeds the length of <paramref name="prefix" />.
	/// </returns>
	public static int GetRequiredLength(ReadOnlySpan<byte> prefix)
	{
		return Socks5Message.GetRequiredLength<Socks5PasswordResponse>(prefix);
	}

	/// <summary>
	/// Writes the encoded password response to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the password response.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		return Socks5Message.Encode(this, destination);
	}

	/// <summary>
	/// Tries to write the encoded password response to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the password response.</param>
	/// <param name="bytesWritten">The number of bytes written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is at least <see cref="EncodedLength" /> bytes long; otherwise, <see langword="false" />, with nothing written.</returns>
	public bool TryEncode(Span<byte> destination, out int bytesWritten)
	{
		return Socks5Message.TryEncode(this, destination, out bytesWritten);
	}

	static int ISocks5Message<Socks5PasswordResponse>.Scan(ReadOnlySpan<byte> source)
	{
		return source is [not (Socks5Message.SubnegotiationVersion or Socks5Message.Version), ..] ? 0 : MaxEncodedLength;
	}

	void ISocks5Message<Socks5PasswordResponse>.Write(Span<byte> destination)
	{
		destination[0] = Socks5Message.SubnegotiationVersion;
		destination[1] = Status;
	}
}
