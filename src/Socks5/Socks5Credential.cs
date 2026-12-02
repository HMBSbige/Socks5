using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Socks5;

/// <summary>
/// Represents the user name and password that a client sends (VER, ULEN, UNAME, PLEN and PASSWD, RFC 1929, Sec. 2).
/// </summary>
/// <remarks>
/// Equality compares the bytes of the user name and the password, not the memory that holds them, in a time that depends only on their lengths,
/// so that an authenticator can compare with <c>==</c>.
/// RFC 1929 calls for 1 to 255 bytes in each field; an empty user name or password is encoded and decoded as well, which a strict peer may reject.
/// </remarks>
public readonly record struct Socks5Credential : ISocks5Message<Socks5Credential>
{
	/// <summary>
	/// The maximum length of an encoded credential, in bytes: that of a user name and a password of 255 bytes each.
	/// </summary>
	public const int MaxEncodedLength = 3 + byte.MaxValue + byte.MaxValue;

	/// <summary>
	/// Initializes a credential from a user name and a password, which are copied in UTF-8.
	/// </summary>
	/// <param name="userName">The user name, of up to 255 bytes in UTF-8.</param>
	/// <param name="password">The password, of up to 255 bytes in UTF-8.</param>
	/// <exception cref="ArgumentNullException"><paramref name="userName" /> or <paramref name="password" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="userName" /> or <paramref name="password" /> is longer than 255 bytes in UTF-8.</exception>
	public Socks5Credential(string userName, string password) : this(GetUtf8Bytes(userName, nameof(userName)), GetUtf8Bytes(password, nameof(password)))
	{
	}

	/// <summary>
	/// Initializes a credential that references a user name and a password, which must not change while the credential is in use.
	/// </summary>
	/// <param name="userName">The user name, of up to 255 bytes.</param>
	/// <param name="password">The password, of up to 255 bytes.</param>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="userName" /> or <paramref name="password" /> is longer than 255 bytes.</exception>
	public Socks5Credential(ReadOnlyMemory<byte> userName, ReadOnlyMemory<byte> password)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThan(userName.Length, byte.MaxValue, nameof(userName));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(password.Length, byte.MaxValue, nameof(password));
		UserName = userName;
		Password = password;
	}

	/// <summary>
	/// Gets the user name, which references the memory that the credential was created or decoded from.
	/// </summary>
	public ReadOnlyMemory<byte> UserName { get; }

	/// <summary>
	/// Gets the password, which references the memory that the credential was created or decoded from.
	/// </summary>
	public ReadOnlyMemory<byte> Password { get; }

	/// <summary>
	/// Gets the length of the encoded credential, in bytes.
	/// </summary>
	public int EncodedLength => 3 + UserName.Length + Password.Length;

	/// <summary>
	/// Decodes a credential from the start of <paramref name="source" />.
	/// </summary>
	/// <param name="source">The bytes to decode; the decoded user name and password reference them.</param>
	/// <param name="value">The credential; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the credential; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if <paramref name="source" /> ends before the credential does;
	/// or <see cref="OperationStatus.InvalidData" /> as soon as <paramref name="source" /> shows a version other than 1.
	/// </returns>
	public static OperationStatus Decode(ReadOnlyMemory<byte> source, out Socks5Credential value, out int bytesConsumed)
	{
		OperationStatus status = Socks5Message.Scan<Socks5Credential>(source.Span, out bytesConsumed);

		if (status is not OperationStatus.Done)
		{
			value = default;
			return status;
		}

		int userNameLength = source.Span[1];
		value = new Socks5Credential(source.Slice(2, userNameLength), source.Slice(3 + userNameLength, bytesConsumed - 3 - userNameLength));
		return status;
	}

	/// <summary>
	/// Returns a lower bound on the length of the credential that starts with <paramref name="prefix" />, so that reading up to it never reads past the credential.
	/// </summary>
	/// <param name="prefix">The bytes received so far.</param>
	/// <returns>
	/// The length of the credential once <paramref name="prefix" /> determines it, otherwise that of the shortest valid credential that starts with <paramref name="prefix" />;
	/// the length of <paramref name="prefix" /> if no valid credential starts with it.
	/// <see cref="Decode" /> returns <see cref="OperationStatus.NeedMoreData" /> exactly when the result exceeds the length of <paramref name="prefix" />.
	/// </returns>
	public static int GetRequiredLength(ReadOnlySpan<byte> prefix)
	{
		return Socks5Message.GetRequiredLength<Socks5Credential>(prefix);
	}

	/// <summary>
	/// Writes the encoded credential to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the credential.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		return Socks5Message.Encode(this, destination);
	}

	/// <summary>
	/// Tries to write the encoded credential to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the credential.</param>
	/// <param name="bytesWritten">The number of bytes written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is at least <see cref="EncodedLength" /> bytes long; otherwise, <see langword="false" />, with nothing written.</returns>
	public bool TryEncode(Span<byte> destination, out int bytesWritten)
	{
		return Socks5Message.TryEncode(this, destination, out bytesWritten);
	}

	/// <summary>
	/// Determines whether <paramref name="other" /> has the same user name and password.
	/// </summary>
	/// <param name="other">The credential to compare with.</param>
	/// <returns><see langword="true" /> if the credentials are equal; otherwise, <see langword="false" />.</returns>
	public bool Equals(Socks5Credential other)
	{
		// Both parts are compared, so that the time does not reveal whether the user name matched.
		return CryptographicOperations.FixedTimeEquals(UserName.Span, other.UserName.Span) & CryptographicOperations.FixedTimeEquals(Password.Span, other.Password.Span);
	}

	/// <summary>
	/// Returns a hash code consistent with <see cref="Equals(Socks5Credential)" />.
	/// </summary>
	/// <returns>The hash code.</returns>
	public override int GetHashCode()
	{
		HashCode hash = new();
		hash.AddBytes(UserName.Span);
		hash.AddBytes(Password.Span);
		return hash.ToHashCode();
	}

	/// <summary>
	/// Returns the user name, decoded as UTF-8; the password, and even its length, is left out.
	/// </summary>
	/// <returns>The user name.</returns>
	public override string ToString()
	{
		return Encoding.UTF8.GetString(UserName.Span);
	}

	static int ISocks5Message<Socks5Credential>.Scan(ReadOnlySpan<byte> source)
	{
		return source switch
		{
			[not Socks5Message.SubnegotiationVersion, ..] => 0,
			[_, var userNameLength, ..] when source.Length > 2 + userNameLength => 3 + userNameLength + source[2 + userNameLength],
			[_, var userNameLength, ..] => 3 + userNameLength,
			_ => 3
		};
	}

	void ISocks5Message<Socks5Credential>.Write(Span<byte> destination)
	{
		destination[0] = Socks5Message.SubnegotiationVersion;
		destination[1] = (byte)UserName.Length;
		UserName.Span.CopyTo(destination.Slice(2));
		destination[2 + UserName.Length] = (byte)Password.Length;
		Password.Span.CopyTo(destination.Slice(3 + UserName.Length));
	}

	private static byte[] GetUtf8Bytes(string value, string paramName)
	{
		ArgumentNullException.ThrowIfNull(value, paramName);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(Encoding.UTF8.GetByteCount(value), byte.MaxValue, paramName);
		return Encoding.UTF8.GetBytes(value);
	}
}
