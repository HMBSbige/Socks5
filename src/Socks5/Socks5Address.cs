using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;

namespace Socks5;

/// <summary>
/// Represents a SOCKS5 address and port (ATYP, ADDR and PORT, RFC 1928, Sec. 5): an IPv4 address, an IPv6 address or a domain name.
/// </summary>
/// <remarks>
/// <para>
/// An IP address is held inline and a domain name is referenced, so that decoding and encoding allocate nothing, nor does the bridge to <see cref="SocketAddress" />.
/// An IPv4-mapped IPv6 address is held as the IPv4 address, whatever its source. The default value is 0.0.0.0:0.
/// Equality compares the bytes of a domain name, not the memory that holds them.
/// </para>
/// <para>
/// A host given as text, or as its UTF-8 bytes, is an IPv4 address if it is exactly four dot-separated decimal octets from 0 to 255 without leading zeros,
/// an IPv6 address if it contains ':' and parses as one, and otherwise a domain name of 1 to 255 bytes;
/// so <c>127.1</c> and <c>010.1.2.3</c> are domain names, as Go reads them. A host with '%' (a zone) or '[' (a bracket) is rejected.
/// </para>
/// </remarks>
public readonly record struct Socks5Address : ISocks5Message<Socks5Address>, ISpanFormattable
{
	/// <summary>
	/// The maximum length of an encoded address, in bytes: that of a domain name of 255 bytes.
	/// </summary>
	public const int MaxEncodedLength = 1 + 1 + byte.MaxValue + 2;

	private const int IPv4Length = 4;

	private const int IPv6Length = 16;

	private readonly IPAddressBuffer _ipAddress;

	private readonly bool _isIPv6;

	/// <summary>
	/// Initializes an address from an IP address and a port.
	/// </summary>
	/// <param name="address">The IP address; an IPv4-mapped IPv6 address is held as IPv4, and a scope ID is dropped.</param>
	/// <param name="port">The port.</param>
	/// <exception cref="ArgumentNullException"><paramref name="address" /> is <see langword="null" />.</exception>
	public Socks5Address(IPAddress address, ushort port)
	{
		ArgumentNullException.ThrowIfNull(address);

		Span<byte> bytes = stackalloc byte[IPv6Length];
		_ = address.TryWriteBytes(bytes, out int length);
		this = new Socks5Address(bytes.Slice(0, length), port);
	}

	/// <summary>
	/// Initializes an address from a host, which is an IP address literal or a domain name by the rule of the remarks, and a port.
	/// </summary>
	/// <param name="host">The host; a domain name is copied in UTF-8.</param>
	/// <param name="port">The port.</param>
	/// <exception cref="ArgumentNullException"><paramref name="host" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="host" /> is empty, or contains '%' or '['.</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="host" /> is longer than 255 bytes in UTF-8.</exception>
	public Socks5Address(string host, ushort port)
	{
		ArgumentNullException.ThrowIfNull(host);
		this = FromHost(host, port, nameof(host));
	}

	/// <summary>
	/// Initializes an address from the UTF-8 bytes of a host, which is an IP address literal or a domain name by the rule of the remarks, and a port.
	/// </summary>
	/// <param name="host">The host; a domain name references these bytes, which must not change while the address is in use.</param>
	/// <param name="port">The port.</param>
	/// <exception cref="ArgumentException"><paramref name="host" /> is empty, or contains '%' or '['.</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="host" /> is longer than 255 bytes.</exception>
	public Socks5Address(ReadOnlyMemory<byte> host, ushort port)
	{
		Span<byte> ipAddress = stackalloc byte[IPv6Length];
		int ipAddressLength = ParseHost(host.Span, ipAddress, nameof(host));
		this = ipAddressLength is 0 ? new Socks5Address { DomainName = host, Port = port } : new Socks5Address(ipAddress.Slice(0, ipAddressLength), port);
	}

	/// <summary>
	/// Initializes an address from an <see cref="IPEndPoint" />, or from a <see cref="DnsEndPoint" /> whose host follows the rule of the remarks.
	/// </summary>
	/// <param name="endPoint">The end point.</param>
	/// <exception cref="ArgumentNullException"><paramref name="endPoint" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="endPoint" /> is of another type, or its host is empty or contains '%' or '['.</exception>
	/// <exception cref="ArgumentOutOfRangeException">The host of <paramref name="endPoint" /> is longer than 255 bytes in UTF-8.</exception>
	public Socks5Address(EndPoint endPoint)
	{
		ArgumentNullException.ThrowIfNull(endPoint);

		this = endPoint switch
		{
			IPEndPoint ip => new Socks5Address(ip.Address, (ushort)ip.Port),
			DnsEndPoint dns => FromHost(dns.Host, (ushort)dns.Port, nameof(endPoint)),
			_ => throw new ArgumentException("The end point is neither an IPEndPoint nor a DnsEndPoint.", nameof(endPoint))
		};
	}

	/// <summary>
	/// Initializes an address from a socket address of the <see cref="AddressFamily.InterNetwork" /> or <see cref="AddressFamily.InterNetworkV6" /> family, without allocating.
	/// </summary>
	/// <param name="socketAddress">The socket address; the flow information and scope ID of an IPv6 address are dropped.</param>
	/// <exception cref="ArgumentNullException"><paramref name="socketAddress" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="socketAddress" /> is of another family, or shorter than its family requires.</exception>
	public Socks5Address(SocketAddress socketAddress)
	{
		ArgumentNullException.ThrowIfNull(socketAddress);

		// sockaddr_in and sockaddr_in6 hold the port at bytes 2 and 3, the IPv4 address at 4 and the IPv6 address at 8, on Windows, Linux and macOS alike.
		ReadOnlySpan<byte> buffer = socketAddress.Buffer.Span.Slice(0, socketAddress.Size);

		ReadOnlySpan<byte> address = socketAddress.Family switch
		{
			AddressFamily.InterNetwork when buffer.Length >= 4 + IPv4Length => buffer.Slice(4, IPv4Length),
			AddressFamily.InterNetworkV6 when buffer.Length >= 8 + IPv6Length => buffer.Slice(8, IPv6Length),
			_ => throw new ArgumentException("The socket address is neither a complete IPv4 nor a complete IPv6 address.", nameof(socketAddress))
		};

		this = new Socks5Address(address, BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(2)));
	}

	// address is an IPv4 or IPv6 address.
	private Socks5Address(ReadOnlySpan<byte> address, ushort port)
	{
		if (address.StartsWith(IPv4MappedPrefix))
		{
			address = address.Slice(IPv4MappedPrefix.Length);
		}

		_isIPv6 = address.Length is IPv6Length;
		address.CopyTo(_ipAddress);
		Port = port;
	}

	/// <summary>
	/// Gets the type of the address.
	/// </summary>
	public Socks5AddressType Type => !DomainName.IsEmpty ? Socks5AddressType.DomainName : _isIPv6 ? Socks5AddressType.IPv6 : Socks5AddressType.IPv4;

	/// <summary>
	/// Gets the port.
	/// </summary>
	public ushort Port { get; private init; }

	/// <summary>
	/// Gets the domain name, which references the memory that the address was created or decoded from; empty unless <see cref="Type" /> is <see cref="Socks5AddressType.DomainName" />.
	/// </summary>
	public ReadOnlyMemory<byte> DomainName { get; private init; }

	/// <summary>
	/// Gets the length of the encoded address, in bytes.
	/// </summary>
	public int EncodedLength => (DomainName.IsEmpty ? 1 : 2) + Host.Length + 2;

	private static ReadOnlySpan<byte> IPv4MappedPrefix => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF];

	// The bytes of the IP address or of the domain name.
	[UnscopedRef]
	private ReadOnlySpan<byte> Host => DomainName.IsEmpty ? ((ReadOnlySpan<byte>)_ipAddress).Slice(0, _isIPv6 ? IPv6Length : IPv4Length) : DomainName.Span;

	/// <summary>
	/// Decodes an address from the start of <paramref name="source" />.
	/// </summary>
	/// <param name="source">The bytes to decode; a decoded domain name references them.</param>
	/// <param name="value">The address; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the address; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if <paramref name="source" /> ends before the address does;
	/// or <see cref="OperationStatus.InvalidData" /> as soon as <paramref name="source" /> shows an unknown address type or an empty domain name.
	/// </returns>
	public static OperationStatus Decode(ReadOnlyMemory<byte> source, out Socks5Address value, out int bytesConsumed)
	{
		OperationStatus status = Socks5Message.Scan<Socks5Address>(source.Span, out bytesConsumed);
		value = status is OperationStatus.Done ? Read(source.Slice(0, bytesConsumed)) : default;
		return status;
	}

	/// <summary>
	/// Returns a lower bound on the length of the address that starts with <paramref name="prefix" />, so that reading up to it never reads past the address.
	/// </summary>
	/// <param name="prefix">The bytes received so far.</param>
	/// <returns>
	/// The length of the address once <paramref name="prefix" /> determines it, otherwise that of the shortest valid address that starts with <paramref name="prefix" />;
	/// the length of <paramref name="prefix" /> if no valid address starts with it.
	/// <see cref="Decode" /> returns <see cref="OperationStatus.NeedMoreData" /> exactly when the result exceeds the length of <paramref name="prefix" />.
	/// </returns>
	public static int GetRequiredLength(ReadOnlySpan<byte> prefix)
	{
		return Socks5Message.GetRequiredLength<Socks5Address>(prefix);
	}

	/// <summary>
	/// Writes the encoded address to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the address.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		return Socks5Message.Encode(this, destination);
	}

	/// <summary>
	/// Tries to write the encoded address to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the address.</param>
	/// <param name="bytesWritten">The number of bytes written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is at least <see cref="EncodedLength" /> bytes long; otherwise, <see langword="false" />, with nothing written.</returns>
	public bool TryEncode(Span<byte> destination, out int bytesWritten)
	{
		return Socks5Message.TryEncode(this, destination, out bytesWritten);
	}

	/// <summary>
	/// Returns the address as an end point.
	/// </summary>
	/// <returns>An <see cref="IPEndPoint" /> for an IP address; a <see cref="DnsEndPoint" /> for a domain name, decoded from UTF-8.</returns>
	public EndPoint ToEndPoint()
	{
		return DomainName.IsEmpty ? new IPEndPoint(new IPAddress(Host), Port) : new DnsEndPoint(Encoding.UTF8.GetString(DomainName.Span), Port);
	}

	/// <summary>
	/// Tries to write the IP address and port to <paramref name="destination" /> in the layout of its family, without allocating, and sets its <see cref="SocketAddress.Size" />.
	/// </summary>
	/// <remarks>The flow information and scope ID of an IPv6 socket address are zeroed. An IPv4 address is written IPv4-mapped into an IPv6 socket address, for dual-mode sockets.</remarks>
	/// <param name="destination">The socket address to overwrite, whose family stays as it is.</param>
	/// <returns>
	/// <see langword="true" /> on success; <see langword="false" />, with nothing written, for a domain name, for an IPv6 address into an <see cref="AddressFamily.InterNetwork" /> socket address,
	/// or for a socket address of another family or shorter than its family requires.
	/// </returns>
	/// <exception cref="ArgumentNullException"><paramref name="destination" /> is <see langword="null" />.</exception>
	public bool TryCopyTo(SocketAddress destination)
	{
		ArgumentNullException.ThrowIfNull(destination);

		AddressFamily family = destination.Family;

		if ((family, Type) is not ((AddressFamily.InterNetwork, Socks5AddressType.IPv4) or (AddressFamily.InterNetworkV6, Socks5AddressType.IPv4 or Socks5AddressType.IPv6)))
		{
			return false;
		}

		int size = SocketAddress.GetMaximumAddressSize(family);
		Span<byte> buffer = destination.Buffer.Span;

		if (buffer.Length < size)
		{
			return false;
		}

		// Everything after the family is written, so that sin_zero, sin6_flowinfo and sin6_scope_id are zero.
		buffer = buffer.Slice(0, size);
		buffer.Slice(2).Clear();
		BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(2), Port);

		if (family is AddressFamily.InterNetwork)
		{
			Host.CopyTo(buffer.Slice(4));
		}
		else if (_isIPv6)
		{
			Host.CopyTo(buffer.Slice(8));
		}
		else
		{
			IPv4MappedPrefix.CopyTo(buffer.Slice(8));
			Host.CopyTo(buffer.Slice(8 + IPv4MappedPrefix.Length));
		}

		destination.Size = size;
		return true;
	}

	/// <summary>
	/// Determines whether <paramref name="other" /> has the same type, address and port.
	/// </summary>
	/// <param name="other">The address to compare with.</param>
	/// <returns><see langword="true" /> if the addresses are equal; otherwise, <see langword="false" />.</returns>
	public bool Equals(Socks5Address other)
	{
		return Type == other.Type && Port == other.Port && Host.SequenceEqual(other.Host);
	}

	/// <summary>
	/// Returns a hash code consistent with <see cref="Equals(Socks5Address)" />.
	/// </summary>
	/// <returns>The hash code.</returns>
	public override int GetHashCode()
	{
		HashCode hash = new();
		hash.Add(Type);
		hash.Add(Port);
		hash.AddBytes(Host);
		return hash.ToHashCode();
	}

	/// <summary>
	/// Returns the address and port as text, such as <c>192.0.2.1:80</c>, <c>[2001:db8::1]:80</c> or <c>example.com:80</c>.
	/// </summary>
	/// <returns>The address and port, with a domain name decoded from UTF-8.</returns>
	public override string ToString()
	{
		return string.Create(CultureInfo.InvariantCulture, $"{this}");
	}

	/// <summary>
	/// Tries to write the address and port as <see cref="ToString()" /> returns them to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the text.</param>
	/// <param name="charsWritten">The number of characters written; 0 on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="destination" /> is long enough; otherwise, <see langword="false" />.</returns>
	public bool TryFormat(Span<char> destination, out int charsWritten)
	{
		ReadOnlySpan<byte> host = Host;

		if (Type is Socks5AddressType.IPv4)
		{
			return destination.TryWrite(CultureInfo.InvariantCulture, $"{host[0]}.{host[1]}.{host[2]}.{host[3]}:{Port}", out charsWritten);
		}

		if (Type is Socks5AddressType.IPv6)
		{
			return destination.TryWrite(CultureInfo.InvariantCulture, $"[{new IPAddress(host)}]:{Port}", out charsWritten);
		}

		if (Encoding.UTF8.TryGetChars(host, destination, out int nameLength) && destination.Slice(nameLength).TryWrite(CultureInfo.InvariantCulture, $":{Port}", out int portLength))
		{
			charsWritten = nameLength + portLength;
			return true;
		}

		charsWritten = 0;
		return false;
	}

	bool ISpanFormattable.TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format, IFormatProvider? provider)
	{
		return TryFormat(destination, out charsWritten);
	}

	string IFormattable.ToString(string? format, IFormatProvider? formatProvider)
	{
		return ToString();
	}

	static int ISocks5Message<Socks5Address>.Scan(ReadOnlySpan<byte> source)
	{
		return Scan(source, 0);
	}

	void ISocks5Message<Socks5Address>.Write(Span<byte> destination)
	{
		destination[0] = (byte)Type;
		Span<byte> host = destination.Slice(1, destination.Length - 3);

		if (!DomainName.IsEmpty)
		{
			host[0] = (byte)DomainName.Length;
			host = host.Slice(1);
		}

		Host.CopyTo(host);
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(destination.Length - 2), Port);
	}

	// The scanner of ISocks5Message for an address at offset in a message; the length includes the bytes before offset.
	internal static int Scan(ReadOnlySpan<byte> message, int offset)
	{
		ReadOnlySpan<byte> address = message.Length > offset ? message.Slice(offset) : [];

		// ATYP, the address, and two bytes of port; the shortest valid address has a domain name of 1 byte.
		int length = address switch
		{
			[] => 1 + 1 + 1 + 2,
			[(byte)Socks5AddressType.IPv4, ..] => 1 + IPv4Length + 2,
			[(byte)Socks5AddressType.IPv6, ..] => 1 + IPv6Length + 2,
			[(byte)Socks5AddressType.DomainName] => 1 + 1 + 1 + 2,
			[(byte)Socks5AddressType.DomainName, > 0 and var nameLength, ..] => 1 + 1 + nameLength + 2,
			_ => 0
		};

		return length is 0 ? 0 : offset + length;
	}

	// The address with its domain name copied into an array of its own, for one that references a buffer about to be reused.
	internal Socks5Address ToOwned()
	{
		return DomainName.IsEmpty ? this : this with { DomainName = DomainName.ToArray() };
	}

	// Reads an address that Scan found complete in exactly these bytes.
	internal static Socks5Address Read(ReadOnlyMemory<byte> encoded)
	{
		ReadOnlySpan<byte> span = encoded.Span;
		ushort port = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(span.Length - 2));
		return span[0] is (byte)Socks5AddressType.DomainName ? new Socks5Address { DomainName = encoded.Slice(2, span[1]), Port = port } : new Socks5Address(span.Slice(1, span.Length - 3), port);
	}

	private static Socks5Address FromHost(string host, ushort port, string paramName)
	{
		Span<byte> utf8 = stackalloc byte[byte.MaxValue];

		if (!Encoding.UTF8.TryGetBytes(host, utf8, out int length))
		{
			throw new ArgumentOutOfRangeException(paramName, "The host is longer than 255 bytes in UTF-8.");
		}

		utf8 = utf8.Slice(0, length);
		Span<byte> ipAddress = stackalloc byte[IPv6Length];
		int ipAddressLength = ParseHost(utf8, ipAddress, paramName);
		return ipAddressLength is 0 ? new Socks5Address { DomainName = utf8.ToArray(), Port = port } : new Socks5Address(ipAddress.Slice(0, ipAddressLength), port);
	}

	// Writes the IP address that host spells to ipAddress and returns its length, or returns 0 for a domain name.
	private static int ParseHost(ReadOnlySpan<byte> host, Span<byte> ipAddress, string paramName)
	{
		if (host.ContainsAny("%["u8))
		{
			throw new ArgumentException("The host contains '%' or '['; give an IPv6 address without a zone or brackets.", paramName);
		}

		if (TryParseIPv4(host, ipAddress))
		{
			return IPv4Length;
		}

		// IPAddress.TryParse also reads IPv4 addresses such as 127.1, which are domain names here; it reads text with ':' only as IPv6.
		if (host.Contains((byte)':') && IPAddress.TryParse(host, out IPAddress? address))
		{
			_ = address.TryWriteBytes(ipAddress, out int length);
			return length;
		}

		if (host.IsEmpty)
		{
			throw new ArgumentException("The host is empty.", paramName);
		}

		ArgumentOutOfRangeException.ThrowIfGreaterThan(host.Length, byte.MaxValue, paramName);
		return 0;
	}

	private static bool TryParseIPv4(ReadOnlySpan<byte> text, Span<byte> ipAddress)
	{
		if (text.Count((byte)'.') is not IPv4Length - 1)
		{
			return false;
		}

		for (int i = 0; i < IPv4Length; i++)
		{
			int dot = text.IndexOf((byte)'.');
			ReadOnlySpan<byte> octet = dot < 0 ? text : text.Slice(0, dot);

			// byte.TryParse ignores trailing NULs.
			if (octet is [(byte)'0', _, ..] || octet.ContainsAnyExceptInRange((byte)'0', (byte)'9') || !byte.TryParse(octet, NumberStyles.None, CultureInfo.InvariantCulture, out ipAddress[i]))
			{
				return false;
			}

			text = text.Slice(dot + 1);
		}

		return true;
	}

	[InlineArray(IPv6Length)]
	private struct IPAddressBuffer
	{
		private byte _element;
	}
}
