using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Socks5.Tests;

public sealed class Socks5AddressTests
{
	[Test]
	[Arguments("1.2.3.4", Socks5AddressType.IPv4, "1.2.3.4:80")]
	[Arguments("0.0.0.0", Socks5AddressType.IPv4, "0.0.0.0:80")]
	[Arguments("255.255.255.255", Socks5AddressType.IPv4, "255.255.255.255:80")]
	[Arguments("::1", Socks5AddressType.IPv6, "[::1]:80")]
	[Arguments("2001:DB8::1", Socks5AddressType.IPv6, "[2001:db8::1]:80")]
	[Arguments("::ffff:1.2.3.4", Socks5AddressType.IPv4, "1.2.3.4:80")]
	[Arguments("1", Socks5AddressType.DomainName, "1:80")]
	[Arguments("127.1", Socks5AddressType.DomainName, "127.1:80")]
	[Arguments("0x7f.1", Socks5AddressType.DomainName, "0x7f.1:80")]
	[Arguments("010.1.2.3", Socks5AddressType.DomainName, "010.1.2.3:80")]
	[Arguments("1.2.3.04", Socks5AddressType.DomainName, "1.2.3.04:80")]
	[Arguments("256.1.2.3", Socks5AddressType.DomainName, "256.1.2.3:80")]
	[Arguments("1.2.3.4.5", Socks5AddressType.DomainName, "1.2.3.4.5:80")]
	[Arguments("1.2.3.", Socks5AddressType.DomainName, "1.2.3.:80")]
	[Arguments("+1.2.3.4", Socks5AddressType.DomainName, "+1.2.3.4:80")]
	[Arguments("1.2.3.4\0", Socks5AddressType.DomainName, "1.2.3.4\0:80")]
	[Arguments("1\0.2.3.4", Socks5AddressType.DomainName, "1\0.2.3.4:80")]
	[Arguments("a:b", Socks5AddressType.DomainName, "a:b:80")]
	[Arguments("example.com", Socks5AddressType.DomainName, "example.com:80")]
	[Arguments("bücher.example", Socks5AddressType.DomainName, "bücher.example:80")]
	public async Task Host_FollowsTheHostRule(string host, Socks5AddressType type, string text)
	{
		Socks5Address address = new(host, 80);

		await Assert.That(address.Type).IsEqualTo(type);
		await Assert.That(address.Port).IsEqualTo((ushort)80);
		await Assert.That(address.ToString()).IsEqualTo(text);
		await Assert.That(Encoding.UTF8.GetString(address.DomainName.Span)).IsEqualTo(type is Socks5AddressType.DomainName ? host : "");
		await Assert.That(new Socks5Address(Encoding.UTF8.GetBytes(host), 80)).IsEqualTo(address);
		await Assert.That(new Socks5Address(new DnsEndPoint(host, 80))).IsEqualTo(address);
	}

	[Test]
	[Arguments("[::1]")]
	[Arguments("[::1]:80")]
	[Arguments("fe80::1%3")]
	[Arguments("example.com%eth0")]
	public async Task Host_WithZoneOrBracket_Throws(string host)
	{
		await Assert.That(() => new Socks5Address(host, 80)).ThrowsExactly<ArgumentException>().WithParameterName("host");
		await Assert.That(() => new Socks5Address(Encoding.UTF8.GetBytes(host), 80)).ThrowsExactly<ArgumentException>().WithParameterName("host");
		await Assert.That(() => new Socks5Address(new DnsEndPoint(host, 80))).ThrowsExactly<ArgumentException>().WithParameterName("endPoint");
	}

	[Test]
	[Arguments("a", 255)]
	[Arguments("€", 85)]
	public async Task DomainName_Of255Utf8Bytes_IsAccepted(string unit, int count)
	{
		string host = string.Concat(Enumerable.Repeat(unit, count));

		Socks5Address address = new(host, 80);

		await Assert.That(address.Type).IsEqualTo(Socks5AddressType.DomainName);
		await Assert.That(address.EncodedLength).IsEqualTo(Socks5Address.MaxEncodedLength);
		await Assert.That(new Socks5Address(Encoding.UTF8.GetBytes(host), 80)).IsEqualTo(address);
	}

	[Test]
	[Arguments("a", 256)]
	[Arguments("€", 86)]
	[Arguments("é", 128)]
	public async Task DomainName_Over255Utf8Bytes_Throws(string unit, int count)
	{
		string host = string.Concat(Enumerable.Repeat(unit, count));

		await Assert.That(() => new Socks5Address(host, 80)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("host");
		await Assert.That(() => new Socks5Address(Encoding.UTF8.GetBytes(host), 80)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("host");
		await Assert.That(() => new Socks5Address(new DnsEndPoint(host, 80))).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("endPoint");
	}

	[Test]
	public async Task Constructors_RejectMissingArguments()
	{
		await Assert.That(() => new Socks5Address("", 80)).ThrowsExactly<ArgumentException>().WithParameterName("host");
		await Assert.That(() => new Socks5Address(ReadOnlyMemory<byte>.Empty, 80)).ThrowsExactly<ArgumentException>().WithParameterName("host");
		await Assert.That(() => new Socks5Address((string)null!, 80)).ThrowsExactly<ArgumentNullException>().WithParameterName("host");
		await Assert.That(() => new Socks5Address((IPAddress)null!, 80)).ThrowsExactly<ArgumentNullException>().WithParameterName("address");
		await Assert.That(() => new Socks5Address((EndPoint)null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("endPoint");
		await Assert.That(() => new Socks5Address((SocketAddress)null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("socketAddress");
		await Assert.That(() => default(Socks5Address).TryCopyTo(null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("destination");
		await Assert.That(() => new Socks5Address(new UnixDomainSocketEndPoint("socket"))).ThrowsExactly<ArgumentException>().WithParameterName("endPoint");
	}

	[Test]
	[Arguments("1.2.3.4", "1.2.3.4:80")]
	[Arguments("::ffff:1.2.3.4", "1.2.3.4:80")]
	[Arguments("::", "[::]:80")]
	[Arguments("fe80::1%3", "[fe80::1]:80")]
	public async Task IPAddress_IsHeldWithoutMappingOrScope(string ip, string text)
	{
		Socks5Address address = new(IPAddress.Parse(ip), 80);

		await Assert.That(address.ToString()).IsEqualTo(text);
		await Assert.That(address.DomainName.IsEmpty).IsTrue();
		await Assert.That(new Socks5Address(new IPEndPoint(IPAddress.Parse(ip), 80))).IsEqualTo(address);
	}

	[Test]
	[Arguments("1.2.3.4")]
	[Arguments("2001:db8::1")]
	[Arguments("example.com")]
	public async Task ToEndPoint_RoundTrips(string host)
	{
		Socks5Address address = new(host, ushort.MaxValue);
		EndPoint expected = address.Type is Socks5AddressType.DomainName ? new DnsEndPoint(host, ushort.MaxValue) : new IPEndPoint(IPAddress.Parse(host), ushort.MaxValue);

		await Assert.That(address.ToEndPoint()).IsEqualTo(expected);
		await Assert.That(new Socks5Address(address.ToEndPoint())).IsEqualTo(address);
	}

	[Test]
	public async Task Default_IsUnspecifiedIPv4()
	{
		Socks5Address address = default;

		await Assert.That(address.Type).IsEqualTo(Socks5AddressType.IPv4);
		await Assert.That(address.Port).IsEqualTo((ushort)0);
		await Assert.That(address.DomainName.IsEmpty).IsTrue();
		await Assert.That(address).IsEqualTo(new Socks5Address(IPAddress.Any, 0));
		await Assert.That(address.ToEndPoint()).IsEqualTo(new IPEndPoint(IPAddress.Any, 0));
	}

	[Test]
	[Arguments("1.2.3.4", 0, "1.2.3.4:0")]
	[Arguments("255.255.255.255", 65535, "255.255.255.255:65535")]
	[Arguments("2001:db8::1", 443, "[2001:db8::1]:443")]
	[Arguments("bücher.example", 80, "bücher.example:80")]
	public async Task TryFormat_WritesHostAndPort(string host, int port, string text)
	{
		Socks5Address address = new(host, (ushort)port);
		char[] exact = new char[text.Length];

		bool formatted = address.TryFormat(exact, out int charsWritten);
		bool shortFormatted = address.TryFormat(new char[text.Length - 1], out int shortWritten);

		await Assert.That(formatted).IsTrue();
		await Assert.That(new string(exact, 0, charsWritten)).IsEqualTo(text);
		await Assert.That(shortFormatted).IsFalse();
		await Assert.That(shortWritten).IsEqualTo(0);
		await Assert.That($"{address}").IsEqualTo(text);
	}

	[Test]
	[Arguments("1.2.3.4", AddressFamily.InterNetwork, "1.2.3.4")]
	[Arguments("1.2.3.4", AddressFamily.InterNetworkV6, "::ffff:1.2.3.4")]
	[Arguments("2001:db8::1", AddressFamily.InterNetworkV6, "2001:db8::1")]
	public async Task TryCopyTo_WritesTheSocketAddress(string host, AddressFamily family, string expected)
	{
		Socks5Address address = new(host, 0x1234);
		SocketAddress socketAddress = new(family) { Size = 2 };
		socketAddress.Buffer.Span.Slice(2).Fill(0xCC);

		bool copied = address.TryCopyTo(socketAddress);

		await Assert.That(copied).IsTrue();
		await Assert.That(socketAddress).IsEqualTo(new IPEndPoint(IPAddress.Parse(expected), 0x1234).Serialize());
		await Assert.That(new Socks5Address(socketAddress)).IsEqualTo(address);
	}

	[Test]
	[Arguments("example.com", AddressFamily.InterNetwork, 16)]
	[Arguments("example.com", AddressFamily.InterNetworkV6, 28)]
	[Arguments("::1", AddressFamily.InterNetwork, 16)]
	[Arguments("1.2.3.4", AddressFamily.InterNetwork, 8)]
	[Arguments("1.2.3.4", AddressFamily.InterNetworkV6, 16)]
	[Arguments("1.2.3.4", AddressFamily.Unix, 110)]
	public async Task TryCopyTo_FailsWithoutWriting(string host, AddressFamily family, int size)
	{
		SocketAddress socketAddress = new(family, size);
		socketAddress.Buffer.Span.Slice(2).Fill(0xCC);
		string before = Convert.ToHexString(socketAddress.Buffer.Span);

		bool copied = new Socks5Address(host, 80).TryCopyTo(socketAddress);

		await Assert.That(copied).IsFalse();
		await Assert.That(Convert.ToHexString(socketAddress.Buffer.Span)).IsEqualTo(before);
		await Assert.That(socketAddress.Size).IsEqualTo(size);
	}

	[Test]
	[Arguments("1.2.3.4", "1.2.3.4:80")]
	[Arguments("::ffff:1.2.3.4", "1.2.3.4:80")]
	[Arguments("fe80::1%3", "[fe80::1]:80")]
	public async Task SocketAddress_IsReadWithoutMappingOrScope(string ip, string text)
	{
		Socks5Address address = new(new IPEndPoint(IPAddress.Parse(ip), 80).Serialize());

		await Assert.That(address.ToString()).IsEqualTo(text);
		await Assert.That(address).IsEqualTo(new Socks5Address(IPAddress.Parse(ip), 80));
	}

	[Test]
	public async Task IPAddress_IsCopiedFromItsSource()
	{
		byte[] host = "1.2.3.4"u8.ToArray();
		byte[] request = TestHex.Parse("05010001010203040050");
		Socks5Address constructed = new(host, 80);
		_ = Socks5Request.Decode(request, out Socks5Request decoded, out _);

		host.AsSpan().Fill((byte)'9');
		request.AsSpan().Clear();

		await Assert.That(constructed.ToString()).IsEqualTo("1.2.3.4:80");
		await Assert.That(decoded.Destination.ToString()).IsEqualTo("1.2.3.4:80");
	}

	[Test]
	[Arguments(AddressFamily.InterNetwork, 7)]
	[Arguments(AddressFamily.InterNetworkV6, 16)]
	[Arguments(AddressFamily.Unix, 110)]
	public async Task SocketAddress_OfOtherFamilyOrIncomplete_Throws(AddressFamily family, int size)
	{
		SocketAddress socketAddress = new(family, size);

		await Assert.That(() => new Socks5Address(socketAddress)).ThrowsExactly<ArgumentException>().WithParameterName("socketAddress");
	}
}
