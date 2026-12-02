using static Socks5.Tests.CodecData;

namespace Socks5.Tests;

public sealed class MessageTests
{
	private static readonly Socks5Address Example = new("example.com", 80);

	public static IEnumerable<Func<(object Left, object Right, bool Equal)>> Pairs()
	{
		Socks5Address copy = new(H("6578616D706C652E636F6D"), 80);

		(object, object, bool)[] pairs =
		[
			(Example, copy, true),
			(Example, new Socks5Address("Example.com", 80), false),
			(Example, new Socks5Address("example.com", 81), false),
			(new Socks5Address("1.2.3.4", 80), DecodeAddress(MappedIPv4), true),
			(new Socks5Address("1.2.3.4", 80), DecodeAddress("0307312E322E332E340050"), false),
			(new Socks5Address("0.0.0.0", 0), default(Socks5Address), true),
			(new Socks5Address("::", 0), default(Socks5Address), false),
			(new Socks5Greeting(H("0002")), new Socks5Greeting(H("000280").AsMemory(0, 2)), true),
			(new Socks5Greeting(H("0002")), new Socks5Greeting(H("0200")), false),
			(new Socks5Greeting(ReadOnlyMemory<byte>.Empty), default(Socks5Greeting), true),
			(new Socks5MethodSelection(Socks5Method.NoAuthentication), default(Socks5MethodSelection), true),
			(new Socks5MethodSelection(Socks5Method.NoAuthentication), new Socks5MethodSelection(Socks5Method.UsernamePassword), false),
			(new Socks5Credential("ab", ""), new Socks5Credential(H("6162"), ReadOnlyMemory<byte>.Empty), true),
			(new Socks5Credential("ab", ""), new Socks5Credential("a", "b"), false),
			(new Socks5PasswordResponse(0), default(Socks5PasswordResponse), true),
			(new Socks5PasswordResponse(0), new Socks5PasswordResponse(1), false),
			(new Socks5Request(Socks5Command.Connect, Example), new Socks5Request(Socks5Command.Connect, copy), true),
			(new Socks5Request(Socks5Command.Connect, Example), new Socks5Request(Socks5Command.Bind, copy), false),
			(new Socks5Response(Socks5Reply.Succeeded, Example), new Socks5Response(Socks5Reply.Succeeded, copy), true),
			(new Socks5Response(Socks5Reply.Succeeded, Example), new Socks5Response(Socks5Reply.GeneralFailure, copy), false),
			(new Socks5UdpHeader(Example), new Socks5UdpHeader(copy), true),
			(new Socks5UdpHeader(Example), new Socks5UdpHeader(copy, 1), false),
		];

		return pairs.Select(p => new Func<(object, object, bool)>(() => p));
	}

	[Test]
	[MethodDataSource(nameof(Pairs))]
	public async Task Equals_ComparesContentNotMemory(object left, object right, bool equal)
	{
		await Assert.That(left.Equals(right)).IsEqualTo(equal);
		await Assert.That(right.Equals(left)).IsEqualTo(equal);

		if (equal)
		{
			await Assert.That(left.GetHashCode()).IsEqualTo(right.GetHashCode());
		}
	}

	[Test]
	public async Task Credential_ToString_LeavesOutThePassword()
	{
		await Assert.That(new Socks5Credential("user", "password").ToString()).IsEqualTo("user");
	}

	[Test]
	public async Task ByteFields_ReferenceTheirSource()
	{
		byte[] host = H("61");
		byte[] methods = H("00");
		byte[] userName = H("75");
		byte[] password = H("70");
		byte[] request = H("0501000301610050");
		byte[] greeting = H("050100");
		byte[] credential = H("0101750170");
		Socks5Address address = new(host, 80);
		Socks5Greeting constructedGreeting = new(methods);
		Socks5Credential constructedCredential = new(userName, password);
		_ = Socks5Request.Decode(request, out Socks5Request decodedRequest, out _);
		_ = Socks5Greeting.Decode(greeting, out Socks5Greeting decodedGreeting, out _);
		_ = Socks5Credential.Decode(credential, out Socks5Credential decodedCredential, out _);

		foreach (byte[] source in (byte[][])[host, methods, userName, password])
		{
			source[0] = 0x7A;
		}

		request[5] = greeting[2] = credential[2] = credential[4] = 0x7A;

		await Assert.That(Convert.ToHexString(address.DomainName.Span)).IsEqualTo("7A");
		await Assert.That(Convert.ToHexString(constructedGreeting.Methods.Span)).IsEqualTo("7A");
		await Assert.That(Convert.ToHexString(constructedCredential.UserName.Span)).IsEqualTo("7A");
		await Assert.That(Convert.ToHexString(constructedCredential.Password.Span)).IsEqualTo("7A");
		await Assert.That(Convert.ToHexString(decodedRequest.Destination.DomainName.Span)).IsEqualTo("7A");
		await Assert.That(Convert.ToHexString(decodedGreeting.Methods.Span)).IsEqualTo("7A");
		await Assert.That(Convert.ToHexString(decodedCredential.UserName.Span)).IsEqualTo("7A");
		await Assert.That(Convert.ToHexString(decodedCredential.Password.Span)).IsEqualTo("7A");
	}

	[Test]
	[Arguments(Socks5Method.NoAuthentication, true)]
	[Arguments(Socks5Method.UsernamePassword, true)]
	[Arguments((Socks5Method)0x80, true)]
	[Arguments(Socks5Method.Gssapi, false)]
	[Arguments(Socks5Method.NoAcceptableMethods, false)]
	public async Task Greeting_Contains_FindsOfferedMethods(Socks5Method method, bool expected)
	{
		await Assert.That(new Socks5Greeting(H("000280")).Contains(method)).IsEqualTo(expected);
		await Assert.That(default(Socks5Greeting).Contains(method)).IsFalse();
	}

	[Test]
	[Arguments((byte)0, true)]
	[Arguments((byte)1, false)]
	[Arguments((byte)0xFF, false)]
	public async Task PasswordResponse_Succeeded_OnlyForStatusZero(byte status, bool expected)
	{
		await Assert.That(new Socks5PasswordResponse(status).Succeeded).IsEqualTo(expected);
	}

	[Test]
	public async Task Constructors_EnforceLengthLimits()
	{
		string tooLong = new('é', 128);

		await Assert.That(() => new Socks5Greeting(new byte[256])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("methods");
		await Assert.That(() => new Socks5Credential(new byte[256], ReadOnlyMemory<byte>.Empty)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("userName");
		await Assert.That(() => new Socks5Credential(ReadOnlyMemory<byte>.Empty, new byte[256])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("password");
		await Assert.That(() => new Socks5Credential(tooLong, "")).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("userName");
		await Assert.That(() => new Socks5Credential("", tooLong)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("password");
		await Assert.That(() => new Socks5Credential(null!, "")).ThrowsExactly<ArgumentNullException>().WithParameterName("userName");
		await Assert.That(() => new Socks5Credential("", null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("password");
	}

	private static Socks5Address DecodeAddress(string hex)
	{
		_ = Socks5Address.Decode(H(hex), out Socks5Address address, out _);
		return address;
	}
}
