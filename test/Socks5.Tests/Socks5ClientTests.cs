using System.Net;
using System.Runtime.InteropServices;

namespace Socks5.Tests;

// Our client against a scripted server.
[MethodDataSource(typeof(TestConnection), nameof(TestConnection.Ends))]
public sealed class Socks5ClientTests(TransportKind kind, bool bytewise)
{
	private const string Greeting = "05 01 00";

	private const string GreetingWithCredential = "05 02 00 02";

	// user, pass
	private const string Credential = "01 04 75736572 04 70617373";

	// CONNECT example.com:443
	private const string Request = "05 01 00 03 0B 6578616D706C652E636F6D 01BB";

	// Succeeded, 192.0.2.1:8080
	private const string Reply = "05 00 00 01 C0000201 1F90";

	private static readonly Socks5Address Destination = new("example.com", 443);

	private static readonly Socks5Address Bound = new(IPAddress.Parse("192.0.2.1"), 8080);

	private static readonly Socks5Credential UserPass = new("user", "pass");

	[Test]
	public async Task ConnectReadsNothingPastTheReply()
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination);
		await connection.Server.SendAsync("05 00" + Reply + "AB CD");

		await Assert.That(await connecting).IsEqualTo(Bound);
		await Assert.That(await connection.Client.ReceiveAsync(2)).IsEqualTo("ABCD");
		connection.Client.CompleteOutput();
		await Assert.That(await connection.Server.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize(Greeting + Request));
	}

	[Test]
	[Arguments("01 00")]
	[Arguments("05 00")]
	public async Task ConnectAuthenticates(string passwordResponse)
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination, UserPass);
		await connection.Server.SendAsync("05 02" + passwordResponse + Reply);

		await Assert.That(await connecting).IsEqualTo(Bound);
		connection.Client.CompleteOutput();
		await Assert.That(await connection.Server.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize(GreetingWithCredential + Credential + Request));
	}

	[Test]
	public async Task ConnectWithCredentialSkipsAuthenticationThatTheServerDoesNotSelect()
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination, UserPass);
		await connection.Server.SendAsync("05 00" + Reply);

		await Assert.That(await connecting).IsEqualTo(Bound);
		connection.Client.CompleteOutput();
		await Assert.That(await connection.Server.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize(GreetingWithCredential + Request));
	}

	[Test]
	public async Task UdpAssociateSendsSourceAndReturnsRelay()
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		ValueTask<Socks5Address> associating = connection.Client.UdpAssociateAsync();
		await connection.Server.SendAsync("05 00 05 00 00 04 20010DB8000000000000000000000001 0035");

		await Assert.That(await associating).IsEqualTo(new Socks5Address(IPAddress.Parse("2001:db8::1"), 53));
		connection.Client.CompleteOutput();
		await Assert.That(await connection.Server.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize(Greeting + "05 03 00 01 00000000 0000"));
	}

	[Test]
	public async Task BoundDomainNameOwnsItsBytes()
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination);

		// A domain name that spells an IPv4 address stays a domain name.
		await connection.Server.SendAsync("05 00 05 00 00 03 07 312E322E332E34 0050");
		Socks5Address bound = await connecting;
		bool exactArray = MemoryMarshal.TryGetArray(bound.DomainName, out ArraySegment<byte> name) && name is { Offset: 0, Array.Length: 7 };

		await Assert.That(bound.Type).IsEqualTo(Socks5AddressType.DomainName);
		await Assert.That(bound.ToString()).IsEqualTo("1.2.3.4:80");
		await Assert.That(exactArray).IsTrue();
	}

	[Test]
	[Arguments(false, "04 00", Greeting, Socks5Error.ProtocolViolation)]
	[Arguments(false, "05 02", Greeting, Socks5Error.ProtocolViolation)]
	[Arguments(true, "05 01", GreetingWithCredential, Socks5Error.ProtocolViolation)]
	[Arguments(false, "05 FF", Greeting, Socks5Error.NoAcceptableMethods)]
	[Arguments(true, "05 02 01 01", GreetingWithCredential + Credential, Socks5Error.AuthenticationFailed)]
	[Arguments(true, "05 02 02 00", GreetingWithCredential + Credential, Socks5Error.ProtocolViolation)]
	[Arguments(false, "05 00 04 00 00 01 7F000001 0050", Greeting + Request, Socks5Error.ProtocolViolation)]
	[Arguments(false, "05 00 05 00 00 09 00 00", Greeting + Request, Socks5Error.ProtocolViolation)]
	[Arguments(false, "05 00 05 00 00 03 00 0000", Greeting + Request, Socks5Error.ProtocolViolation)]
	public async Task FailsWithoutWritingFurther(bool withCredential, string server, string written, Socks5Error error)
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination, withCredential ? UserPass : null);
		await connection.Server.SendAsync(server);
		connection.Server.CompleteOutput();

		Socks5Exception? exception = await Assert.That(async () => await connecting).ThrowsExactly<Socks5Exception>();
		await Assert.That(exception?.Socks5Error).IsEqualTo(error);
		connection.Client.CompleteOutput();
		await Assert.That(await connection.Server.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize(written));
	}

	[Test]
	[Arguments("05 05", Socks5Reply.ConnectionRefused)]
	[Arguments("05 05 FF FF FF FF FF FF FF FF", Socks5Reply.ConnectionRefused)]
	[Arguments("05 01 00 01 00000000 0000", Socks5Reply.GeneralFailure)]
	[Arguments("05 7F 00 09", (Socks5Reply)0x7F)]
	public async Task FailureReplyEndsTheHandshakeWhateverFollows(string reply, Socks5Reply expected)
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination);
		await connection.Server.SendAsync("05 00" + reply);
		connection.Server.CompleteOutput();

		Socks5Exception? exception = await Assert.That(async () => await connecting).ThrowsExactly<Socks5Exception>();
		await Assert.That(exception?.Socks5Error).IsEqualTo(Socks5Error.RequestFailed);
		await Assert.That(exception?.Reply).IsEqualTo(expected);
		connection.Client.CompleteOutput();
		await Assert.That(await connection.Server.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize(Greeting + Request));
	}

	[Test]
	[Arguments(false, "")]
	[Arguments(false, "05")]
	[Arguments(true, "05 02 01")]
	[Arguments(false, "05 00 05")]
	[Arguments(false, "05 00 05 00 00 01 7F00")]
	[Arguments(false, "05 00 05 00 00 03 0B 6578")]
	public async Task ServerClosingMidMessageEndsTheHandshake(bool withCredential, string server)
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination, withCredential ? UserPass : null);
		await connection.Server.SendAsync(server);
		connection.Server.CompleteOutput();

		await Assert.That(async () => await connecting).ThrowsExactly<EndOfStreamException>();
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task CancellationEndsAHandshakeThatWaitsForTheServer(bool afterMethodSelection)
	{
		await using TestConnection connection = new(kind, TransportKind.Stream, bytewise);
		using CancellationTokenSource cancellation = new();
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination, cancellationToken: cancellation.Token);

		// Once the server has the request, the client has nothing left to write, so only a read can see the cancellation.
		if (afterMethodSelection)
		{
			string written = TestHex.Normalize(Greeting + Request);
			await connection.Server.SendAsync("05 00");
			await Assert.That(await connection.Server.ReceiveAsync(written.Length / 2)).IsEqualTo(written);
		}

		await connection.Server.SendAsync("05");
		await cancellation.CancelAsync();

		await Assert.That(async () => await connecting).Throws<OperationCanceledException>();
	}
}
