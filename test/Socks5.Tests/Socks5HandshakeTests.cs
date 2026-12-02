using System.Net;
using System.Text;

namespace Socks5.Tests;

// Our client against our server.
[MethodDataSource(typeof(TestConnection), nameof(TestConnection.Pairs))]
public sealed class Socks5HandshakeTests(TransportKind clientKind, TransportKind serverKind, bool bytewise)
{
	private static readonly Socks5Address Destination = new("example.com", 443);

	private static readonly Socks5Address Bound = new(IPAddress.Parse("192.0.2.1"), 8080);

	[Test]
	public async Task ConnectHandsOverTheConnectionInBothDirections()
	{
		await using TestConnection connection = new(clientKind, serverKind, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination);
		Socks5ServerRequest request = await connection.Server.ReadRequestAsync();

		// The destination speaks first, right behind the reply.
		await request.ReplyAsync(Socks5Reply.Succeeded, Bound);
		await connection.Server.SendAsync("AB CD");
		Socks5Address bound = await connecting;

		await Assert.That(request.Command).IsEqualTo(Socks5Command.Connect);
		await Assert.That(request.Destination).IsEqualTo(Destination);
		await Assert.That(request.UserName.IsEmpty).IsTrue();
		await Assert.That(bound).IsEqualTo(Bound);
		await Assert.That(await connection.Client.ReceiveAsync(2)).IsEqualTo("ABCD");
		await connection.Client.SendAsync("16 03 01");
		await Assert.That(await connection.Server.ReceiveAsync(3)).IsEqualTo("160301");
	}

	[Test]
	[Arguments("user", "pass")]
	[Arguments("", "")]
	public async Task ConnectAuthenticates(string userName, string password)
	{
		await using TestConnection connection = new(clientKind, serverKind, bytewise);
		Socks5Credential credential = new(userName, password);
		Socks5ServerOptions options = new() { Authenticator = (received, _) => ValueTask.FromResult(received == credential) };
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination, credential);
		Socks5ServerRequest request = await connection.Server.ReadRequestAsync(options);
		await request.ReplyAsync(Socks5Reply.Succeeded, Bound);

		await Assert.That(await connecting).IsEqualTo(Bound);
		await Assert.That(Encoding.UTF8.GetString(request.UserName.Span)).IsEqualTo(userName);
	}

	[Test]
	public async Task UdpAssociateReturnsTheRelay()
	{
		await using TestConnection connection = new(clientKind, serverKind, bytewise);
		ValueTask<Socks5Address> associating = connection.Client.UdpAssociateAsync();
		Socks5ServerRequest request = await connection.Server.ReadRequestAsync();
		Socks5Address relay = new(IPAddress.IPv6Any, 5353);
		await request.ReplyAsync(Socks5Reply.Succeeded, relay);

		await Assert.That(await associating).IsEqualTo(relay);
		await Assert.That(request.Command).IsEqualTo(Socks5Command.UdpAssociate);
		await Assert.That(request.Destination).IsEqualTo(default);
	}

	[Test]
	public async Task FailureReplyReachesTheClient()
	{
		await using TestConnection connection = new(clientKind, serverKind, bytewise);
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination);
		Socks5ServerRequest request = await connection.Server.ReadRequestAsync();
		await request.ReplyAsync(Socks5Reply.HostUnreachable);

		Socks5Exception? exception = await Assert.That(async () => await connecting).ThrowsExactly<Socks5Exception>();
		await Assert.That(exception?.Reply).IsEqualTo(Socks5Reply.HostUnreachable);
	}

	[Test]
	[Arguments(true, Socks5Error.AuthenticationFailed)]
	[Arguments(false, Socks5Error.NoAcceptableMethods)]
	public async Task RefusalFailsBothSides(bool withCredential, Socks5Error error)
	{
		await using TestConnection connection = new(clientKind, serverKind, bytewise);
		Socks5ServerOptions options = new() { Authenticator = static (_, _) => ValueTask.FromResult(false) };
		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(Destination, withCredential ? new Socks5Credential("user", "pass") : null);

		Socks5Exception? serverException = await Assert.That(async () => await connection.Server.ReadRequestAsync(options)).ThrowsExactly<Socks5Exception>();
		Socks5Exception? clientException = await Assert.That(async () => await connecting).ThrowsExactly<Socks5Exception>();
		await Assert.That(serverException?.Socks5Error).IsEqualTo(error);
		await Assert.That(clientException?.Socks5Error).IsEqualTo(error);
	}
}
