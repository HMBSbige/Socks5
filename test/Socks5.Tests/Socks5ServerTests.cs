using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace Socks5.Tests;

// Our server against a scripted client.
[MethodDataSource(typeof(TestConnection), nameof(TestConnection.Ends))]
public sealed class Socks5ServerTests(TransportKind kind, bool bytewise)
{
	private const string Greeting = "05 01 00";

	private const string GreetingWithCredential = "05 01 02";

	// user, pass
	private const string Credential = "01 04 75736572 04 70617373";

	// CONNECT example.com:443
	private const string Request = "05 01 00 03 0B 6578616D706C652E636F6D 01BB";

	// Succeeded, 192.0.2.1:8080
	private const string Reply = "05 00 00 01 C0000201 1F90";

	private static readonly Socks5Address Bound = new(IPAddress.Parse("192.0.2.1"), 8080);

	private static readonly Socks5Credential UserPass = new("user", "pass");

	private static readonly Socks5ServerOptions Authenticating = new() { Authenticator = static (credential, _) => ValueTask.FromResult(credential == UserPass) };

	[Test]
	public async Task ReadsTheRequestAndNothingPastIt()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync();
		await connection.Client.SendAsync(Greeting + Request + "16 03 01");
		Socks5ServerRequest request = await reading;
		bool exactArray = MemoryMarshal.TryGetArray(request.Destination.DomainName, out ArraySegment<byte> name) && name is { Offset: 0, Array.Length: 11 };

		await Assert.That(request.Command).IsEqualTo(Socks5Command.Connect);
		await Assert.That(request.Destination).IsEqualTo(new Socks5Address("example.com", 443));
		await Assert.That(exactArray).IsTrue();
		await Assert.That(request.UserName.IsEmpty).IsTrue();
		await Assert.That(await connection.Server.ReceiveAsync(3)).IsEqualTo("160301");

		await request.ReplyAsync(Socks5Reply.Succeeded, Bound);
		connection.Server.CompleteOutput();
		await Assert.That(await connection.Client.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize("05 00" + Reply));
	}

	[Test]
	public async Task AuthenticatesWithTheTokenOfTheHandshake()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		using CancellationTokenSource cancellation = new();
		CancellationToken authenticatorToken = default;
		Socks5ServerOptions options = new()
		{
			Authenticator = (credential, cancellationToken) =>
			{
				authenticatorToken = cancellationToken;
				return ValueTask.FromResult(credential == UserPass);
			}
		};

		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(options, cancellation.Token);
		await connection.Client.SendAsync(GreetingWithCredential + Credential + Request);
		Socks5ServerRequest request = await reading;

		await Assert.That(authenticatorToken).IsEqualTo(cancellation.Token);
		await Assert.That(Encoding.UTF8.GetString(request.UserName.Span)).IsEqualTo("user");
		connection.Server.CompleteOutput();
		await Assert.That(await connection.Client.ReceiveToEndAsync()).IsEqualTo("05020100");
	}

	[Test]
	[Arguments(Socks5Command.Bind)]
	[Arguments(Socks5Command.UdpAssociate)]
	[Arguments((Socks5Command)0x7F)]
	public async Task ReturnsAnyCommandToTheCaller(Socks5Command command)
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync();
		await connection.Client.SendAsync($"{Greeting} 05 {(byte)command:X2} 00 01 00000000 0000");
		Socks5ServerRequest request = await reading;

		await Assert.That(request.Command).IsEqualTo(command);
		await Assert.That(request.Destination).IsEqualTo(default);
		connection.Server.CompleteOutput();
		await Assert.That(await connection.Client.ReceiveToEndAsync()).IsEqualTo("0500");
	}

	[Test]
	[Arguments(false, "04 01 00", "", Socks5Error.ProtocolViolation)]
	[Arguments(false, Greeting + "04 01 00 01 7F000001 0050", "05 00", Socks5Error.ProtocolViolation)]
	[Arguments(false, Greeting + "05 01 00 03 00 0000", "05 00", Socks5Error.ProtocolViolation)]
	[Arguments(true, GreetingWithCredential + "05 04 75736572 04 70617373", "05 02", Socks5Error.ProtocolViolation)]
	[Arguments(false, "05 01 02", "05 FF", Socks5Error.NoAcceptableMethods)]
	[Arguments(false, "05 00", "05 FF", Socks5Error.NoAcceptableMethods)]
	[Arguments(true, Greeting, "05 FF", Socks5Error.NoAcceptableMethods)]
	[Arguments(true, GreetingWithCredential + "01 04 75736572 04 776F7264", "05 02 01 01", Socks5Error.AuthenticationFailed)]
	[Arguments(false, Greeting + "05 01 00 09 00 00", "05 00 05 08 00 01 00000000 0000", Socks5Error.ProtocolViolation)]
	public async Task FailsAfterWritingWhatTheProtocolCallsFor(bool authenticate, string client, string written, Socks5Error error)
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(authenticate ? Authenticating : null);
		await connection.Client.SendAsync(client);
		connection.Client.CompleteOutput();

		Socks5Exception? exception = await Assert.That(async () => await reading).ThrowsExactly<Socks5Exception>();
		await Assert.That(exception?.Socks5Error).IsEqualTo(error);
		await Assert.That(exception?.InnerException).IsNull();
		connection.Server.CompleteOutput();
		await Assert.That(await connection.Client.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize(written));
	}

	[Test]
	public async Task IOExceptionFromTheFailureWriteBecomesTheInnerException()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		IOException reset = new("The connection was reset.");
		await connection.Client.Pipe.Input.CompleteAsync(reset);
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync();
		await connection.Client.SendAsync("05 01 02");

		Socks5Exception? exception = await Assert.That(async () => await reading).ThrowsExactly<Socks5Exception>();
		await Assert.That(exception?.Socks5Error).IsEqualTo(Socks5Error.NoAcceptableMethods);
		await Assert.That(exception?.InnerException).IsSameReferenceAs(reset);
	}

	[Test]
	public async Task CancellationOfTheFailureWritePropagates()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		using CancellationTokenSource cancellation = new();
		Socks5ServerOptions options = new()
		{
			Authenticator = async (_, _) =>
			{
				await cancellation.CancelAsync();
				return false;
			}
		};

		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(options, cancellation.Token);
		await connection.Client.SendAsync(GreetingWithCredential + Credential);

		await Assert.That(async () => await reading).Throws<OperationCanceledException>();
	}

	[Test]
	public async Task AuthenticatorExceptionPropagatesUnwrapped()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		InvalidOperationException failure = new("The user store is down.");
		Socks5ServerOptions options = new() { Authenticator = (_, _) => throw failure };

		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(options);
		await connection.Client.SendAsync(GreetingWithCredential + Credential + Request);

		InvalidOperationException? exception = await Assert.That(async () => await reading).ThrowsExactly<InvalidOperationException>();
		await Assert.That(exception).IsSameReferenceAs(failure);
		connection.Server.CompleteOutput();
		await Assert.That(await connection.Client.ReceiveToEndAsync()).IsEqualTo("0502");
	}

	[Test]
	public async Task CanceledAuthenticatorPropagates()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		using CancellationTokenSource cancellation = new();
		Socks5ServerOptions options = new()
		{
			Authenticator = async (_, cancellationToken) =>
			{
				await cancellation.CancelAsync();
				await Task.Delay(Timeout.Infinite, cancellationToken);
				return true;
			}
		};

		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(options, cancellation.Token);
		await connection.Client.SendAsync(GreetingWithCredential + Credential + Request);

		await Assert.That(async () => await reading).Throws<OperationCanceledException>();
		connection.Server.CompleteOutput();
		await Assert.That(await connection.Client.ReceiveToEndAsync()).IsEqualTo("0502");
	}

	[Test]
	[Arguments(false, "")]
	[Arguments(false, "05")]
	[Arguments(false, "05 02 00")]
	[Arguments(true, GreetingWithCredential + "01 04 7573")]
	[Arguments(false, Greeting + "05 01 00 01 7F")]
	[Arguments(false, Greeting + "05 01 00 03 0B 6578")]
	public async Task ClientClosingMidMessageEndsTheHandshake(bool authenticate, string client)
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(authenticate ? Authenticating : null);
		await connection.Client.SendAsync(client);
		connection.Client.CompleteOutput();

		await Assert.That(async () => await reading).ThrowsExactly<EndOfStreamException>();
	}

	[Test]
	[Arguments(Socks5Command.Connect, Socks5Reply.Succeeded)]
	[Arguments(Socks5Command.Connect, Socks5Reply.ConnectionRefused)]
	[Arguments(Socks5Command.UdpAssociate, Socks5Reply.Succeeded)]
	[Arguments(Socks5Command.Bind, Socks5Reply.GeneralFailure)]
	public async Task ReplyAfterTheLastThrowsAndWritesNothing(Socks5Command command, Socks5Reply reply)
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		Socks5ServerRequest request = await ReadRequestAsync(connection, command);
		await request.ReplyAsync(reply);

		await Assert.That(async () => await request.ReplyAsync(Socks5Reply.Succeeded)).ThrowsExactly<InvalidOperationException>();
		connection.Server.CompleteOutput();
		await Assert.That(await connection.Client.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize($"05 00 05 {(byte)reply:X2} 00 01 00000000 0000"));
	}

	[Test]
	public async Task BindAllowsTwoReplies()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		Socks5ServerRequest request = await ReadRequestAsync(connection, Socks5Command.Bind);
		await request.ReplyAsync(Socks5Reply.Succeeded, Bound);
		await request.ReplyAsync(Socks5Reply.Succeeded, new Socks5Address(IPAddress.Parse("198.51.100.7"), 50000));

		await Assert.That(async () => await request.ReplyAsync(Socks5Reply.Succeeded)).ThrowsExactly<InvalidOperationException>();
		connection.Server.CompleteOutput();
		await Assert.That(await connection.Client.ReceiveToEndAsync()).IsEqualTo(TestHex.Normalize("05 00" + Reply + "05 00 00 01 C6336407 C350"));
	}

	[Test]
	public async Task ReplyCountsEvenWhenItsWriteFails()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		Socks5ServerRequest request = await ReadRequestAsync(connection, Socks5Command.Connect);
		IOException reset = new("The connection was reset.");
		await connection.Client.Pipe.Input.CompleteAsync(reset);

		IOException? exception = await Assert.That(async () => await request.ReplyAsync(Socks5Reply.Succeeded)).ThrowsExactly<IOException>();
		await Assert.That(exception).IsSameReferenceAs(reset);
		await Assert.That(async () => await request.ReplyAsync(Socks5Reply.Succeeded)).ThrowsExactly<InvalidOperationException>();
	}

	[Test]
	public async Task CanceledReplyThrows()
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		Socks5ServerRequest request = await ReadRequestAsync(connection, Socks5Command.Connect);

		await Assert.That(async () => await request.ReplyAsync(Socks5Reply.Succeeded, Bound, new CancellationToken(true))).Throws<OperationCanceledException>();
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task CancellationEndsAHandshakeThatWaitsForTheClient(bool afterMethodSelection)
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, bytewise);
		using CancellationTokenSource cancellation = new();
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(null, cancellation.Token);

		// Once the client has the method selection, the server has nothing left to write, so only a read can see the cancellation.
		if (afterMethodSelection)
		{
			await connection.Client.SendAsync(Greeting);
			await Assert.That(await connection.Client.ReceiveAsync(2)).IsEqualTo("0500");
		}

		await connection.Client.SendAsync("05");
		await cancellation.CancelAsync();

		await Assert.That(async () => await reading).Throws<OperationCanceledException>();
	}

	private static async Task<Socks5ServerRequest> ReadRequestAsync(TestConnection connection, Socks5Command command)
	{
		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync();
		await connection.Client.SendAsync($"{Greeting} 05 {(byte)command:X2} 00 01 00000000 0000");
		return await reading;
	}
}
