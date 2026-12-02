using System.Text;

namespace Socks5.Tests;

// Every byte that a handshake reads is sent before it starts, so it runs to completion within the call. The scratch buffer that it returned then sits
// in this thread's slot of the shared pool, which no other thread takes from, so it is looked at before this thread can rent it again.
public sealed class ScratchBufferTests
{
	[Test]
	public async Task ClientClearsTheCredential()
	{
		await using TestConnection connection = new(TransportKind.Stream, TransportKind.Stream, false);
		List<ReadOnlyMemory<byte>> writes = [];
		connection.Client.Stream.Writing = writes.Add;
		await connection.Server.SendAsync("05 02 01 00 05 00 00 01 7F000001 0050");

		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(new Socks5Address("example.com", 443), new Socks5Credential("user", "pass"));
		bool cleared = writes.TrueForAll(IsCleared);

		await Assert.That(connecting.IsCompletedSuccessfully).IsTrue();
		await Assert.That(writes).Count().IsEqualTo(3);
		await Assert.That(cleared).IsTrue();
	}

	[Test]
	public async Task ClientClearsARejectedCredential()
	{
		await using TestConnection connection = new(TransportKind.Stream, TransportKind.Stream, false);
		List<ReadOnlyMemory<byte>> writes = [];
		connection.Client.Stream.Writing = writes.Add;
		await connection.Server.SendAsync("05 02 01 01");

		ValueTask<Socks5Address> connecting = connection.Client.ConnectAsync(new Socks5Address("example.com", 443), new Socks5Credential("user", "pass"));
		bool cleared = writes.TrueForAll(IsCleared);

		await Assert.That(async () => await connecting).ThrowsExactly<Socks5Exception>();
		await Assert.That(writes).Count().IsEqualTo(2);
		await Assert.That(cleared).IsTrue();
	}

	[Test]
	[MatrixDataSource]
	public async Task ServerClearsTheCredential(TransportKind kind)
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, false);
		Socks5Credential received = default;
		Socks5ServerOptions options = new()
		{
			Authenticator = (credential, _) =>
			{
				received = credential;
				return ValueTask.FromResult(true);
			}
		};

		await connection.Client.SendAsync("05 01 02 01 04 75736572 04 70617373 05 01 00 01 7F000001 0050");

		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(options);
		bool cleared = IsCleared(received.UserName) && IsCleared(received.Password);

		await Assert.That(reading.IsCompletedSuccessfully).IsTrue();
		await Assert.That(received.Password.Length).IsEqualTo(4);
		await Assert.That(cleared).IsTrue();
		await Assert.That(Encoding.UTF8.GetString((await reading).UserName.Span)).IsEqualTo("user");
	}

	// The authenticator refuses the credential, or throws.
	[Test]
	[MatrixDataSource]
	public async Task ServerClearsARefusedCredential(TransportKind kind, bool throws)
	{
		await using TestConnection connection = new(TransportKind.Stream, kind, false);
		Socks5Credential received = default;
		Socks5ServerOptions options = new()
		{
			Authenticator = (credential, _) =>
			{
				received = credential;
				return throws ? throw new InvalidOperationException("The user store is down.") : ValueTask.FromResult(false);
			}
		};

		await connection.Client.SendAsync("05 01 02 01 04 75736572 04 70617373");

		ValueTask<Socks5ServerRequest> reading = connection.Server.ReadRequestAsync(options);
		bool cleared = IsCleared(received.UserName) && IsCleared(received.Password);

		await Assert.That(async () => await reading).Throws<Exception>();
		await Assert.That(received.Password.Length).IsEqualTo(4);
		await Assert.That(cleared).IsTrue();
	}

	private static bool IsCleared(ReadOnlyMemory<byte> memory)
	{
		return !memory.Span.ContainsAnyExcept((byte)0);
	}
}
