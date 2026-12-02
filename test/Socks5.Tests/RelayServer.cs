using System.Net;
using System.Net.Sockets;

namespace Socks5.Tests;

// Our server on loopback, as an application builds it on Socks5Server: serves CONNECT by dialing the destination and relaying bytes both ways.
internal sealed class RelayServer : IAsyncDisposable
{
	private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

	private readonly CancellationTokenSource _stopping = new();

	private readonly Socks5ServerOptions _options;

	private readonly Task _running;

	// A credential makes the server require username/password authentication with exactly that credential.
	public RelayServer(Socks5Credential? credential)
	{
		_options = new Socks5ServerOptions { Authenticator = credential is { } expected ? (offered, _) => ValueTask.FromResult(offered == expected) : null };
		_listener.Start();
		EndPoint = (IPEndPoint)_listener.LocalEndpoint;
		_running = Loopback.AcceptAsync(_listener, ServeAsync, _stopping.Token);
	}

	public IPEndPoint EndPoint { get; }

	public async ValueTask DisposeAsync()
	{
		await _stopping.CancelAsync();
		_listener.Dispose();
		await _running;
		_stopping.Dispose();
	}

	private async Task ServeAsync(Socket client, CancellationToken cancellationToken)
	{
		using Socket target = new(SocketType.Stream, ProtocolType.Tcp);
		await using NetworkStream stream = new(client, ownsSocket: true);
		Socks5ServerRequest request;

		try
		{
			request = await Socks5Server.ReadRequestAsync(stream, _options, cancellationToken);
		}
		catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
		{
			return;
		}

		if (request.Command is not Socks5Command.Connect)
		{
			await request.ReplyAsync(Socks5Reply.CommandNotSupported, cancellationToken: cancellationToken);
			return;
		}

		try
		{
			await target.ConnectAsync(request.Destination.ToEndPoint(), cancellationToken);
		}
		catch (SocketException e)
		{
			await request.ReplyAsync(Socks5Reply.FromException(e), cancellationToken: cancellationToken);
			return;
		}

		await request.ReplyAsync(Socks5Reply.Succeeded, target.LocalEndPoint is { } bound ? new Socks5Address(bound) : default, cancellationToken);

		// The handshake reads nothing past the request, so the rest of the client's bytes are still in the socket.
		await Task.WhenAll(Loopback.CopyAsync(client, target, cancellationToken), Loopback.CopyAsync(target, client, cancellationToken));
	}
}
