using System.Net;
using System.Net.Sockets;

namespace Socks5.Tests;

// Echoes TCP streams and UDP datagrams on loopback.
internal sealed class EchoServer : IAsyncDisposable
{
	private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

	private readonly Socket _udp = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

	private readonly CancellationTokenSource _stopping = new();

	private readonly Task _running;

	public EchoServer()
	{
		_listener.Start();
		_udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
		TcpEndPoint = (IPEndPoint)_listener.LocalEndpoint;
		UdpEndPoint = (IPEndPoint)_udp.LocalEndPoint!;
		_running = Task.WhenAll(Loopback.AcceptAsync(_listener, EchoAsync, _stopping.Token), EchoDatagramsAsync(_stopping.Token));
	}

	public IPEndPoint TcpEndPoint { get; }

	public IPEndPoint UdpEndPoint { get; }

	public async ValueTask DisposeAsync()
	{
		await _stopping.CancelAsync();
		_listener.Dispose();
		await _running;
		_udp.Dispose();
		_stopping.Dispose();
	}

	private static async Task EchoAsync(Socket socket, CancellationToken cancellationToken)
	{
		using (socket)
		{
			await Loopback.CopyAsync(socket, socket, cancellationToken);
		}
	}

	private async Task EchoDatagramsAsync(CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[ushort.MaxValue];
		SocketAddress peer = new(AddressFamily.InterNetwork);

		try
		{
			while (true)
			{
				int length = await _udp.ReceiveFromAsync(buffer, SocketFlags.None, peer, cancellationToken);
				await _udp.SendToAsync(buffer.AsMemory(0, length), SocketFlags.None, peer, cancellationToken);
			}
		}
		catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
		{
		}
	}
}
