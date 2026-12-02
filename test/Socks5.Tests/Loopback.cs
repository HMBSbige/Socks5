using System.Net.Sockets;

namespace Socks5.Tests;

// The TCP plumbing of the servers that the interop tests run on loopback.
internal static class Loopback
{
	// Serves each accepted connection until the token cancels, then waits for the connections still being served.
	public static async Task AcceptAsync(TcpListener listener, Func<Socket, CancellationToken, Task> serve, CancellationToken cancellationToken)
	{
		List<Task> connections = [];

		try
		{
			while (true)
			{
				connections.Add(serve(await listener.AcceptSocketAsync(cancellationToken), cancellationToken));
			}
		}
		catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
		{
		}

		await Task.WhenAll(connections);
	}

	// Copies until the source ends, then ends the destination's sending side. A peer that goes away ends the copy: the tests check the bytes that arrive.
	public static async Task CopyAsync(Socket source, Socket destination, CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[16 * 1024];

		try
		{
			int length;

			while ((length = await source.ReceiveAsync(buffer, cancellationToken)) > 0)
			{
				await destination.SendAsync(buffer.AsMemory(0, length), cancellationToken);
			}

			destination.Shutdown(SocketShutdown.Send);
		}
		catch (Exception e) when (e is SocketException or ObjectDisposedException or OperationCanceledException)
		{
		}
	}
}
