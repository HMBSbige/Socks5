using System.Net.Sockets;

namespace Socks5;

/// <summary>
/// Provides the static members that <see cref="Socks5Reply" /> has as extensions.
/// </summary>
public static class Socks5ReplyExtensions
{
	extension(Socks5Reply)
	{
		/// <summary>
		/// Returns the reply that a server sends when it fails to reach the destination for <paramref name="exception" />.
		/// </summary>
		/// <param name="exception">
		/// The failure: a <see cref="Socks5Exception" /> with a <see cref="Socks5Exception.Reply" /> keeps the reply of the upstream proxy, and a <see cref="SocketException" />, also as the inner exception of an <see cref="IOException" />, maps by its error code.
		/// </param>
		/// <returns>The reply; <see cref="Socks5Reply.GeneralFailure" /> for any other failure.</returns>
		/// <exception cref="ArgumentNullException"><paramref name="exception" /> is <see langword="null" />.</exception>
		public static Socks5Reply FromException(Exception exception)
		{
			ArgumentNullException.ThrowIfNull(exception);

			return exception switch
			{
				Socks5Exception { Reply: { } reply } => reply,
				SocketException e => FromSocketError(e.SocketErrorCode),
				IOException { InnerException: SocketException e } => FromSocketError(e.SocketErrorCode),
				_ => Socks5Reply.GeneralFailure
			};
		}
	}

	private static Socks5Reply FromSocketError(SocketError error)
	{
		return error switch
		{
			SocketError.ConnectionRefused => Socks5Reply.ConnectionRefused,
			SocketError.NetworkUnreachable or SocketError.NetworkDown => Socks5Reply.NetworkUnreachable,
			SocketError.HostUnreachable or SocketError.HostDown or SocketError.HostNotFound or SocketError.NoData => Socks5Reply.HostUnreachable,
			SocketError.AccessDenied => Socks5Reply.ConnectionNotAllowed,
			_ => Socks5Reply.GeneralFailure
		};
	}
}
