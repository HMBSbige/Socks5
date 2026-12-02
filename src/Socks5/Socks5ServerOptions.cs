namespace Socks5;

/// <summary>
/// Configures the handshake of <see cref="Socks5Server" />.
/// </summary>
public sealed class Socks5ServerOptions
{
	/// <summary>
	/// Gets the function that decides whether to accept a credential, or <see langword="null" /> to accept only clients that offer no authentication.
	/// </summary>
	/// <remarks>
	/// When it is set, the server accepts only username/password authentication and calls it with each credential and the token of the handshake.
	/// The credential references the buffer of the handshake and is valid only until the returned task completes, so copy what must be kept.
	/// An exception from it ends the handshake as it is, with nothing written.
	/// </remarks>
	public Func<Socks5Credential, CancellationToken, ValueTask<bool>>? Authenticator { get; init; }
}
