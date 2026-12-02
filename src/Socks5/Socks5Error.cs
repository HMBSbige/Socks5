namespace Socks5;

/// <summary>
/// Identifies the kind of a <see cref="Socks5Exception" />.
/// </summary>
public enum Socks5Error
{
	/// <summary>
	/// The peer sent a message that is malformed or that the protocol does not allow at that point.
	/// </summary>
	ProtocolViolation,

	/// <summary>
	/// The server accepts none of the authentication methods that the client offers.
	/// </summary>
	NoAcceptableMethods,

	/// <summary>
	/// The server rejected the credential.
	/// </summary>
	AuthenticationFailed,

	/// <summary>
	/// The server replied to the request with a failure; <see cref="Socks5Exception.Reply" /> holds the reply.
	/// </summary>
	RequestFailed
}
