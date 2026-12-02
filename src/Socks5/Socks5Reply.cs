namespace Socks5;

/// <summary>
/// Identifies the reply of a SOCKS5 server to a request (REP, RFC 1928, Sec. 6).
/// </summary>
public enum Socks5Reply : byte
{
	/// <summary>
	/// The request succeeded.
	/// </summary>
	Succeeded = 0x00,

	/// <summary>
	/// General SOCKS server failure.
	/// </summary>
	GeneralFailure,

	/// <summary>
	/// The ruleset of the server does not allow the connection.
	/// </summary>
	ConnectionNotAllowed,

	/// <summary>
	/// The network of the destination is unreachable.
	/// </summary>
	NetworkUnreachable,

	/// <summary>
	/// The destination host is unreachable.
	/// </summary>
	HostUnreachable,

	/// <summary>
	/// The destination refused the connection.
	/// </summary>
	ConnectionRefused,

	/// <summary>
	/// The TTL expired.
	/// </summary>
	TtlExpired,

	/// <summary>
	/// The server does not support the command.
	/// </summary>
	CommandNotSupported,

	/// <summary>
	/// The server does not support the address type.
	/// </summary>
	AddressTypeNotSupported
}
