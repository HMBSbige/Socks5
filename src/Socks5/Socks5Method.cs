namespace Socks5;

/// <summary>
/// Identifies a SOCKS5 authentication method (RFC 1928, Sec. 3).
/// </summary>
/// <remarks>Any other value is a method that IANA assigned or that is reserved for private use.</remarks>
public enum Socks5Method : byte
{
	/// <summary>
	/// No authentication.
	/// </summary>
	NoAuthentication = 0x00,

	/// <summary>
	/// GSSAPI (RFC 1961).
	/// </summary>
	Gssapi = 0x01,

	/// <summary>
	/// Username/password authentication (RFC 1929).
	/// </summary>
	UsernamePassword = 0x02,

	/// <summary>
	/// The reply of a server that accepts none of the methods offered.
	/// </summary>
	NoAcceptableMethods = 0xFF
}
