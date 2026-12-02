namespace Socks5;

/// <summary>
/// Identifies the command of a SOCKS5 request (CMD, RFC 1928, Sec. 4).
/// </summary>
public enum Socks5Command : byte
{
	/// <summary>
	/// Connect to the destination over TCP.
	/// </summary>
	Connect = 0x01,

	/// <summary>
	/// Accept one TCP connection from the destination.
	/// </summary>
	Bind = 0x02,

	/// <summary>
	/// Relay UDP datagrams for the client.
	/// </summary>
	UdpAssociate = 0x03
}
