namespace Socks5;

/// <summary>
/// Identifies the form of a SOCKS5 address (ATYP, RFC 1928, Sec. 5).
/// </summary>
public enum Socks5AddressType : byte
{
	/// <summary>
	/// An IPv4 address of 4 bytes.
	/// </summary>
	IPv4 = 0x01,

	/// <summary>
	/// A domain name of 1 to 255 bytes, after a byte that holds its length.
	/// </summary>
	DomainName = 0x03,

	/// <summary>
	/// An IPv6 address of 16 bytes.
	/// </summary>
	IPv6 = 0x04
}
