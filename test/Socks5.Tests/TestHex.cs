namespace Socks5.Tests;

// Bytes on the wire are written as hex, with spaces at will for reading.
internal static class TestHex
{
	public static string Normalize(string hex)
	{
		return hex.Replace(" ", "", StringComparison.Ordinal);
	}

	public static byte[] Parse(string hex)
	{
		return Convert.FromHexString(Normalize(hex));
	}
}
