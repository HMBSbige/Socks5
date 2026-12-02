namespace Socks5;

// The codec of a message. GetRequiredLength and Decode both rest on Scan, so they cannot disagree about where a message ends.
internal interface ISocks5Message<TSelf> where TSelf : struct, ISocks5Message<TSelf>
{
	int EncodedLength { get; }

	// The length of the message that starts with source: exact once source determines it, otherwise that of the shortest valid message that starts with source;
	// 0 as soon as source proves that no valid message starts with it.
	static abstract int Scan(ReadOnlySpan<byte> source);

	// Writes the message to destination, which is exactly EncodedLength bytes long.
	void Write(Span<byte> destination);
}
