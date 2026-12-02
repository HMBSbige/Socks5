namespace Socks5;

// The connection that a handshake runs over. Handshakes take it as a type parameter constrained to a struct,
// so that each is written once for Stream and IDuplexPipe alike without boxing.
internal interface ISocks5Transport
{
	// Reads exactly destination.Length bytes and nothing past them; throws EndOfStreamException if the peer closes first.
	ValueTask ReadExactlyAsync(Memory<byte> destination, CancellationToken cancellationToken);

	// Writes source and flushes it.
	ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken);
}
