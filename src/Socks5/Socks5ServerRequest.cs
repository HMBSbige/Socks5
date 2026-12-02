namespace Socks5;

/// <summary>
/// Represents the request that a client sent at the end of the server handshake, which the caller serves and answers with <see cref="ReplyAsync" />.
/// </summary>
public abstract class Socks5ServerRequest
{
	// One reply, two for BIND, and none after a failure.
	private int _repliesLeft;

	private protected Socks5ServerRequest(Socks5Command command, Socks5Address destination, ReadOnlyMemory<byte> userName)
	{
		_repliesLeft = command is Socks5Command.Bind ? 2 : 1;
		Command = command;
		Destination = destination;
		UserName = userName;
	}

	/// <summary>
	/// Gets the command, which can be any value, BIND and values that <see cref="Socks5Command" /> does not name included; reply <see cref="Socks5Reply.CommandNotSupported" /> to one that is not served.
	/// </summary>
	public Socks5Command Command { get; }

	/// <summary>
	/// Gets the destination (DST.ADDR and DST.PORT), which owns its bytes; for UDP ASSOCIATE, the address that the client says it will send datagrams from, often 0.0.0.0:0.
	/// </summary>
	public Socks5Address Destination { get; }

	/// <summary>
	/// Gets the user name that the client authenticated with, which owns its bytes; empty without authentication.
	/// </summary>
	public ReadOnlyMemory<byte> UserName { get; }

	/// <summary>
	/// Writes a reply to the request to the connection that it came from.
	/// </summary>
	/// <remarks>
	/// A request allows one reply, two for BIND, and none after a reply other than <see cref="Socks5Reply.Succeeded" />.
	/// A reply counts from the moment that it starts, even if writing it fails; concurrent calls cannot both write the last reply.
	/// </remarks>
	/// <param name="reply">The reply.</param>
	/// <param name="bound">The address that the server bound (BND.ADDR and BND.PORT), whose meaning depends on the command; 0.0.0.0:0 by default.</param>
	/// <param name="cancellationToken">The token to cancel the write with.</param>
	/// <returns>A task that completes when the reply is written and flushed.</returns>
	/// <exception cref="InvalidOperationException">The request allows no further reply; nothing is written.</exception>
	public ValueTask ReplyAsync(Socks5Reply reply, Socks5Address bound = default, CancellationToken cancellationToken = default)
	{
		if (!TryTakeReply(reply is not Socks5Reply.Succeeded))
		{
			throw new InvalidOperationException("The SOCKS5 request allows no further reply.");
		}

		return WriteAsync(new Socks5Response(reply, bound), cancellationToken);
	}

	private protected abstract ValueTask WriteAsync(Socks5Response response, CancellationToken cancellationToken);

	// A failure takes all the replies left.
	private bool TryTakeReply(bool isFailure)
	{
		for (int left = Volatile.Read(ref _repliesLeft); left > 0;)
		{
			int seen = Interlocked.CompareExchange(ref _repliesLeft, isFailure ? 0 : left - 1, left);

			if (seen == left)
			{
				return true;
			}

			left = seen;
		}

		return false;
	}
}
