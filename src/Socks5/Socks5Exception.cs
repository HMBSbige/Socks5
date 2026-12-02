namespace Socks5;

/// <summary>
/// The exception that is thrown when a SOCKS5 handshake fails for a reason of the protocol; failures of the transport keep their own exceptions.
/// </summary>
/// <param name="socks5Error">The kind of the failure.</param>
/// <param name="message">The message, or <see langword="null" /> for a default text for <paramref name="socks5Error" />.</param>
/// <param name="innerException">The exception that caused this one, if any.</param>
public sealed class Socks5Exception(Socks5Error socks5Error, string? message = null, Exception? innerException = null) : IOException(message ?? GetDefaultMessage(socks5Error), innerException)
{
	/// <summary>
	/// Initializes a <see cref="Socks5Error.RequestFailed" /> exception for the reply that the server sent.
	/// </summary>
	/// <param name="reply">The reply of the server.</param>
	/// <param name="message">The message, or <see langword="null" /> for a default text that names <paramref name="reply" />.</param>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="reply" /> is <see cref="Socks5Reply.Succeeded" />.</exception>
	public Socks5Exception(Socks5Reply reply, string? message = null) : this(Socks5Error.RequestFailed, message ?? $"The SOCKS5 server replied {reply} to the request.")
	{
		ArgumentOutOfRangeException.ThrowIfEqual(reply, Socks5Reply.Succeeded);
		Reply = reply;
	}

	/// <summary>
	/// Gets the kind of the failure.
	/// </summary>
	public Socks5Error Socks5Error { get; } = socks5Error;

	/// <summary>
	/// Gets the reply that the server sent, for <see cref="Socks5Error.RequestFailed" /> only; otherwise, <see langword="null" />.
	/// </summary>
	public Socks5Reply? Reply { get; }

	private static string GetDefaultMessage(Socks5Error error)
	{
		return error switch
		{
			Socks5Error.ProtocolViolation => "The SOCKS5 peer violated the protocol.",
			Socks5Error.NoAcceptableMethods => "The SOCKS5 peers have no authentication method in common.",
			Socks5Error.AuthenticationFailed => "The SOCKS5 server rejected the credential.",
			Socks5Error.RequestFailed => "The SOCKS5 server replied with a failure to the request.",
			_ => "The SOCKS5 handshake failed."
		};
	}
}
