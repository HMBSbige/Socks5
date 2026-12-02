using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;

namespace Socks5;

/// <summary>
/// Runs the client side of a SOCKS5 handshake over a connection to the proxy server that the caller already has.
/// </summary>
/// <remarks>
/// The client offers no authentication, and username/password authentication as well when it is given a credential.
/// It reads nothing past the reply of the server, so the connection goes on with the data that follows; it neither closes nor disposes the connection.
/// Transport failures keep their own exceptions: <see cref="EndOfStreamException" /> when the server closes the connection mid-handshake.
/// </remarks>
public static class Socks5Client
{
	// The client offers the first, or both when it has a credential.
	private static readonly byte[] Methods = [(byte)Socks5Method.NoAuthentication, (byte)Socks5Method.UsernamePassword];

	/// <summary>
	/// Asks the server over <paramref name="stream" /> to connect to <paramref name="destination" />.
	/// </summary>
	/// <param name="stream">The connection to the server.</param>
	/// <param name="destination">The destination.</param>
	/// <param name="credential">The credential for username/password authentication, or <see langword="null" /> to offer no authentication only.</param>
	/// <param name="cancellationToken">The token to cancel the handshake with.</param>
	/// <returns>The address that the server bound to reach the destination (BND.ADDR and BND.PORT), which owns its bytes.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="stream" /> is <see langword="null" />.</exception>
	/// <exception cref="Socks5Exception">The server violated the protocol, accepts none of the methods offered, rejected the credential, or replied with a failure.</exception>
	public static ValueTask<Socks5Address> ConnectAsync(Stream stream, Socks5Address destination, Socks5Credential? credential = null, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(stream);
		return HandshakeAsync(new StreamTransport(stream), Socks5Command.Connect, destination, credential, cancellationToken);
	}

	/// <summary>
	/// Asks the server over <paramref name="pipe" /> to connect to <paramref name="destination" />.
	/// </summary>
	/// <param name="pipe">The connection to the server.</param>
	/// <param name="destination">The destination.</param>
	/// <param name="credential">The credential for username/password authentication, or <see langword="null" /> to offer no authentication only.</param>
	/// <param name="cancellationToken">The token to cancel the handshake with.</param>
	/// <returns>The address that the server bound to reach the destination (BND.ADDR and BND.PORT), which owns its bytes.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="pipe" /> is <see langword="null" />.</exception>
	/// <exception cref="Socks5Exception">The server violated the protocol, accepts none of the methods offered, rejected the credential, or replied with a failure.</exception>
	public static ValueTask<Socks5Address> ConnectAsync(IDuplexPipe pipe, Socks5Address destination, Socks5Credential? credential = null, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(pipe);
		return HandshakeAsync(new PipeTransport(pipe), Socks5Command.Connect, destination, credential, cancellationToken);
	}

	/// <summary>
	/// Asks the server over <paramref name="stream" /> for a UDP relay; the association lasts as long as the connection, which the caller keeps open.
	/// </summary>
	/// <param name="stream">The connection to the server.</param>
	/// <param name="source">The address that the client will send datagrams from, or 0.0.0.0:0 if it does not know.</param>
	/// <param name="credential">The credential for username/password authentication, or <see langword="null" /> to offer no authentication only.</param>
	/// <param name="cancellationToken">The token to cancel the handshake with.</param>
	/// <returns>The address of the relay, which owns its bytes; 0.0.0.0 or :: stands for the address of the server, which the caller substitutes.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="stream" /> is <see langword="null" />.</exception>
	/// <exception cref="Socks5Exception">The server violated the protocol, accepts none of the methods offered, rejected the credential, or replied with a failure.</exception>
	public static ValueTask<Socks5Address> UdpAssociateAsync(Stream stream, Socks5Address source = default, Socks5Credential? credential = null, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(stream);
		return HandshakeAsync(new StreamTransport(stream), Socks5Command.UdpAssociate, source, credential, cancellationToken);
	}

	/// <summary>
	/// Asks the server over <paramref name="pipe" /> for a UDP relay; the association lasts as long as the connection, which the caller keeps open.
	/// </summary>
	/// <param name="pipe">The connection to the server.</param>
	/// <param name="source">The address that the client will send datagrams from, or 0.0.0.0:0 if it does not know.</param>
	/// <param name="credential">The credential for username/password authentication, or <see langword="null" /> to offer no authentication only.</param>
	/// <param name="cancellationToken">The token to cancel the handshake with.</param>
	/// <returns>The address of the relay, which owns its bytes; 0.0.0.0 or :: stands for the address of the server, which the caller substitutes.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="pipe" /> is <see langword="null" />.</exception>
	/// <exception cref="Socks5Exception">The server violated the protocol, accepts none of the methods offered, rejected the credential, or replied with a failure.</exception>
	public static ValueTask<Socks5Address> UdpAssociateAsync(IDuplexPipe pipe, Socks5Address source = default, Socks5Credential? credential = null, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(pipe);
		return HandshakeAsync(new PipeTransport(pipe), Socks5Command.UdpAssociate, source, credential, cancellationToken);
	}

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	private static async ValueTask<Socks5Address> HandshakeAsync<T>(T transport, Socks5Command command, Socks5Address address, Socks5Credential? credential, CancellationToken cancellationToken) where T : struct, ISocks5Transport
	{
		byte[] scratch = ArrayPool<byte>.Shared.Rent(Socks5Handshake.ScratchLength);
		Memory<byte> buffer = scratch.AsMemory(0, Socks5Handshake.ScratchLength);

		try
		{
			Socks5Greeting greeting = new(Methods.AsMemory(0, credential is null ? 1 : 2));
			await transport.WriteAsync(buffer.Slice(0, greeting.Encode(buffer.Span)), cancellationToken).ConfigureAwait(false);
			ReadOnlyMemory<byte> message = await transport.ReadMessageAsync(buffer, 0, Socks5MethodSelection.GetRequiredLength, cancellationToken).ConfigureAwait(false);

			if (Socks5MethodSelection.Decode(message.Span, out Socks5MethodSelection selection, out _) is not OperationStatus.Done)
			{
				throw new Socks5Exception(Socks5Error.ProtocolViolation);
			}

			if (selection.Method is Socks5Method.NoAcceptableMethods)
			{
				throw new Socks5Exception(Socks5Error.NoAcceptableMethods);
			}

			if (!greeting.Contains(selection.Method))
			{
				throw new Socks5Exception(Socks5Error.ProtocolViolation, $"The SOCKS5 server selected method {selection.Method}, which the client did not offer.");
			}

			if (selection.Method is Socks5Method.UsernamePassword && credential is { } c)
			{
				await transport.WriteAsync(buffer.Slice(0, c.Encode(buffer.Span)), cancellationToken).ConfigureAwait(false);
				message = await transport.ReadMessageAsync(buffer, 0, Socks5PasswordResponse.GetRequiredLength, cancellationToken).ConfigureAwait(false);

				if (Socks5PasswordResponse.Decode(message.Span, out Socks5PasswordResponse status, out _) is not OperationStatus.Done)
				{
					throw new Socks5Exception(Socks5Error.ProtocolViolation);
				}

				if (!status.Succeeded)
				{
					throw new Socks5Exception(Socks5Error.AuthenticationFailed);
				}
			}

			Socks5Request request = new(command, address);
			await transport.WriteAsync(buffer.Slice(0, request.Encode(buffer.Span)), cancellationToken).ConfigureAwait(false);

			// VER and REP first: a failure is reported whatever follows it, if anything does.
			await transport.ReadExactlyAsync(buffer.Slice(0, 2), cancellationToken).ConfigureAwait(false);

			if (Socks5Response.Decode(buffer.Slice(0, 2), out _, out _) is OperationStatus.InvalidData)
			{
				throw new Socks5Exception(Socks5Error.ProtocolViolation);
			}

			if ((Socks5Reply)buffer.Span[1] is not Socks5Reply.Succeeded and var reply)
			{
				throw new Socks5Exception(reply);
			}

			await transport.ReadExactlyAsync(buffer.Slice(2, Socks5Handshake.HeadLength - 2), cancellationToken).ConfigureAwait(false);
			message = await transport.ReadMessageAsync(buffer, Socks5Handshake.HeadLength, Socks5Response.GetRequiredLength, cancellationToken).ConfigureAwait(false);

			return Socks5Response.Decode(message, out Socks5Response response, out _) is OperationStatus.Done ? response.Bound.ToOwned() : throw new Socks5Exception(Socks5Error.ProtocolViolation);
		}
		finally
		{
			// It may hold the password.
			buffer.Span.Clear();
			ArrayPool<byte>.Shared.Return(scratch);
		}
	}
}
