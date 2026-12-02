using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;

namespace Socks5;

/// <summary>
/// Runs the server side of a SOCKS5 handshake over a connection from a client that the caller already has.
/// </summary>
/// <remarks>
/// The handshake reads nothing past the request, so the connection goes on with the data that follows; it neither closes nor disposes the connection.
/// When the client violates the protocol or fails to authenticate, the server writes the failure that the protocol calls for, if any, before it throws;
/// an <see cref="IOException" /> from that write becomes the inner exception.
/// Transport failures keep their own exceptions: <see cref="EndOfStreamException" /> when the client closes the connection mid-handshake.
/// </remarks>
public static class Socks5Server
{
	/// <summary>
	/// Negotiates the method with the client over <paramref name="stream" />, authenticates it, and reads its request, without replying to it.
	/// </summary>
	/// <param name="stream">The connection to the client.</param>
	/// <param name="options">The options, or <see langword="null" /> to accept only clients that offer no authentication.</param>
	/// <param name="cancellationToken">The token to cancel the handshake with, which the authenticator receives as well.</param>
	/// <returns>The request, which the caller serves and answers with <see cref="Socks5ServerRequest.ReplyAsync" />.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="stream" /> is <see langword="null" />.</exception>
	/// <exception cref="Socks5Exception">The client violated the protocol, offers no method that the server accepts, or failed to authenticate.</exception>
	public static ValueTask<Socks5ServerRequest> ReadRequestAsync(Stream stream, Socks5ServerOptions? options = null, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(stream);
		return ReadRequestAsync(new StreamTransport(stream), options?.Authenticator, cancellationToken);
	}

	/// <summary>
	/// Negotiates the method with the client over <paramref name="pipe" />, authenticates it, and reads its request, without replying to it.
	/// </summary>
	/// <param name="pipe">The connection to the client.</param>
	/// <param name="options">The options, or <see langword="null" /> to accept only clients that offer no authentication.</param>
	/// <param name="cancellationToken">The token to cancel the handshake with, which the authenticator receives as well.</param>
	/// <returns>The request, which the caller serves and answers with <see cref="Socks5ServerRequest.ReplyAsync" />.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="pipe" /> is <see langword="null" />.</exception>
	/// <exception cref="Socks5Exception">The client violated the protocol, offers no method that the server accepts, or failed to authenticate.</exception>
	public static ValueTask<Socks5ServerRequest> ReadRequestAsync(IDuplexPipe pipe, Socks5ServerOptions? options = null, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(pipe);
		return ReadRequestAsync(new PipeTransport(pipe), options?.Authenticator, cancellationToken);
	}

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	private static async ValueTask<Socks5ServerRequest> ReadRequestAsync<T>(T transport, Func<Socks5Credential, CancellationToken, ValueTask<bool>>? authenticator, CancellationToken cancellationToken) where T : struct, ISocks5Transport
	{
		byte[] scratch = ArrayPool<byte>.Shared.Rent(Socks5Handshake.ScratchLength);
		Memory<byte> buffer = scratch.AsMemory(0, Socks5Handshake.ScratchLength);

		try
		{
			ReadOnlyMemory<byte> message = await transport.ReadMessageAsync(buffer, 0, Socks5Greeting.GetRequiredLength, cancellationToken).ConfigureAwait(false);

			if (Socks5Greeting.Decode(message, out Socks5Greeting greeting, out _) is not OperationStatus.Done)
			{
				throw new Socks5Exception(Socks5Error.ProtocolViolation);
			}

			Socks5Method method = authenticator is null ? Socks5Method.NoAuthentication : Socks5Method.UsernamePassword;

			if (!greeting.Contains(method))
			{
				Socks5MethodSelection failure = new(Socks5Method.NoAcceptableMethods);
				throw await FailAsync(transport, buffer.Slice(0, failure.Encode(buffer.Span)), Socks5Error.NoAcceptableMethods, cancellationToken).ConfigureAwait(false);
			}

			await transport.WriteAsync(buffer.Slice(0, new Socks5MethodSelection(method).Encode(buffer.Span)), cancellationToken).ConfigureAwait(false);
			ReadOnlyMemory<byte> userName = ReadOnlyMemory<byte>.Empty;

			if (authenticator is not null)
			{
				message = await transport.ReadMessageAsync(buffer, 0, Socks5Credential.GetRequiredLength, cancellationToken).ConfigureAwait(false);

				if (Socks5Credential.Decode(message, out Socks5Credential credential, out _) is not OperationStatus.Done)
				{
					throw new Socks5Exception(Socks5Error.ProtocolViolation);
				}

				if (!await authenticator(credential, cancellationToken).ConfigureAwait(false))
				{
					Socks5PasswordResponse failure = new(1);
					throw await FailAsync(transport, buffer.Slice(0, failure.Encode(buffer.Span)), Socks5Error.AuthenticationFailed, cancellationToken).ConfigureAwait(false);
				}

				userName = credential.UserName.ToArray();
				await transport.WriteAsync(buffer.Slice(0, new Socks5PasswordResponse(0).Encode(buffer.Span)), cancellationToken).ConfigureAwait(false);
			}

			await transport.ReadExactlyAsync(buffer.Slice(0, Socks5Handshake.HeadLength), cancellationToken).ConfigureAwait(false);
			message = await transport.ReadMessageAsync(buffer, Socks5Handshake.HeadLength, Socks5Request.GetRequiredLength, cancellationToken).ConfigureAwait(false);

			if (Socks5Request.Decode(message, out Socks5Request request, out _) is OperationStatus.Done)
			{
				return new Socks5ServerRequest<T>(transport, request.Command, request.Destination.ToOwned(), userName);
			}

			if (message.Span is [Socks5Message.Version, _, _, var addressType, ..] && !Enum.IsDefined((Socks5AddressType)addressType))
			{
				Socks5Response failure = new(Socks5Reply.AddressTypeNotSupported, default);
				throw await FailAsync(transport, buffer.Slice(0, failure.Encode(buffer.Span)), Socks5Error.ProtocolViolation, cancellationToken).ConfigureAwait(false);
			}

			throw new Socks5Exception(Socks5Error.ProtocolViolation);
		}
		finally
		{
			// It may hold the password.
			buffer.Span.Clear();
			ArrayPool<byte>.Shared.Return(scratch);
		}
	}

	// Writes the failure message, best effort, and returns the exception to throw.
	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	private static async ValueTask<Socks5Exception> FailAsync<T>(T transport, ReadOnlyMemory<byte> failure, Socks5Error error, CancellationToken cancellationToken) where T : struct, ISocks5Transport
	{
		try
		{
			await transport.WriteAsync(failure, cancellationToken).ConfigureAwait(false);
			return new Socks5Exception(error);
		}
		catch (IOException e)
		{
			return new Socks5Exception(error, innerException: e);
		}
	}
}
