using System.Net.Sockets;

namespace Socks5.Tests;

public sealed class Socks5ErrorTests
{
	public static IEnumerable<Func<(Exception Exception, Socks5Reply Expected)>> OtherFailures()
	{
		yield return () => (new Socks5Exception(Socks5Reply.TtlExpired), Socks5Reply.TtlExpired);
		yield return () => (new Socks5Exception((Socks5Reply)0x7F), (Socks5Reply)0x7F);
		yield return () => (new Socks5Exception(Socks5Error.ProtocolViolation), Socks5Reply.GeneralFailure);
		yield return () => (new IOException(), Socks5Reply.GeneralFailure);
		yield return () => (new IOException("failed", new InvalidOperationException()), Socks5Reply.GeneralFailure);
		yield return () => (new InvalidOperationException("failed", new SocketException((int)SocketError.ConnectionRefused)), Socks5Reply.GeneralFailure);
		yield return () => (new OperationCanceledException(), Socks5Reply.GeneralFailure);
	}

	[Test]
	[Arguments(SocketError.ConnectionRefused, Socks5Reply.ConnectionRefused)]
	[Arguments(SocketError.NetworkUnreachable, Socks5Reply.NetworkUnreachable)]
	[Arguments(SocketError.NetworkDown, Socks5Reply.NetworkUnreachable)]
	[Arguments(SocketError.HostUnreachable, Socks5Reply.HostUnreachable)]
	[Arguments(SocketError.HostDown, Socks5Reply.HostUnreachable)]
	[Arguments(SocketError.HostNotFound, Socks5Reply.HostUnreachable)]
	[Arguments(SocketError.NoData, Socks5Reply.HostUnreachable)]
	[Arguments(SocketError.AccessDenied, Socks5Reply.ConnectionNotAllowed)]
	[Arguments(SocketError.TimedOut, Socks5Reply.GeneralFailure)]
	[Arguments(SocketError.ConnectionReset, Socks5Reply.GeneralFailure)]
	public async Task FromException_MapsSocketErrors(SocketError error, Socks5Reply expected)
	{
		await Assert.That(Socks5Reply.FromException(new SocketException((int)error))).IsEqualTo(expected);
		await Assert.That(Socks5Reply.FromException(new IOException("failed", new SocketException((int)error)))).IsEqualTo(expected);
	}

	[Test]
	[MethodDataSource(nameof(OtherFailures))]
	public async Task FromException_MapsOtherFailures(Exception exception, Socks5Reply expected)
	{
		await Assert.That(Socks5Reply.FromException(exception)).IsEqualTo(expected);
	}

	[Test]
	public async Task FromException_RejectsNull()
	{
		await Assert.That(() => Socks5Reply.FromException(null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("exception");
	}

	[Test]
	public async Task Exception_HasADistinctDefaultMessagePerError()
	{
		Socks5Exception[] exceptions = [.. Enum.GetValues<Socks5Error>().Select(e => new Socks5Exception(e))];

		await Assert.That(exceptions.Select(e => e.Socks5Error)).IsEquivalentTo(Enum.GetValues<Socks5Error>());
		await Assert.That(exceptions.All(e => e is { Reply: null, InnerException: null })).IsTrue();
		await Assert.That(exceptions.Select(e => e.Message).Distinct().Count()).IsEqualTo(exceptions.Length);
	}

	[Test]
	public async Task Exception_KeepsMessageAndInnerException()
	{
		InvalidOperationException inner = new();

		Socks5Exception exception = new(Socks5Error.AuthenticationFailed, "custom", inner);

		await Assert.That(exception).IsAssignableTo<IOException>();
		await Assert.That(exception.Socks5Error).IsEqualTo(Socks5Error.AuthenticationFailed);
		await Assert.That(exception.Message).IsEqualTo("custom");
		await Assert.That(exception.InnerException).IsSameReferenceAs(inner);
		await Assert.That(exception.Reply).IsNull();
	}

	[Test]
	[Arguments(Socks5Reply.ConnectionRefused)]
	[Arguments((Socks5Reply)0x7F)]
	public async Task Exception_ForReply_IsRequestFailed(Socks5Reply reply)
	{
		Socks5Exception exception = new(reply);

		await Assert.That(exception.Socks5Error).IsEqualTo(Socks5Error.RequestFailed);
		await Assert.That(exception.Reply).IsEqualTo(reply);
		await Assert.That(exception.Message).Contains(reply.ToString());
		await Assert.That(new Socks5Exception(reply, "custom").Message).IsEqualTo("custom");
	}

	[Test]
	public async Task Exception_ForReply_RejectsSucceeded()
	{
		await Assert.That(() => new Socks5Exception(Socks5Reply.Succeeded)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("reply");
	}
}
