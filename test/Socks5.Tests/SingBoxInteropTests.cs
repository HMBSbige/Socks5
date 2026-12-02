using System.Buffers;
using System.Net;
using System.Net.Sockets;

namespace Socks5.Tests;

// Our client against the socks inbound of sing-box, and the socks outbound of sing-box against our server. A null password means no authentication.
[SingBoxRequired]
[Timeout(30_000)]
[Arguments(null)]
[Arguments("pass")]
[Arguments("")]
public sealed class SingBoxInteropTests(string? password)
{
	private const string UserName = "user";

	private const string Direct = """{ "type": "direct" }""";

	private static readonly byte[] Payload = "hello through sing-box"u8.ToArray();

	private Socks5Credential? Credential => password is null ? null : new Socks5Credential(UserName, password);

	[Test]
	public async Task ClientConnectsThroughSingBox(CancellationToken cancellationToken)
	{
		await using EchoServer echo = new();
		await using SingBox singBox = await SingBox.StartAsync(SocksInbound(password), Direct, cancellationToken);
		using TcpClient tcp = new();
		await tcp.ConnectAsync(singBox.EndPoint, cancellationToken);

		await Socks5Client.ConnectAsync(tcp.GetStream(), new Socks5Address(echo.TcpEndPoint), Credential, cancellationToken);

		await AssertEchoesAsync(tcp.GetStream(), cancellationToken);
	}

	[Test]
	public async Task ClientRelaysUdpThroughSingBox(CancellationToken cancellationToken)
	{
		await using EchoServer echo = new();
		await using SingBox singBox = await SingBox.StartAsync(SocksInbound(password), Direct, cancellationToken);
		using TcpClient tcp = new();
		await tcp.ConnectAsync(singBox.EndPoint, cancellationToken);
		using Socket udp = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));

		Socks5Address relayAddress = await Socks5Client.UdpAssociateAsync(tcp.GetStream(), credential: Credential, cancellationToken: cancellationToken);
		IPEndPoint relay = (IPEndPoint)relayAddress.ToEndPoint();

		if (relay.Address.Equals(IPAddress.Any) || relay.Address.Equals(IPAddress.IPv6Any))
		{
			relay.Address = singBox.EndPoint.Address;
		}

		Socks5UdpHeader header = new(new Socks5Address(echo.UdpEndPoint));
		byte[] datagram = new byte[header.EncodedLength + Payload.Length];
		Payload.CopyTo(datagram.AsSpan(header.Encode(datagram)));
		await udp.SendToAsync(datagram, relay, cancellationToken);

		byte[] buffer = new byte[ushort.MaxValue];
		int length = await udp.ReceiveAsync(buffer, cancellationToken);
		OperationStatus status = Socks5UdpHeader.Decode(buffer.AsMemory(0, length), out Socks5UdpHeader received, out int headerLength);

		await Assert.That(status).IsEqualTo(OperationStatus.Done);
		await Assert.That(received).IsEqualTo(header);
		await Assert.That(Convert.ToHexString(buffer, headerLength, length - headerLength)).IsEqualTo(Convert.ToHexString(Payload));
	}

	[Test]
	public async Task SingBoxConnectsThroughServer(CancellationToken cancellationToken)
	{
		await using EchoServer echo = new();
		await using RelayServer server = new(Credential);
		await using SingBox singBox = await SingBox.StartAsync(SocksInbound(null), SocksOutbound(server.EndPoint, password), cancellationToken);
		using TcpClient tcp = new();
		await tcp.ConnectAsync(singBox.EndPoint, cancellationToken);

		await Socks5Client.ConnectAsync(tcp.GetStream(), new Socks5Address(echo.TcpEndPoint), cancellationToken: cancellationToken);

		await AssertEchoesAsync(tcp.GetStream(), cancellationToken);
	}

	private static string SocksInbound(string? password)
	{
		string users = password is null ? "" : $$""", "users": [{ "username": "{{UserName}}", "password": "{{password}}" }]""";
		return $$"""{ "type": "socks", "listen": "127.0.0.1", "listen_port": 0{{users}} }""";
	}

	private static string SocksOutbound(IPEndPoint server, string? password)
	{
		string user = password is null ? "" : $$""", "username": "{{UserName}}", "password": "{{password}}" """;
		return $$"""{ "type": "socks", "server": "{{server.Address}}", "server_port": {{server.Port}}{{user}} }""";
	}

	private static async Task AssertEchoesAsync(NetworkStream stream, CancellationToken cancellationToken)
	{
		await stream.WriteAsync(Payload, cancellationToken);
		byte[] echoed = new byte[Payload.Length];
		await stream.ReadExactlyAsync(echoed, cancellationToken);

		await Assert.That(Convert.ToHexString(echoed)).IsEqualTo(Convert.ToHexString(Payload));
	}
}
