# Socks5

[![NuGet](https://img.shields.io/nuget/v/Socks5.svg?logo=nuget)](https://www.nuget.org/packages/Socks5)

SOCKS5 (RFC 1928, RFC 1929) for .NET: allocation-free message codecs, and client and server handshakes over a `Stream` or `IDuplexPipe` you already have.

## Usage

### Client

```csharp
using System.Net.Security;
using System.Net.Sockets;
using Socks5;

using TcpClient tcp = new();
await tcp.ConnectAsync("proxy.example", 1080, cancellationToken);
NetworkStream stream = tcp.GetStream();

await Socks5Client.ConnectAsync(stream, new Socks5Address("example.com", 443), new Socks5Credential("user", "password"), cancellationToken);

await using SslStream tls = new(stream);
await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "example.com" }, cancellationToken);
```

### Server

```csharp
using TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
NetworkStream stream = client.GetStream();
Socks5ServerRequest request = await Socks5Server.ReadRequestAsync(stream, new Socks5ServerOptions
{
    Authenticator = (credential, _) => ValueTask.FromResult(credential == new Socks5Credential("user", "password")),
}, cancellationToken);

if (request.Command is not Socks5Command.Connect)
{
    await request.ReplyAsync(Socks5Reply.CommandNotSupported, cancellationToken: cancellationToken);
    return;
}

using Socket target = new(SocketType.Stream, ProtocolType.Tcp);

try
{
    await target.ConnectAsync(request.Destination.ToEndPoint(), cancellationToken);
}
catch (Exception e) when (e is not OperationCanceledException)
{
    await request.ReplyAsync(Socks5Reply.FromException(e), cancellationToken: cancellationToken);
    return;
}

await request.ReplyAsync(Socks5Reply.Succeeded, new Socks5Address(target.LocalEndPoint!), cancellationToken);
await using NetworkStream upstream = new(target);
await Task.WhenAll(stream.CopyToAsync(upstream, cancellationToken), upstream.CopyToAsync(stream, cancellationToken));
```

### UDP

```csharp
// The association lasts as long as this connection.
using TcpClient control = new();
await control.ConnectAsync("proxy.example", 1080, cancellationToken);
Socks5Address relay = await Socks5Client.UdpAssociateAsync(control.GetStream(), cancellationToken: cancellationToken);

// 0.0.0.0 or :: stands for the address of the proxy.
EndPoint relayEndPoint = relay.ToEndPoint() switch
{
    IPEndPoint ip when ip.Address.Equals(IPAddress.Any) || ip.Address.Equals(IPAddress.IPv6Any) => new IPEndPoint(((IPEndPoint)control.Client.RemoteEndPoint!).Address, ip.Port),
    EndPoint endPoint => endPoint,
};

using Socket udp = new(SocketType.Dgram, ProtocolType.Udp);
await udp.ConnectAsync(relayEndPoint, cancellationToken);

// The header goes in front of the payload.
byte[] datagram = new byte[ushort.MaxValue];
int headerLength = new Socks5UdpHeader(new Socks5Address("stun.example", 3478)).Encode(datagram);
payload.CopyTo(datagram, headerLength);
await udp.SendAsync(datagram.AsMemory(0, headerLength + payload.Length), cancellationToken);

int received = await udp.ReceiveAsync(datagram, cancellationToken);

if (Socks5UdpHeader.Decode(datagram.AsMemory(0, received), out Socks5UdpHeader header, out int bytesConsumed) is OperationStatus.Done && header.Fragment is 0)
{
    // header.Address is the sender.
    ReadOnlyMemory<byte> response = datagram.AsMemory(bytesConsumed, received - bytesConsumed);
}
```

## Not supported

- GSSAPI authentication.

## License

[MIT](LICENSE)
