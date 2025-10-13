namespace Scoped.Protocol.Data;

public record CipherMessage
{
    public required byte[] CipherText { get; init; }

    public required byte[] Nonce { get; init; }

    public required byte[] Tag { get; init; }
}
