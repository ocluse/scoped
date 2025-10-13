namespace Scoped.Protocol.Data;

public record PlainMessage
{
    public required byte[] PlainText { get; init; }
}
