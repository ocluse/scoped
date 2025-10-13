namespace Scoped.Protocol.Data;

public class SignedPreKey
{
    public int Id { get; set; }

    public byte[] PublicKey { get; set; }

    public byte[] Signature { get; set; }
}
