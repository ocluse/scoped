using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Scoped.Protocol.Data;

public class IdentityKeyPair
{
    public X25519PrivateKeyParameters PrivateKey { get; }

    public X25519PublicKeyParameters PublicKey { get; }

    private IdentityKeyPair(X25519PrivateKeyParameters privateKey)
    {
        PrivateKey = privateKey;
        PublicKey = privateKey.GeneratePublicKey();
    }

    public static IdentityKeyPair Generate()
    {
        SecureRandom random = new();
        X25519PrivateKeyParameters privateKey = new(random);
        return new IdentityKeyPair(privateKey);
    }

    public byte[] ExportPublicKey()=> PublicKey.GetEncoded();

    public byte[] ExportPrivateKey() => PrivateKey.GetEncoded();

    public static IdentityKeyPair Import(byte[] privateKeyBytes)
    {
        X25519PrivateKeyParameters privateKey = new(privateKeyBytes, 0);
        return new IdentityKeyPair(privateKey);
    }
}
