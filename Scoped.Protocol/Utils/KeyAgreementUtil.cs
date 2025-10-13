using Org.BouncyCastle.Crypto.Parameters;
using Scoped.Protocol.Data;

namespace Scoped.Protocol.Utils;

public static class KeyAgreementUtil
{
    public static byte[] DeriveSharedSecret(IdentityKeyPair ourKeys, byte[] theirPublicKeyBytes)
    {
        X25519PublicKeyParameters theirPublicKey = new(theirPublicKeyBytes, 0);
        byte[] sharedSecret = new byte[32];
        ourKeys.PrivateKey.GenerateSecret(theirPublicKey, sharedSecret, 0);
        return sharedSecret;
    }
}
