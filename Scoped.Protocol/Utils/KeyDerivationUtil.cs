using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using System.Text;

namespace Scoped.Protocol.Utils;

public static class KeyDerivationUtil
{
    public static byte[] DeriveKey(byte[] inputKeyMaterial, string context, int length = 32)
    {
        HkdfBytesGenerator hkdf = new(new Sha256Digest());
        byte[] salt = Encoding.UTF8.GetBytes(context);

        hkdf.Init(new HkdfParameters(inputKeyMaterial, salt, null));
        byte[] output = new byte[length];
        hkdf.GenerateBytes(output, 0, length);
        return output;
    }
}
