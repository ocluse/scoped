using Scoped.Protocol.Data;

namespace Scoped.Protocol.Services;

public static class PreKeyBundleGenerator
{
    public static PreKeyBundle CreateBundle(
        Ed25519KeyPair signingKey,
        IdentityKeyPair dhIdentityKey,
        int signedPreKeyId,
        int firstOneTimeId,
        int countOneTimeKeys)
    {
        //Signed pre key (medium term key)
        var signedPreKey = IdentityKeyPair.Generate();
        var signedPreKeyPub = signedPreKey.ExportPublicKey();


        //Sign the signed pre key with the ed25519 singing key
        var signature  = signingKey.Sign(signedPreKeyPub);

        //generate one time keys
        List<OneTimePreKey> oneTimeKeys = [];
        
        for (int i = 0; i < countOneTimeKeys; i++)
        {
            var oneTimeKey = IdentityKeyPair.Generate();
            oneTimeKeys.Add(new OneTimePreKey
            {
                Id = firstOneTimeId + i,
                PublicKey = oneTimeKey.ExportPublicKey()
            });
        }

        return new PreKeyBundle
        {
            IdentitySigningKey = signingKey.PublicKey.GetEncoded(),
            IdentityDhKey = dhIdentityKey.ExportPublicKey(),
            SignedPreKey = new SignedPreKey
            {
                Id = signedPreKeyId,
                PublicKey = signedPreKeyPub,
                Signature = signature
            },
            OneTimePreKeys = oneTimeKeys
        };
    }
}
