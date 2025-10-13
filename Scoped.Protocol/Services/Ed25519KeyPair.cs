using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Scoped.Protocol.Services;

public sealed class Ed25519KeyPair
{
    public Ed25519PrivateKeyParameters PrivateKey { get; }

    public Ed25519PublicKeyParameters PublicKey { get; }

    private Ed25519KeyPair(Ed25519PrivateKeyParameters privateKey)
    {
        PrivateKey = privateKey;
        PublicKey = privateKey.GeneratePublicKey();
    }

    public static Ed25519KeyPair Generate()
    {
        SecureRandom random = new();
        Ed25519PrivateKeyParameters privateKey = new(random);
        return new Ed25519KeyPair(privateKey);
    }

    public byte[] Sign(byte[] message)
    {
        Ed25519Signer signer = new();
        signer.Init(true, PrivateKey);
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    public bool Verify(byte[] message, byte[] signature)
    {
        Ed25519Signer verifier = new();
        verifier.Init(false, PublicKey);
        verifier.BlockUpdate(message, 0, message.Length);
        return verifier.VerifySignature(signature);
    }

    public static bool Verify(byte[] publicKeyBytes, byte[] message, byte[] signature)
    {
        Ed25519PublicKeyParameters publicKey = new(publicKeyBytes, 0);
        Ed25519Signer verifier = new();
        verifier.Init(false, publicKey);
        verifier.BlockUpdate(message, 0, message.Length);
        return verifier.VerifySignature(signature);
    }
}
