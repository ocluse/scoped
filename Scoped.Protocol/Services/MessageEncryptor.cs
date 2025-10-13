using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Scoped.Protocol.Data;

namespace Scoped.Protocol.Services;

public static class MessageEncryptor
{
    public static CipherMessage Encrypt(byte[] key, PlainMessage plainMessage)
    {
        byte[] nonce = new byte[12];
        new Org.BouncyCastle.Security.SecureRandom().NextBytes(nonce);

        GcmBlockCipher cipher = new(new AesEngine());
        AeadParameters parameters = new(new KeyParameter(key), 128, nonce, null);
        cipher.Init(true, parameters);

        byte[] cipherText = new byte[cipher.GetOutputSize(plainMessage.PlainText.Length)];
        int len = cipher.ProcessBytes(plainMessage.PlainText, 0, plainMessage.PlainText.Length, cipherText, 0);
        cipher.DoFinal(cipherText, len);

        int tagLength = 16;
        var ct = cipherText[..^tagLength];
        var tag = cipherText[^tagLength..];

        return new CipherMessage
        {
            CipherText = ct,
            Nonce = nonce,
            Tag = tag
        };
    }

    public static PlainMessage Decrypt(byte[] key, CipherMessage cipherMessage)
    {
        GcmBlockCipher cipher = new(new AesEngine());
        AeadParameters parameters = new(new KeyParameter(key), 128, cipherMessage.Nonce, null);
        cipher.Init(false, parameters);
        byte[] combined = new byte[cipherMessage.CipherText.Length + cipherMessage.Tag.Length];
        Buffer.BlockCopy(cipherMessage.CipherText, 0, combined, 0, cipherMessage.CipherText.Length);
        Buffer.BlockCopy(cipherMessage.Tag, 0, combined, cipherMessage.CipherText.Length, cipherMessage.Tag.Length);
        byte[] plainText = new byte[cipher.GetOutputSize(combined.Length)];
        int len = cipher.ProcessBytes(combined, 0, combined.Length, plainText, 0);
        cipher.DoFinal(plainText, len);
        return new PlainMessage
        {
            PlainText = plainText
        };
    }
}