using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Scoped.Protocol.Data;

public class PreKeyBundle
{
    public byte[] IdentitySigningKey { get; set; }

    public byte[] IdentityDhKey { get; set; }

    public SignedPreKey SignedPreKey { get; set; }

    public List<OneTimePreKey> OneTimePreKeys { get; set; }
}
