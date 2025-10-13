using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Scoped.Protocol.Data;

internal class MessageEnvelope
{
    public required string SenderId { get; set; }

    public required string RecipientId { get; set; }

    public required CipherMessage Message { get; set; }
}
