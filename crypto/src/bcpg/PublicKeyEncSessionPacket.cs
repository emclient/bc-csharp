using System;
using System.IO;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    /// <summary>Basic packet for a PGP public key.</summary>
    public class PublicKeyEncSessionPacket
        : ContainedPacket //, PublicKeyAlgorithmTag
    {
        /// <summary>Version 3 PKESK packet.</summary>
        /// <remarks>
        /// Used only with <see cref="SymmetricEncIntegrityPacket.Version1">V1 SEIPD</see> or
        /// <see cref="SymmetricEncDataPacket">SED</see> packets.
        /// </remarks>
        public const int Version3 = 3;

        /// <summary>Version 6 PKESK packet.</summary>
        /// <remarks>
        /// Used only with <see cref="SymmetricEncIntegrityPacket.Version2">V2 SEIPD</see> packets.
        /// </remarks>
        public const int Version6 = 6;

        private readonly int m_version;
        private readonly ulong m_keyID;
        private readonly int m_keyVersion;
        private readonly byte[] m_keyFingerprint;
        private readonly PublicKeyAlgorithmTag m_algorithm;
        private readonly byte[][] m_data;

        internal PublicKeyEncSessionPacket(BcpgInputStream bcpgIn)
            : this(bcpgIn, newPacketFormat: false)
        {
        }

        internal PublicKeyEncSessionPacket(BcpgInputStream bcpgIn, bool newPacketFormat)
            : base(PacketTag.PublicKeyEncryptedSession, newPacketFormat)
        {
            m_version = bcpgIn.RequireByte();

            if (m_version == Version6)
            {
                // RFC 9580 sec. 5.1.2: a size octet, then the key version and fingerprint (both absent for an
                // anonymous recipient)
                int recipientLength = bcpgIn.RequireByte();
                if (recipientLength > 0)
                {
                    m_keyVersion = bcpgIn.RequireByte();
                    m_keyFingerprint = StreamUtilities.RequireBytes(bcpgIn, recipientLength - 1);
                    m_keyID = (ulong)FingerprintUtilities.KeyIDFromFingerprint(m_keyVersion, m_keyFingerprint);
                }
            }
            else if (m_version == Version3)
            {
                m_keyID = StreamUtilities.RequireUInt64BE(bcpgIn);
            }
            else
            {
                Streams.Drain(bcpgIn);
                throw new UnsupportedPacketVersionException("Unsupported PKESK version: " + m_version);
            }

            m_algorithm = (PublicKeyAlgorithmTag)bcpgIn.RequireByte();

            switch (m_algorithm)
            {
            case PublicKeyAlgorithmTag.RsaEncrypt:
            case PublicKeyAlgorithmTag.RsaGeneral:
                m_data = new byte[][]{ new MPInteger(bcpgIn).GetEncoded() };
                break;
            case PublicKeyAlgorithmTag.ElGamalEncrypt:
            case PublicKeyAlgorithmTag.ElGamalGeneral:
                MPInteger p = new MPInteger(bcpgIn);
                MPInteger g = new MPInteger(bcpgIn);
                m_data = new byte[][]{
                    p.GetEncoded(),
                    g.GetEncoded(),
                };
                break;
            case PublicKeyAlgorithmTag.ECDH:
            case PublicKeyAlgorithmTag.X25519:
            case PublicKeyAlgorithmTag.X448:
            case PublicKeyAlgorithmTag.MLKem768_X25519:
            case PublicKeyAlgorithmTag.MLKem1024_X448:
                // a single opaque value, parsed by the decryptor (RFC 9580 sec. 5.1.6, RFC 9980 sec. 4.3.1)
                m_data = new byte[][]{ Streams.ReadAll(bcpgIn) };
                break;
            default:
                throw new IOException("unknown PGP public key algorithm encountered");
            }
        }

        /// <summary>Create a new <see cref="PublicKeyEncSessionPacket"/>.</summary>
        /// <param name="keyId">The key id.</param>
        /// <param name="algorithm">The algorithm.</param>
        /// <param name="data">The data.</param>
        public PublicKeyEncSessionPacket(long keyId, PublicKeyAlgorithmTag algorithm, byte[][] data)
            : base(PacketTag.PublicKeyEncryptedSession)
        {
            m_version = 3;
            m_keyID = (ulong)keyId;
            m_algorithm = algorithm;
            m_data = new byte[data.Length][];
            for (int i = 0; i < data.Length; ++i)
            {
                m_data[i] = Arrays.Clone(data[i]);
            }
        }

        /// <summary>Gets the version.</summary>
        public int Version => m_version;

        /// <remarks>
        /// A Key ID is an 8-octet scalar. We convert it (big-endian) to an Int64 (UInt64 is not CLS compliant).
        /// </remarks>
        public long KeyId => (long)m_keyID;

        /// <summary>The version of the recipient key, for a version 6 packet; zero otherwise.</summary>
        public int KeyVersion => m_keyVersion;

        /// <summary>The fingerprint of the recipient key, for a version 6 packet; <c>null</c> otherwise.</summary>
        public byte[] GetKeyFingerprint() => Arrays.Clone(m_keyFingerprint);

        /// <summary>Gets the algorithm.</summary>
        public PublicKeyAlgorithmTag Algorithm => m_algorithm;

        /// <summary>Return the enc session key.</summary>
        public byte[][] GetEncSessionKey() => m_data;

        /// <inheritdoc/>
        public override void Encode(BcpgOutputStream bcpgOut)
        {
            if (m_version == Version6)
            {
                EncodeV6(bcpgOut);
                return;
            }

            uint bodyLength = 1U + 8U + 1U;
            foreach (var data in m_data)
            {
                bodyLength += (uint)data.Length;
            }

            bcpgOut.WritePacketHeader(HasNewPacketFormat, PacketTag.PublicKeyEncryptedSession, bodyLength);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<byte> body = stackalloc byte[10];
#else
            byte[] body = new byte[10];
#endif

            body[0] = (byte)m_version;
            Pack.UInt64_To_BE(m_keyID, body, 1);
            body[9] = (byte)m_algorithm;

            bcpgOut.Write(body);

            foreach (var data in m_data)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                bcpgOut.Write(data.AsSpan());
#else
                bcpgOut.Write(data, 0, data.Length);
#endif
            }
        }

        private void EncodeV6(BcpgOutputStream bcpgOut)
        {
            MemoryStream bOut = new MemoryStream();
            bOut.WriteByte((byte)m_version);
            if (m_keyFingerprint == null)
            {
                bOut.WriteByte(0);
            }
            else
            {
                bOut.WriteByte((byte)(1 + m_keyFingerprint.Length));
                bOut.WriteByte((byte)m_keyVersion);
                bOut.Write(m_keyFingerprint, 0, m_keyFingerprint.Length);
            }
            bOut.WriteByte((byte)m_algorithm);
            foreach (var data in m_data)
            {
                bOut.Write(data, 0, data.Length);
            }

            bcpgOut.WritePacket(HasNewPacketFormat, PacketTag.PublicKeyEncryptedSession, bOut.ToArray());
        }
    }
}
