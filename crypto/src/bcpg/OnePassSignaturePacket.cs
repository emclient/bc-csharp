using System;
using System.IO;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    /// <remarks>Generic signature object</remarks>
    public class OnePassSignaturePacket
        : ContainedPacket
    {
        /// <summary>The <c>Version3</c> constant, with the value <c>3</c>.</summary>
        public const int Version3 = 3;
        /// <summary>The <c>Version6</c> constant, with the value <c>6</c>.</summary>
        public const int Version6 = 6;

        private readonly int m_version;
        private readonly int m_sigType;
        private readonly HashAlgorithmTag m_hashAlgorithm;
        private readonly PublicKeyAlgorithmTag m_keyAlgorithm;
        private readonly ulong m_keyID;
        private readonly byte[] m_salt; // v6 only
        private readonly byte[] m_fingerprint; // v6 only
        private readonly int m_nested;

        internal OnePassSignaturePacket(BcpgInputStream bcpgIn)
            : this(bcpgIn, newPacketFormat: false)
        {
        }

        internal OnePassSignaturePacket(BcpgInputStream bcpgIn, bool newPacketFormat)
            : base(PacketTag.OnePassSignature, newPacketFormat)
        {
            m_version = bcpgIn.RequireByte();
            if (m_version != Version3 && m_version != Version6)
            {
                Streams.Drain(bcpgIn);
                throw new UnsupportedPacketVersionException("Unsupported one-pass signature version: " + m_version);
            }

            m_sigType = bcpgIn.RequireByte();
            m_hashAlgorithm = (HashAlgorithmTag)bcpgIn.RequireByte();
            m_keyAlgorithm = (PublicKeyAlgorithmTag)bcpgIn.RequireByte();

            if (m_version == Version6)
            {
                // RFC 9580 sec. 5.4: the salt and the 32-octet fingerprint of the signing key replace the key ID
                int saltLength = bcpgIn.RequireByte();
                m_salt = StreamUtilities.RequireBytes(bcpgIn, saltLength);
                m_fingerprint = StreamUtilities.RequireBytes(bcpgIn, 32);
                m_keyID = (ulong)FingerprintUtilities.KeyIDFromFingerprint(PublicKeyPacket.Version6, m_fingerprint);
            }
            else
            {
                m_keyID = StreamUtilities.RequireUInt64BE(bcpgIn);
            }

            m_nested = bcpgIn.RequireByte();
        }

        /// <summary>Create a new <see cref="OnePassSignaturePacket"/>.</summary>
        /// <param name="sigType">The sig type.</param>
        /// <param name="hashAlgorithm">The hash algorithm.</param>
        /// <param name="keyAlgorithm">The key algorithm.</param>
        /// <param name="keyId">The key id.</param>
        /// <param name="isNested">true if is nested, false otherwise.</param>
        public OnePassSignaturePacket(int sigType, HashAlgorithmTag hashAlgorithm, PublicKeyAlgorithmTag keyAlgorithm,
            long keyId, bool isNested)
            : base(PacketTag.OnePassSignature)
        {
            m_version = Version3;
            m_sigType = sigType;
            m_hashAlgorithm = hashAlgorithm;
            m_keyAlgorithm = keyAlgorithm;
            m_keyID = (ulong)keyId;
            m_nested = isNested ? 0 : 1;
        }

        /// <summary>Create a new version 6 <see cref="OnePassSignaturePacket"/>.</summary>
        /// <param name="sigType">The sig type.</param>
        /// <param name="hashAlgorithm">The hash algorithm.</param>
        /// <param name="keyAlgorithm">The key algorithm.</param>
        /// <param name="salt">The salt of the corresponding v6 signature.</param>
        /// <param name="fingerprint">The 32-octet fingerprint of the v6 signing key.</param>
        /// <param name="isNested">true if is nested, false otherwise.</param>
        public OnePassSignaturePacket(int sigType, HashAlgorithmTag hashAlgorithm, PublicKeyAlgorithmTag keyAlgorithm,
            byte[] salt, byte[] fingerprint, bool isNested)
            : base(PacketTag.OnePassSignature, newPacketFormat: true)
        {
            if (salt == null)
                throw new ArgumentNullException(nameof(salt));
            if (fingerprint == null)
                throw new ArgumentNullException(nameof(fingerprint));
            if (fingerprint.Length != 32)
                throw new ArgumentException("v6 fingerprints are 32 octets long", nameof(fingerprint));

            m_version = Version6;
            m_sigType = sigType;
            m_hashAlgorithm = hashAlgorithm;
            m_keyAlgorithm = keyAlgorithm;
            m_salt = Arrays.Clone(salt);
            m_fingerprint = Arrays.Clone(fingerprint);
            m_keyID = (ulong)FingerprintUtilities.KeyIDFromFingerprint(PublicKeyPacket.Version6, fingerprint);
            m_nested = isNested ? 0 : 1;
        }

        /// <summary>Gets the version.</summary>
        public int Version => m_version;

        /// <summary>Gets the signature type.</summary>
        public int SignatureType => m_sigType;

        /// <summary>The encryption algorithm tag.</summary>
        public PublicKeyAlgorithmTag KeyAlgorithm => m_keyAlgorithm;

        /// <summary>The hash algorithm tag.</summary>
        public HashAlgorithmTag HashAlgorithm => m_hashAlgorithm;

        /// <remarks>
        /// A Key ID is an 8-octet scalar. We convert it (big-endian) to an Int64 (UInt64 is not CLS compliant).
        /// </remarks>
        public long KeyId => (long)m_keyID;

        /// <summary>The salt of a version 6 packet; <c>null</c> otherwise.</summary>
        public byte[] GetSalt() => Arrays.Clone(m_salt);

        /// <summary>The fingerprint of the signing key of a version 6 packet; <c>null</c> otherwise.</summary>
        public byte[] GetFingerprint() => Arrays.Clone(m_fingerprint);

        /// <inheritdoc/>
        public override void Encode(BcpgOutputStream bcpgOut)
        {
            MemoryStream bOut = new MemoryStream();
            bOut.WriteByte((byte)m_version);
            bOut.WriteByte((byte)m_sigType);
            bOut.WriteByte((byte)m_hashAlgorithm);
            bOut.WriteByte((byte)m_keyAlgorithm);

            if (m_version == Version6)
            {
                bOut.WriteByte((byte)m_salt.Length);
                bOut.Write(m_salt, 0, m_salt.Length);
                bOut.Write(m_fingerprint, 0, m_fingerprint.Length);
            }
            else
            {
                byte[] keyId = Pack.UInt64_To_BE(m_keyID);
                bOut.Write(keyId, 0, keyId.Length);
            }

            bOut.WriteByte((byte)m_nested);

            bcpgOut.WritePacket(HasNewPacketFormat, PacketTag.OnePassSignature, bOut.ToArray());
        }
    }
}
