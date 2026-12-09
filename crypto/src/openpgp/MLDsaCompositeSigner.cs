using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <summary>
    /// Signer of the RFC 9980 composite ML-DSA + EdDSA signature algorithms.
    /// </summary>
    /// <remarks>
    /// The data is hashed with the signature's hash algorithm, then the digest is signed independently with PureEdDSA
    /// (empty context) and with hedged ML-DSA (empty context). The signature value is the EdDSA signature followed by
    /// the ML-DSA signature, and it verifies only when both component signatures verify.
    /// <para>
    /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5.2">
    /// RFC 9980 - Composite Signature Schemes with ML-DSA</see>
    /// </para>
    /// </remarks>
    internal sealed class MLDsaCompositeSigner
        : ISigner
    {
        /// <summary>RFC 9980 sec. 5.3.1: the digest must be at least 256 bits long.</summary>
        internal const int MinDigestSize = 32;

        private readonly PublicKeyAlgorithmTag m_algorithm;
        private readonly IDigest m_digest;
        private readonly ISigner m_eddsaSigner;
        private readonly ISigner m_mldsaSigner;

        internal MLDsaCompositeSigner(PublicKeyAlgorithmTag algorithm, IDigest digest)
        {
            if (!CompositeKeyUtilities.IsMLDsaComposite(algorithm))
                throw new ArgumentException("not an ML-DSA composite algorithm: " + algorithm, nameof(algorithm));
            if (digest.GetDigestSize() < MinDigestSize)
                throw new PgpException(
                    $"{algorithm} signatures need a hash of at least 256 bits, {digest.AlgorithmName} is too short");

            m_algorithm = algorithm;
            m_digest = digest;
            m_eddsaSigner = algorithm == PublicKeyAlgorithmTag.MLDsa65_Ed25519
                ? (ISigner)new Ed25519Signer()
                : new Ed448Signer(Arrays.EmptyBytes);
            m_mldsaSigner = new MLDsaSigner(PgpCompositeKeys.GetMLDsaParameters(algorithm), deterministic: false);
        }

        public string AlgorithmName => m_algorithm.ToString();

        public void Init(bool forSigning, ICipherParameters cipherParameters)
        {
            ICipherParameters parameters = ParameterUtilities.GetRandom(cipherParameters, out var random);

            if (!(parameters is PgpCompositeKeyParameters compositeKey) || compositeKey.IsPrivate != forSigning)
            {
                throw new ArgumentException(
                    $"{m_algorithm} {(forSigning ? "signing" : "verification")} requires a composite " +
                    $"{(forSigning ? "private" : "public")} key", nameof(cipherParameters));
            }

            m_eddsaSigner.Init(forSigning, compositeKey.TraditionalKey);
            m_mldsaSigner.Init(forSigning, forSigning
                ? ParameterUtilities.WithRandom(compositeKey.PostQuantumKey, random)
                : compositeKey.PostQuantumKey);
            m_digest.Reset();
        }

        public void Update(byte input) => m_digest.Update(input);

        public void BlockUpdate(byte[] input, int inOff, int inLen) => m_digest.BlockUpdate(input, inOff, inLen);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        public void BlockUpdate(ReadOnlySpan<byte> input) => m_digest.BlockUpdate(input);
#endif

        public int GetMaxSignatureSize() => CompositeKeyUtilities.GetSignatureLength(m_algorithm);

        public byte[] GenerateSignature()
        {
            byte[] dataDigest = DigestUtilities.DoFinal(m_digest);

            m_eddsaSigner.BlockUpdate(dataDigest, 0, dataDigest.Length);
            byte[] eddsaSignature = m_eddsaSigner.GenerateSignature();

            m_mldsaSigner.BlockUpdate(dataDigest, 0, dataDigest.Length);
            byte[] mldsaSignature = m_mldsaSigner.GenerateSignature();

            return Arrays.Concatenate(eddsaSignature, mldsaSignature);
        }

        public bool VerifySignature(byte[] signature)
        {
            byte[] dataDigest = DigestUtilities.DoFinal(m_digest);

            int eddsaLength = CompositeKeyUtilities.GetEdDsaSignatureLength(m_algorithm);
            if (signature == null || signature.Length != CompositeKeyUtilities.GetSignatureLength(m_algorithm))
                return false;

            m_eddsaSigner.BlockUpdate(dataDigest, 0, dataDigest.Length);
            bool eddsaValid = m_eddsaSigner.VerifySignature(Arrays.CopyOfRange(signature, 0, eddsaLength));

            m_mldsaSigner.BlockUpdate(dataDigest, 0, dataDigest.Length);
            bool mldsaValid = m_mldsaSigner.VerifySignature(
                Arrays.CopyOfRange(signature, eddsaLength, signature.Length));

            // both component signatures MUST verify (RFC 9980 sec. 5.2.3)
            return eddsaValid & mldsaValid;
        }

        public void Reset()
        {
            m_digest.Reset();
            m_eddsaSigner.Reset();
            m_mldsaSigner.Reset();
        }
    }
}
