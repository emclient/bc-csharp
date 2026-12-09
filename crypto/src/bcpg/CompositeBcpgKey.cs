using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    /// <summary>
    /// Key material of an RFC 9980 composite algorithm: a fixed-length traditional (ECDH or EdDSA) component
    /// followed by a fixed-length post-quantum (ML-KEM or ML-DSA) component.
    /// </summary>
    public abstract class CompositeBcpgKey
        : OctetArrayBcpgKey
    {
        private readonly PublicKeyAlgorithmTag m_algorithm;
        private readonly int m_traditionalLength;

        internal CompositeBcpgKey(PublicKeyAlgorithmTag algorithm, int traditionalLength, int length,
            BcpgInputStream bcpgIn)
            : base(length, bcpgIn)
        {
            m_algorithm = algorithm;
            m_traditionalLength = traditionalLength;
        }

        internal CompositeBcpgKey(PublicKeyAlgorithmTag algorithm, int traditionalLength, int postQuantumLength,
            byte[] traditionalKey, byte[] postQuantumKey)
            : base(traditionalLength + postQuantumLength,
                Concatenate(traditionalLength, postQuantumLength, traditionalKey, postQuantumKey))
        {
            m_algorithm = algorithm;
            m_traditionalLength = traditionalLength;
        }

        /// <summary>The public key algorithm this key belongs to.</summary>
        public PublicKeyAlgorithmTag Algorithm => m_algorithm;

        /// <summary>Return the traditional (ECDH or EdDSA) component in its RFC 7748 / RFC 8032 encoding.</summary>
        public byte[] GetTraditionalKey() => Arrays.CopyOfRange(Key, 0, m_traditionalLength);

        /// <summary>Return the post-quantum (ML-KEM or ML-DSA) component in its FIPS 203 / FIPS 204 encoding.</summary>
        public byte[] GetPostQuantumKey() => Arrays.CopyOfRange(Key, m_traditionalLength, Key.Length);

        private static byte[] Concatenate(int traditionalLength, int postQuantumLength, byte[] traditionalKey,
            byte[] postQuantumKey)
        {
            if (traditionalKey == null)
                throw new ArgumentNullException(nameof(traditionalKey));
            if (postQuantumKey == null)
                throw new ArgumentNullException(nameof(postQuantumKey));
            if (traditionalKey.Length != traditionalLength)
                throw new ArgumentException(
                    $"unexpected traditional key length: expected {traditionalLength} bytes, got {traditionalKey.Length}",
                    nameof(traditionalKey));
            if (postQuantumKey.Length != postQuantumLength)
                throw new ArgumentException(
                    $"unexpected post-quantum key length: expected {postQuantumLength} bytes, got {postQuantumKey.Length}",
                    nameof(postQuantumKey));

            return Arrays.Concatenate(traditionalKey, postQuantumKey);
        }
    }

    /// <summary>
    /// Public key of the ML-KEM + ECDH composite encryption algorithms <see cref="PublicKeyAlgorithmTag.MLKem768_X25519"/>
    /// and <see cref="PublicKeyAlgorithmTag.MLKem1024_X448"/>: the ECDH public key followed by the ML-KEM encapsulation key.
    /// </summary>
    /// <remarks>
    /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4.3.2.1">RFC 9980 - Public Key Packets (ML-KEM + ECDH)</see>
    /// </remarks>
    public sealed class MLKemCompositePublicBcpgKey
        : CompositeBcpgKey
    {
        /// <summary>Read the public key of the given composite algorithm from the packet stream.</summary>
        public MLKemCompositePublicBcpgKey(PublicKeyAlgorithmTag algorithm, BcpgInputStream bcpgIn)
            : base(CheckAlgorithm(algorithm), CompositeKeyUtilities.GetTraditionalPublicKeyLength(algorithm),
                CompositeKeyUtilities.GetPublicKeyLength(algorithm), bcpgIn)
        {
        }

        /// <summary>Construct the public key of the given composite algorithm from its two components.</summary>
        /// <param name="algorithm">The composite algorithm.</param>
        /// <param name="ecdhPublicKey">The X25519 (32 octets) or X448 (56 octets) public key.</param>
        /// <param name="mlkemPublicKey">The ML-KEM-768 (1184 octets) or ML-KEM-1024 (1568 octets) encapsulation key.</param>
        public MLKemCompositePublicBcpgKey(PublicKeyAlgorithmTag algorithm, byte[] ecdhPublicKey, byte[] mlkemPublicKey)
            : base(CheckAlgorithm(algorithm), CompositeKeyUtilities.GetTraditionalPublicKeyLength(algorithm),
                CompositeKeyUtilities.GetPostQuantumPublicKeyLength(algorithm), ecdhPublicKey, mlkemPublicKey)
        {
        }

        private static PublicKeyAlgorithmTag CheckAlgorithm(PublicKeyAlgorithmTag algorithm) =>
            CompositeKeyUtilities.IsMLKemComposite(algorithm)
                ? algorithm
                : throw new ArgumentException("not an ML-KEM composite algorithm: " + algorithm, nameof(algorithm));
    }

    /// <summary>
    /// Secret key of the ML-KEM + ECDH composite encryption algorithms: the ECDH secret key followed by the 64-octet
    /// ML-KEM seed <c>d || z</c>.
    /// </summary>
    /// <remarks>
    /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4.3.2.2">RFC 9980 - Secret Key Packets (ML-KEM + ECDH)</see>
    /// </remarks>
    public sealed class MLKemCompositeSecretBcpgKey
        : CompositeBcpgKey
    {
        /// <summary>Read the secret key of the given composite algorithm from the decrypted key material.</summary>
        public MLKemCompositeSecretBcpgKey(PublicKeyAlgorithmTag algorithm, BcpgInputStream bcpgIn)
            : base(CheckAlgorithm(algorithm), CompositeKeyUtilities.GetTraditionalSecretKeyLength(algorithm),
                CompositeKeyUtilities.GetSecretKeyLength(algorithm), bcpgIn)
        {
        }

        /// <summary>Construct the secret key of the given composite algorithm from its two components.</summary>
        /// <param name="algorithm">The composite algorithm.</param>
        /// <param name="ecdhSecretKey">The X25519 (32 octets) or X448 (56 octets) secret key.</param>
        /// <param name="mlkemSeed">The 64-octet ML-KEM seed <c>d || z</c>.</param>
        public MLKemCompositeSecretBcpgKey(PublicKeyAlgorithmTag algorithm, byte[] ecdhSecretKey, byte[] mlkemSeed)
            : base(CheckAlgorithm(algorithm), CompositeKeyUtilities.GetTraditionalSecretKeyLength(algorithm),
                CompositeKeyUtilities.MLKemSeedLength, ecdhSecretKey, mlkemSeed)
        {
        }

        private static PublicKeyAlgorithmTag CheckAlgorithm(PublicKeyAlgorithmTag algorithm) =>
            CompositeKeyUtilities.IsMLKemComposite(algorithm)
                ? algorithm
                : throw new ArgumentException("not an ML-KEM composite algorithm: " + algorithm, nameof(algorithm));
    }

    /// <summary>
    /// Public key of the ML-DSA + EdDSA composite signature algorithms <see cref="PublicKeyAlgorithmTag.MLDsa65_Ed25519"/>
    /// and <see cref="PublicKeyAlgorithmTag.MLDsa87_Ed448"/>: the EdDSA public key followed by the ML-DSA public key.
    /// </summary>
    /// <remarks>
    /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5.3.2.1">RFC 9980 - Public Key Packets (ML-DSA + EdDSA)</see>
    /// </remarks>
    public sealed class MLDsaCompositePublicBcpgKey
        : CompositeBcpgKey
    {
        /// <summary>Read the public key of the given composite algorithm from the packet stream.</summary>
        public MLDsaCompositePublicBcpgKey(PublicKeyAlgorithmTag algorithm, BcpgInputStream bcpgIn)
            : base(CheckAlgorithm(algorithm), CompositeKeyUtilities.GetTraditionalPublicKeyLength(algorithm),
                CompositeKeyUtilities.GetPublicKeyLength(algorithm), bcpgIn)
        {
        }

        /// <summary>Construct the public key of the given composite algorithm from its two components.</summary>
        /// <param name="algorithm">The composite algorithm.</param>
        /// <param name="eddsaPublicKey">The Ed25519 (32 octets) or Ed448 (57 octets) public key.</param>
        /// <param name="mldsaPublicKey">The ML-DSA-65 (1952 octets) or ML-DSA-87 (2592 octets) public key.</param>
        public MLDsaCompositePublicBcpgKey(PublicKeyAlgorithmTag algorithm, byte[] eddsaPublicKey, byte[] mldsaPublicKey)
            : base(CheckAlgorithm(algorithm), CompositeKeyUtilities.GetTraditionalPublicKeyLength(algorithm),
                CompositeKeyUtilities.GetPostQuantumPublicKeyLength(algorithm), eddsaPublicKey, mldsaPublicKey)
        {
        }

        private static PublicKeyAlgorithmTag CheckAlgorithm(PublicKeyAlgorithmTag algorithm) =>
            CompositeKeyUtilities.IsMLDsaComposite(algorithm)
                ? algorithm
                : throw new ArgumentException("not an ML-DSA composite algorithm: " + algorithm, nameof(algorithm));
    }

    /// <summary>
    /// Secret key of the ML-DSA + EdDSA composite signature algorithms: the EdDSA secret key followed by the 32-octet
    /// ML-DSA seed <c>xi</c>.
    /// </summary>
    /// <remarks>
    /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5.3.2.2">RFC 9980 - Secret Key Packets (ML-DSA + EdDSA)</see>
    /// </remarks>
    public sealed class MLDsaCompositeSecretBcpgKey
        : CompositeBcpgKey
    {
        /// <summary>Read the secret key of the given composite algorithm from the decrypted key material.</summary>
        public MLDsaCompositeSecretBcpgKey(PublicKeyAlgorithmTag algorithm, BcpgInputStream bcpgIn)
            : base(CheckAlgorithm(algorithm), CompositeKeyUtilities.GetTraditionalSecretKeyLength(algorithm),
                CompositeKeyUtilities.GetSecretKeyLength(algorithm), bcpgIn)
        {
        }

        /// <summary>Construct the secret key of the given composite algorithm from its two components.</summary>
        /// <param name="algorithm">The composite algorithm.</param>
        /// <param name="eddsaSecretKey">The Ed25519 (32 octets) or Ed448 (57 octets) secret key.</param>
        /// <param name="mldsaSeed">The 32-octet ML-DSA seed <c>xi</c>.</param>
        public MLDsaCompositeSecretBcpgKey(PublicKeyAlgorithmTag algorithm, byte[] eddsaSecretKey, byte[] mldsaSeed)
            : base(CheckAlgorithm(algorithm), CompositeKeyUtilities.GetTraditionalSecretKeyLength(algorithm),
                CompositeKeyUtilities.MLDsaSeedLength, eddsaSecretKey, mldsaSeed)
        {
        }

        private static PublicKeyAlgorithmTag CheckAlgorithm(PublicKeyAlgorithmTag algorithm) =>
            CompositeKeyUtilities.IsMLDsaComposite(algorithm)
                ? algorithm
                : throw new ArgumentException("not an ML-DSA composite algorithm: " + algorithm, nameof(algorithm));
    }
}
