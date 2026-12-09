using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <summary>
    /// Lightweight representation of an RFC 9980 composite OpenPGP key: the two independent component keys of an
    /// ML-DSA + EdDSA signing key or of an ML-KEM + ECDH encryption key.
    /// </summary>
    /// <remarks>
    /// <see cref="PgpPublicKey.GetKey"/> and <see cref="PgpPrivateKey.Key"/> return an instance of this class for
    /// such keys, and <see cref="PgpKeyPair"/> expects one for each half of a composite key pair. The traditional
    /// component is an <see cref="Crypto.Parameters.Ed25519PublicKeyParameters"/>,
    /// <see cref="Crypto.Parameters.Ed448PublicKeyParameters"/>, <see cref="Crypto.Parameters.X25519PublicKeyParameters"/>
    /// or <see cref="Crypto.Parameters.X448PublicKeyParameters"/> (or the private key counterpart); the post-quantum
    /// component is an <see cref="Crypto.Parameters.MLDsaPublicKeyParameters"/> or
    /// <see cref="Crypto.Parameters.MLKemPublicKeyParameters"/> (or the private key counterpart).
    /// <para>
    /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-1.4.1">
    /// RFC 9980 - Standalone and Composite Multi-Algorithm Schemes</see>
    /// </para>
    /// </remarks>
    public class PgpCompositeKeyParameters
        : AsymmetricKeyParameter
    {
        private readonly AsymmetricKeyParameter m_traditionalKey;
        private readonly AsymmetricKeyParameter m_postQuantumKey;

        /// <summary>Combine the two component keys of a composite key.</summary>
        /// <param name="isPrivate">true if both components are private keys, false if both are public keys.</param>
        /// <param name="traditionalKey">The EdDSA or ECDH component.</param>
        /// <param name="postQuantumKey">The ML-DSA or ML-KEM component.</param>
        public PgpCompositeKeyParameters(bool isPrivate, AsymmetricKeyParameter traditionalKey,
            AsymmetricKeyParameter postQuantumKey)
            : base(isPrivate)
        {
            if (traditionalKey == null)
                throw new ArgumentNullException(nameof(traditionalKey));
            if (postQuantumKey == null)
                throw new ArgumentNullException(nameof(postQuantumKey));
            if (traditionalKey.IsPrivate != isPrivate || postQuantumKey.IsPrivate != isPrivate)
                throw new ArgumentException(
                    "component keys must both be " + (isPrivate ? "private" : "public") + " keys");

            m_traditionalKey = traditionalKey;
            m_postQuantumKey = postQuantumKey;
        }

        /// <summary>Generate a fresh key pair for an RFC 9980 composite algorithm.</summary>
        /// <remarks>
        /// The two component keys are generated independently (RFC 9980 sec. 4.2.2 and 5.2.2). The resulting key
        /// pair can be passed to <see cref="PgpKeyPair(int, PublicKeyAlgorithmTag, AsymmetricCipherKeyPair, System.DateTime)"/>.
        /// </remarks>
        /// <param name="algorithm">One of <see cref="PublicKeyAlgorithmTag.MLDsa65_Ed25519"/>,
        /// <see cref="PublicKeyAlgorithmTag.MLDsa87_Ed448"/>, <see cref="PublicKeyAlgorithmTag.MLKem768_X25519"/> or
        /// <see cref="PublicKeyAlgorithmTag.MLKem1024_X448"/>.</param>
        /// <param name="random">The source of randomness.</param>
        public static AsymmetricCipherKeyPair GenerateKeyPair(PublicKeyAlgorithmTag algorithm, SecureRandom random)
        {
            random = CryptoServicesRegistrar.GetSecureRandom(random);

            AsymmetricKeyParameter traditionalPublic, traditionalPrivate;
            AsymmetricCipherKeyPair postQuantum;
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
            {
                var priv = new X25519PrivateKeyParameters(random);
                traditionalPrivate = priv;
                traditionalPublic = priv.GeneratePublicKey();
                var gen = new MLKemKeyPairGenerator();
                gen.Init(new MLKemKeyGenerationParameters(random, MLKemParameters.ml_kem_768));
                postQuantum = gen.GenerateKeyPair();
                break;
            }
            case PublicKeyAlgorithmTag.MLKem1024_X448:
            {
                var priv = new X448PrivateKeyParameters(random);
                traditionalPrivate = priv;
                traditionalPublic = priv.GeneratePublicKey();
                var gen = new MLKemKeyPairGenerator();
                gen.Init(new MLKemKeyGenerationParameters(random, MLKemParameters.ml_kem_1024));
                postQuantum = gen.GenerateKeyPair();
                break;
            }
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
            {
                var priv = new Ed25519PrivateKeyParameters(random);
                traditionalPrivate = priv;
                traditionalPublic = priv.GeneratePublicKey();
                var gen = new MLDsaKeyPairGenerator();
                gen.Init(new MLDsaKeyGenerationParameters(random, MLDsaParameters.ml_dsa_65));
                postQuantum = gen.GenerateKeyPair();
                break;
            }
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
            {
                var priv = new Ed448PrivateKeyParameters(random);
                traditionalPrivate = priv;
                traditionalPublic = priv.GeneratePublicKey();
                var gen = new MLDsaKeyPairGenerator();
                gen.Init(new MLDsaKeyGenerationParameters(random, MLDsaParameters.ml_dsa_87));
                postQuantum = gen.GenerateKeyPair();
                break;
            }
            default:
                throw new ArgumentException("not an RFC 9980 composite algorithm: " + algorithm, nameof(algorithm));
            }

            return new AsymmetricCipherKeyPair(
                new PgpCompositeKeyParameters(false, traditionalPublic, postQuantum.Public),
                new PgpCompositeKeyParameters(true, traditionalPrivate, postQuantum.Private));
        }

        /// <summary>The traditional (EdDSA or ECDH) component key.</summary>
        public AsymmetricKeyParameter TraditionalKey => m_traditionalKey;

        /// <summary>The post-quantum (ML-DSA or ML-KEM) component key.</summary>
        public AsymmetricKeyParameter PostQuantumKey => m_postQuantumKey;

        /// <inheritdoc/>
        public override bool Equals(object obj)
        {
            if (obj == this)
                return true;

            return obj is PgpCompositeKeyParameters other
                && base.Equals(other)
                && m_traditionalKey.Equals(other.m_traditionalKey)
                && m_postQuantumKey.Equals(other.m_postQuantumKey);
        }

        /// <inheritdoc/>
        public override int GetHashCode() =>
            base.GetHashCode() ^ (31 * m_traditionalKey.GetHashCode() + m_postQuantumKey.GetHashCode());
    }
}
