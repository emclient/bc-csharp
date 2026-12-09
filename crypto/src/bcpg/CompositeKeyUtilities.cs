using System;

namespace Org.BouncyCastle.Bcpg
{
    /// <summary>
    /// Fixed artifact lengths of the composite post-quantum/traditional algorithms of RFC 9980.
    /// </summary>
    /// <remarks>
    /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html">RFC 9980 - Post-Quantum Cryptography in OpenPGP</see>
    /// </remarks>
    public static class CompositeKeyUtilities
    {
        /// <summary>Length of the ML-KEM secret key in seed format (<c>d || z</c>).</summary>
        public const int MLKemSeedLength = 64;

        /// <summary>Length of the ML-DSA secret key in seed format (<c>xi</c>).</summary>
        public const int MLDsaSeedLength = 32;

        /// <summary>Length of the ML-KEM shared secret (key share).</summary>
        public const int MLKemKeyShareLength = 32;

        /// <summary>Whether the algorithm is one of the ML-KEM + ECDH composite encryption algorithms.</summary>
        public static bool IsMLKemComposite(PublicKeyAlgorithmTag algorithm) =>
            algorithm == PublicKeyAlgorithmTag.MLKem768_X25519 || algorithm == PublicKeyAlgorithmTag.MLKem1024_X448;

        /// <summary>Whether the algorithm is one of the ML-DSA + EdDSA composite signature algorithms.</summary>
        public static bool IsMLDsaComposite(PublicKeyAlgorithmTag algorithm) =>
            algorithm == PublicKeyAlgorithmTag.MLDsa65_Ed25519 || algorithm == PublicKeyAlgorithmTag.MLDsa87_Ed448;

        /// <summary>Whether the algorithm is one of the composite algorithms of RFC 9980.</summary>
        public static bool IsComposite(PublicKeyAlgorithmTag algorithm) =>
            IsMLKemComposite(algorithm) || IsMLDsaComposite(algorithm);

        /// <summary>Length of the traditional (ECDH or EdDSA) public key component (RFC 9980 Tables 3 and 6).</summary>
        public static int GetTraditionalPublicKeyLength(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
                return X25519PublicBcpgKey.Length;
            case PublicKeyAlgorithmTag.MLKem1024_X448:
                return X448PublicBcpgKey.Length;
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
                return Ed25519PublicBcpgKey.Length;
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
                return Ed448PublicBcpgKey.Length;
            default:
                throw NotComposite(algorithm);
            }
        }

        /// <summary>Length of the traditional (ECDH or EdDSA) secret key component (RFC 9980 Tables 3 and 6).</summary>
        public static int GetTraditionalSecretKeyLength(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
                return X25519SecretBcpgKey.Length;
            case PublicKeyAlgorithmTag.MLKem1024_X448:
                return X448SecretBcpgKey.Length;
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
                return Ed25519SecretBcpgKey.Length;
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
                return Ed448SecretBcpgKey.Length;
            default:
                throw NotComposite(algorithm);
            }
        }

        /// <summary>Length of the post-quantum (ML-KEM or ML-DSA) public key component (RFC 9980 Tables 4 and 7).</summary>
        public static int GetPostQuantumPublicKeyLength(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
                return 1184;
            case PublicKeyAlgorithmTag.MLKem1024_X448:
                return 1568;
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
                return 1952;
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
                return 2592;
            default:
                throw NotComposite(algorithm);
            }
        }

        /// <summary>Length of the post-quantum secret key component in seed format (RFC 9980 Tables 4 and 7).</summary>
        public static int GetPostQuantumSecretKeyLength(PublicKeyAlgorithmTag algorithm)
        {
            if (IsMLKemComposite(algorithm))
                return MLKemSeedLength;
            if (IsMLDsaComposite(algorithm))
                return MLDsaSeedLength;

            throw NotComposite(algorithm);
        }

        /// <summary>Length of the algorithm-specific public key material.</summary>
        public static int GetPublicKeyLength(PublicKeyAlgorithmTag algorithm) =>
            GetTraditionalPublicKeyLength(algorithm) + GetPostQuantumPublicKeyLength(algorithm);

        /// <summary>Length of the algorithm-specific secret key material.</summary>
        public static int GetSecretKeyLength(PublicKeyAlgorithmTag algorithm) =>
            GetTraditionalSecretKeyLength(algorithm) + GetPostQuantumSecretKeyLength(algorithm);

        /// <summary>Length of the ML-KEM ciphertext carried in a PKESK packet (RFC 9980 Table 4).</summary>
        public static int GetMLKemCipherTextLength(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
                return 1088;
            case PublicKeyAlgorithmTag.MLKem1024_X448:
                return 1568;
            default:
                throw NotComposite(algorithm);
            }
        }

        /// <summary>Length of the EdDSA signature component (RFC 9980 Table 6).</summary>
        public static int GetEdDsaSignatureLength(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
                return 64;
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
                return 114;
            default:
                throw NotComposite(algorithm);
            }
        }

        /// <summary>Length of the ML-DSA signature component (RFC 9980 Table 7).</summary>
        public static int GetMLDsaSignatureLength(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
                return 3309;
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
                return 4627;
            default:
                throw NotComposite(algorithm);
            }
        }

        /// <summary>Length of the composite ML-DSA + EdDSA signature.</summary>
        public static int GetSignatureLength(PublicKeyAlgorithmTag algorithm) =>
            GetEdDsaSignatureLength(algorithm) + GetMLDsaSignatureLength(algorithm);

        /// <summary>
        /// Whether a key of the given algorithm may be held in a key packet of the given version (RFC 9980 sec. 3.5).
        /// </summary>
        /// <remarks>
        /// All composite algorithms require v6 keys, except ML-KEM-768+X25519 which is also allowed in v4 subkeys.
        /// </remarks>
        public static bool IsAllowedKeyVersion(PublicKeyAlgorithmTag algorithm, int keyVersion)
        {
            if (keyVersion == PublicKeyPacket.Version6)
                return true;

            return keyVersion == PublicKeyPacket.Version4 && algorithm == PublicKeyAlgorithmTag.MLKem768_X25519;
        }

        private static ArgumentException NotComposite(PublicKeyAlgorithmTag algorithm) =>
            new ArgumentException("not an RFC 9980 composite algorithm: " + algorithm, nameof(algorithm));
    }
}
