using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <summary>Conversions between the packet form and the lightweight form of RFC 9980 composite keys.</summary>
    internal static class PgpCompositeKeys
    {
        internal static MLKemParameters GetMLKemParameters(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
                return MLKemParameters.ml_kem_768;
            case PublicKeyAlgorithmTag.MLKem1024_X448:
                return MLKemParameters.ml_kem_1024;
            default:
                throw new PgpException("not an ML-KEM composite algorithm: " + algorithm);
            }
        }

        internal static MLDsaParameters GetMLDsaParameters(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
                return MLDsaParameters.ml_dsa_65;
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
                return MLDsaParameters.ml_dsa_87;
            default:
                throw new PgpException("not an ML-DSA composite algorithm: " + algorithm);
            }
        }

        /// <summary>Return the lightweight composite public key of a composite public key packet.</summary>
        internal static PgpCompositeKeyParameters GetPublicKey(PublicKeyAlgorithmTag algorithm, IBcpgKey bcpgKey)
        {
            if (!(bcpgKey is CompositeBcpgKey compositeKey) || compositeKey.Algorithm != algorithm)
                throw new PgpException("key material does not match algorithm " + algorithm);

            byte[] traditional = compositeKey.GetTraditionalKey();
            byte[] postQuantum = compositeKey.GetPostQuantumKey();

            AsymmetricKeyParameter traditionalKey, postQuantumKey;
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
                traditionalKey = new X25519PublicKeyParameters(traditional);
                postQuantumKey = MLKemPublicKeyParameters.FromEncoding(GetMLKemParameters(algorithm), postQuantum);
                break;
            case PublicKeyAlgorithmTag.MLKem1024_X448:
                traditionalKey = new X448PublicKeyParameters(traditional);
                postQuantumKey = MLKemPublicKeyParameters.FromEncoding(GetMLKemParameters(algorithm), postQuantum);
                break;
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
                traditionalKey = new Ed25519PublicKeyParameters(traditional);
                postQuantumKey = MLDsaPublicKeyParameters.FromEncoding(GetMLDsaParameters(algorithm), postQuantum);
                break;
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
                traditionalKey = new Ed448PublicKeyParameters(traditional);
                postQuantumKey = MLDsaPublicKeyParameters.FromEncoding(GetMLDsaParameters(algorithm), postQuantum);
                break;
            default:
                throw new PgpException("not an RFC 9980 composite algorithm: " + algorithm);
            }

            return new PgpCompositeKeyParameters(false, traditionalKey, postQuantumKey);
        }

        /// <summary>Build the composite public key packet material from a lightweight composite public key.</summary>
        internal static CompositeBcpgKey CreatePublicBcpgKey(PublicKeyAlgorithmTag algorithm,
            PgpCompositeKeyParameters key)
        {
            if (key.IsPrivate)
                throw new ArgumentException("Expected a public key", nameof(key));

            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
            {
                var ecdh = Cast<X25519PublicKeyParameters>(algorithm, key.TraditionalKey);
                var mlkem = CheckParameters(algorithm, Cast<MLKemPublicKeyParameters>(algorithm, key.PostQuantumKey));
                return new MLKemCompositePublicBcpgKey(algorithm, ecdh.GetEncoded(), mlkem.GetEncoded());
            }
            case PublicKeyAlgorithmTag.MLKem1024_X448:
            {
                var ecdh = Cast<X448PublicKeyParameters>(algorithm, key.TraditionalKey);
                var mlkem = CheckParameters(algorithm, Cast<MLKemPublicKeyParameters>(algorithm, key.PostQuantumKey));
                return new MLKemCompositePublicBcpgKey(algorithm, ecdh.GetEncoded(), mlkem.GetEncoded());
            }
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
            {
                var eddsa = Cast<Ed25519PublicKeyParameters>(algorithm, key.TraditionalKey);
                var mldsa = CheckParameters(algorithm, Cast<MLDsaPublicKeyParameters>(algorithm, key.PostQuantumKey));
                return new MLDsaCompositePublicBcpgKey(algorithm, eddsa.GetEncoded(), mldsa.GetEncoded());
            }
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
            {
                var eddsa = Cast<Ed448PublicKeyParameters>(algorithm, key.TraditionalKey);
                var mldsa = CheckParameters(algorithm, Cast<MLDsaPublicKeyParameters>(algorithm, key.PostQuantumKey));
                return new MLDsaCompositePublicBcpgKey(algorithm, eddsa.GetEncoded(), mldsa.GetEncoded());
            }
            default:
                throw new PgpException("not an RFC 9980 composite algorithm: " + algorithm);
            }
        }

        /// <summary>Build the composite secret key material from a lightweight composite private key.</summary>
        /// <remarks>The post-quantum component must carry its seed, as only the seed format is defined.</remarks>
        internal static CompositeBcpgKey CreateSecretBcpgKey(PublicKeyAlgorithmTag algorithm,
            PgpCompositeKeyParameters key)
        {
            if (!key.IsPrivate)
                throw new ArgumentException("Expected a private key", nameof(key));

            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.MLKem768_X25519:
            {
                var ecdh = Cast<X25519PrivateKeyParameters>(algorithm, key.TraditionalKey);
                var mlkem = CheckParameters(algorithm, Cast<MLKemPrivateKeyParameters>(algorithm, key.PostQuantumKey));
                return new MLKemCompositeSecretBcpgKey(algorithm, ecdh.GetEncoded(), RequireSeed(mlkem.GetSeed()));
            }
            case PublicKeyAlgorithmTag.MLKem1024_X448:
            {
                var ecdh = Cast<X448PrivateKeyParameters>(algorithm, key.TraditionalKey);
                var mlkem = CheckParameters(algorithm, Cast<MLKemPrivateKeyParameters>(algorithm, key.PostQuantumKey));
                return new MLKemCompositeSecretBcpgKey(algorithm, ecdh.GetEncoded(), RequireSeed(mlkem.GetSeed()));
            }
            case PublicKeyAlgorithmTag.MLDsa65_Ed25519:
            {
                var eddsa = Cast<Ed25519PrivateKeyParameters>(algorithm, key.TraditionalKey);
                var mldsa = CheckParameters(algorithm, Cast<MLDsaPrivateKeyParameters>(algorithm, key.PostQuantumKey));
                return new MLDsaCompositeSecretBcpgKey(algorithm, eddsa.GetEncoded(), RequireSeed(mldsa.GetSeed()));
            }
            case PublicKeyAlgorithmTag.MLDsa87_Ed448:
            {
                var eddsa = Cast<Ed448PrivateKeyParameters>(algorithm, key.TraditionalKey);
                var mldsa = CheckParameters(algorithm, Cast<MLDsaPrivateKeyParameters>(algorithm, key.PostQuantumKey));
                return new MLDsaCompositeSecretBcpgKey(algorithm, eddsa.GetEncoded(), RequireSeed(mldsa.GetSeed()));
            }
            default:
                throw new PgpException("not an RFC 9980 composite algorithm: " + algorithm);
            }
        }

        /// <summary>Read the secret key material of a composite key and return the lightweight private key.</summary>
        /// <remarks>
        /// The post-quantum key is expanded from its seed (RFC 9980 sec. 4.3.2.2 and 5.3.2.2) and both derived public
        /// components are checked against the public key packet, so mismatched secret material is rejected.
        /// </remarks>
        internal static PgpCompositeKeyParameters ReadPrivateKey(PublicKeyPacket pubPk, BcpgInputStream bcpgIn)
        {
            PublicKeyAlgorithmTag algorithm = pubPk.Algorithm;
            var publicKey = (CompositeBcpgKey)pubPk.Key;

            AsymmetricKeyParameter traditionalKey, postQuantumKey;
            byte[] traditionalPublic, postQuantumPublic;
            if (CompositeKeyUtilities.IsMLKemComposite(algorithm))
            {
                var secret = new MLKemCompositeSecretBcpgKey(algorithm, bcpgIn);
                byte[] traditional = secret.GetTraditionalKey();

                if (algorithm == PublicKeyAlgorithmTag.MLKem768_X25519)
                {
                    var x25519 = new X25519PrivateKeyParameters(traditional);
                    traditionalKey = x25519;
                    traditionalPublic = x25519.GeneratePublicKey().GetEncoded();
                }
                else
                {
                    var x448 = new X448PrivateKeyParameters(traditional);
                    traditionalKey = x448;
                    traditionalPublic = x448.GeneratePublicKey().GetEncoded();
                }

                var mlkem = MLKemPrivateKeyParameters.FromSeed(GetMLKemParameters(algorithm), secret.GetPostQuantumKey(),
                    MLKemPrivateKeyParameters.Format.SeedAndEncoding);
                postQuantumKey = mlkem;
                postQuantumPublic = mlkem.GetPublicKeyEncoded();
            }
            else if (CompositeKeyUtilities.IsMLDsaComposite(algorithm))
            {
                var secret = new MLDsaCompositeSecretBcpgKey(algorithm, bcpgIn);
                byte[] traditional = secret.GetTraditionalKey();

                if (algorithm == PublicKeyAlgorithmTag.MLDsa65_Ed25519)
                {
                    var ed25519 = new Ed25519PrivateKeyParameters(traditional);
                    traditionalKey = ed25519;
                    traditionalPublic = ed25519.GeneratePublicKey().GetEncoded();
                }
                else
                {
                    var ed448 = new Ed448PrivateKeyParameters(traditional);
                    traditionalKey = ed448;
                    traditionalPublic = ed448.GeneratePublicKey().GetEncoded();
                }

                var mldsa = MLDsaPrivateKeyParameters.FromSeed(GetMLDsaParameters(algorithm), secret.GetPostQuantumKey(),
                    MLDsaPrivateKeyParameters.Format.SeedAndEncoding);
                postQuantumKey = mldsa;
                postQuantumPublic = mldsa.GetPublicKeyEncoded();
            }
            else
            {
                throw new PgpException("not an RFC 9980 composite algorithm: " + algorithm);
            }

            if (!Arrays.FixedTimeEquals(traditionalPublic, publicKey.GetTraditionalKey()) ||
                !Arrays.FixedTimeEquals(postQuantumPublic, publicKey.GetPostQuantumKey()))
            {
                throw new PgpException("composite secret key does not match its public key");
            }

            return new PgpCompositeKeyParameters(true, traditionalKey, postQuantumKey);
        }

        private static T Cast<T>(PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter key)
            where T : AsymmetricKeyParameter
        {
            if (key is T typed)
                return typed;

            throw new PgpException(
                $"unexpected component key {key?.GetType().Name ?? "null"} for algorithm {algorithm}, expected {typeof(T).Name}");
        }

        private static MLKemPublicKeyParameters CheckParameters(PublicKeyAlgorithmTag algorithm,
            MLKemPublicKeyParameters key)
        {
            CheckParameters(algorithm, key.Parameters == GetMLKemParameters(algorithm));
            return key;
        }

        private static MLKemPrivateKeyParameters CheckParameters(PublicKeyAlgorithmTag algorithm,
            MLKemPrivateKeyParameters key)
        {
            CheckParameters(algorithm, key.Parameters == GetMLKemParameters(algorithm));
            return key;
        }

        private static MLDsaPublicKeyParameters CheckParameters(PublicKeyAlgorithmTag algorithm,
            MLDsaPublicKeyParameters key)
        {
            CheckParameters(algorithm, key.Parameters == GetMLDsaParameters(algorithm));
            return key;
        }

        private static MLDsaPrivateKeyParameters CheckParameters(PublicKeyAlgorithmTag algorithm,
            MLDsaPrivateKeyParameters key)
        {
            CheckParameters(algorithm, key.Parameters == GetMLDsaParameters(algorithm));
            return key;
        }

        private static void CheckParameters(PublicKeyAlgorithmTag algorithm, bool matches)
        {
            if (!matches)
                throw new PgpException("post-quantum component key has the wrong parameter set for " + algorithm);
        }

        private static byte[] RequireSeed(byte[] seed) =>
            seed ?? throw new PgpException(
                "the post-quantum component key has no seed; OpenPGP stores ML-KEM and ML-DSA secret keys in seed format");
    }
}
