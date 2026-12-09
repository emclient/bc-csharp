using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <summary>
    /// Session key encryption with the RFC 9980 composite ML-KEM + ECDH algorithms.
    /// </summary>
    /// <remarks>
    /// The ECDH and ML-KEM shared secrets are combined with SHA3-256 into a key encryption key, which wraps the
    /// session key with AES-256 key wrap (RFC 3394). Only the version 3 PKESK form is produced, which carries the
    /// symmetric algorithm in clear text and is used with version 1 SEIPD packets.
    /// <para>
    /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4.2">
    /// RFC 9980 - Composite KEM Schemes with ML-KEM</see>
    /// </para>
    /// </remarks>
    internal static class MLKemCompositeKem
    {
        // "OpenPGPCompositeKDFv1"
        private static readonly byte[] DomainSeparator = Strings.ToByteArray("OpenPGPCompositeKDFv1");

        /// <summary>Encrypt the session key and return the algorithm-specific fields of a v3 PKESK.</summary>
        internal static byte[] Encrypt(PublicKeyAlgorithmTag algorithm, PgpCompositeKeyParameters publicKey,
            SymmetricKeyAlgorithmTag symAlgorithm, byte[] sessionKey, SecureRandom random)
        {
            CheckSymmetricAlgorithm(symAlgorithm, sessionKey.Length);

            byte[] ecdhPublicKey, ecdhCipherText, ecdhKeyShare;
            EcdhEncapsulate(algorithm, publicKey.TraditionalKey, random, out ecdhPublicKey, out ecdhCipherText,
                out ecdhKeyShare);

            var mlkemEncapsulator = new MLKemEncapsulator(PgpCompositeKeys.GetMLKemParameters(algorithm));
            mlkemEncapsulator.Init(new ParametersWithRandom(publicKey.PostQuantumKey, random));
            byte[] mlkemCipherText = new byte[mlkemEncapsulator.EncapsulationLength];
            byte[] mlkemKeyShare = new byte[mlkemEncapsulator.SecretLength];
            mlkemEncapsulator.Encapsulate(mlkemCipherText, 0, mlkemCipherText.Length, mlkemKeyShare, 0,
                mlkemKeyShare.Length);

            byte[] kek = DeriveKek(algorithm, mlkemKeyShare, ecdhKeyShare, ecdhCipherText, ecdhPublicKey);
            try
            {
                IWrapper wrapper = PgpUtilities.CreateWrapper(SymmetricKeyAlgorithmTag.Aes256);
                wrapper.Init(true, new KeyParameter(kek));
                byte[] c = wrapper.Wrap(sessionKey, 0, sessionKey.Length);

                // ecdhCipherText || mlkemCipherText || len(C, symAlgId) || symAlgId || C
                byte[] result = new byte[ecdhCipherText.Length + mlkemCipherText.Length + 2 + c.Length];
                int pos = 0;
                Array.Copy(ecdhCipherText, 0, result, pos, ecdhCipherText.Length);
                pos += ecdhCipherText.Length;
                Array.Copy(mlkemCipherText, 0, result, pos, mlkemCipherText.Length);
                pos += mlkemCipherText.Length;
                result[pos++] = (byte)(1 + c.Length);
                result[pos++] = (byte)symAlgorithm;
                Array.Copy(c, 0, result, pos, c.Length);
                return result;
            }
            finally
            {
                Array.Clear(kek, 0, kek.Length);
                Array.Clear(mlkemKeyShare, 0, mlkemKeyShare.Length);
                Array.Clear(ecdhKeyShare, 0, ecdhKeyShare.Length);
            }
        }

        /// <summary>
        /// Decrypt the algorithm-specific fields of a v3 PKESK and return the symmetric algorithm and the session key.
        /// </summary>
        internal static byte[] Decrypt(PublicKeyAlgorithmTag algorithm, PgpCompositeKeyParameters privateKey,
            byte[] encryptedKey, out SymmetricKeyAlgorithmTag symAlgorithm)
        {
            int ecdhLength = CompositeKeyUtilities.GetTraditionalPublicKeyLength(algorithm);
            int mlkemLength = CompositeKeyUtilities.GetMLKemCipherTextLength(algorithm);
            int headerLength = ecdhLength + mlkemLength;

            if (encryptedKey.Length < headerLength + 2)
                throw new PgpException("PKESK too short for " + algorithm);

            int wrappedLength = encryptedKey[headerLength];
            if (wrappedLength < 1 || headerLength + 1 + wrappedLength != encryptedKey.Length)
                throw new PgpException("malformed " + algorithm + " PKESK: inconsistent length field");

            byte[] ecdhCipherText = Arrays.CopyOfRange(encryptedKey, 0, ecdhLength);
            byte[] mlkemCipherText = Arrays.CopyOfRange(encryptedKey, ecdhLength, headerLength);
            symAlgorithm = (SymmetricKeyAlgorithmTag)encryptedKey[headerLength + 1];
            byte[] c = Arrays.CopyOfRange(encryptedKey, headerLength + 2, encryptedKey.Length);

            byte[] ecdhPublicKey, ecdhKeyShare;
            EcdhDecapsulate(algorithm, privateKey.TraditionalKey, ecdhCipherText, out ecdhPublicKey, out ecdhKeyShare);

            var mlkemDecapsulator = new MLKemDecapsulator(PgpCompositeKeys.GetMLKemParameters(algorithm));
            mlkemDecapsulator.Init(privateKey.PostQuantumKey);
            byte[] mlkemKeyShare = new byte[mlkemDecapsulator.SecretLength];
            mlkemDecapsulator.Decapsulate(mlkemCipherText, 0, mlkemCipherText.Length, mlkemKeyShare, 0,
                mlkemKeyShare.Length);

            byte[] kek = DeriveKek(algorithm, mlkemKeyShare, ecdhKeyShare, ecdhCipherText, ecdhPublicKey);
            try
            {
                IWrapper wrapper = PgpUtilities.CreateWrapper(SymmetricKeyAlgorithmTag.Aes256);
                wrapper.Init(false, new KeyParameter(kek));

                byte[] sessionKey;
                try
                {
                    sessionKey = wrapper.Unwrap(c, 0, c.Length);
                }
                catch (InvalidCipherTextException e)
                {
                    throw new PgpException("session key unwrap failed: wrong key or corrupted PKESK", e);
                }

                CheckSymmetricAlgorithm(symAlgorithm, sessionKey.Length);
                return sessionKey;
            }
            finally
            {
                Array.Clear(kek, 0, kek.Length);
                Array.Clear(mlkemKeyShare, 0, mlkemKeyShare.Length);
                Array.Clear(ecdhKeyShare, 0, ecdhKeyShare.Length);
            }
        }

        /// <summary>
        /// KEK = SHA3-256(mlkemKeyShare || ecdhKeyShare || ecdhCipherText || ecdhPublicKey || algId || domSep ||
        /// len(domSep)).
        /// </summary>
        internal static byte[] DeriveKek(PublicKeyAlgorithmTag algorithm, byte[] mlkemKeyShare, byte[] ecdhKeyShare,
            byte[] ecdhCipherText, byte[] ecdhPublicKey)
        {
            var digest = new Sha3Digest(256);
            digest.BlockUpdate(mlkemKeyShare, 0, mlkemKeyShare.Length);
            digest.BlockUpdate(ecdhKeyShare, 0, ecdhKeyShare.Length);
            digest.BlockUpdate(ecdhCipherText, 0, ecdhCipherText.Length);
            digest.BlockUpdate(ecdhPublicKey, 0, ecdhPublicKey.Length);
            digest.Update((byte)algorithm);
            digest.BlockUpdate(DomainSeparator, 0, DomainSeparator.Length);
            digest.Update((byte)DomainSeparator.Length);
            return DigestUtilities.DoFinal(digest);
        }

        /// <summary>
        /// RFC 9980 sec. 4.3.1: a v3 PKESK must name AES-128, AES-192 or AES-256, and the unwrapped key must have
        /// the matching length.
        /// </summary>
        private static void CheckSymmetricAlgorithm(SymmetricKeyAlgorithmTag symAlgorithm, int keyLength)
        {
            int expectedLength;
            switch (symAlgorithm)
            {
            case SymmetricKeyAlgorithmTag.Aes128:
                expectedLength = 16;
                break;
            case SymmetricKeyAlgorithmTag.Aes192:
                expectedLength = 24;
                break;
            case SymmetricKeyAlgorithmTag.Aes256:
                expectedLength = 32;
                break;
            default:
                throw new PgpException(
                    $"ML-KEM composite session keys must use AES-128, AES-192 or AES-256, not {symAlgorithm}");
            }

            if (keyLength != expectedLength)
                throw new PgpException($"session key length {keyLength} does not match {symAlgorithm}");
        }

        private static void EcdhEncapsulate(PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter recipientKey,
            SecureRandom random, out byte[] ecdhPublicKey, out byte[] ecdhCipherText, out byte[] ecdhKeyShare)
        {
            IRawAgreement agreement;
            AsymmetricKeyParameter peerPublicKey;
            if (algorithm == PublicKeyAlgorithmTag.MLKem768_X25519)
            {
                var recipient = (X25519PublicKeyParameters)recipientKey;
                var ephemeral = new X25519PrivateKeyParameters(random);
                ecdhPublicKey = recipient.GetEncoded();
                ecdhCipherText = ephemeral.GeneratePublicKey().GetEncoded();
                peerPublicKey = recipient;
                agreement = new X25519Agreement();
                agreement.Init(ephemeral);
            }
            else
            {
                var recipient = (X448PublicKeyParameters)recipientKey;
                var ephemeral = new X448PrivateKeyParameters(random);
                ecdhPublicKey = recipient.GetEncoded();
                ecdhCipherText = ephemeral.GeneratePublicKey().GetEncoded();
                peerPublicKey = recipient;
                agreement = new X448Agreement();
                agreement.Init(ephemeral);
            }

            ecdhKeyShare = new byte[agreement.AgreementSize];
            agreement.CalculateAgreement(peerPublicKey, ecdhKeyShare, 0);
        }

        private static void EcdhDecapsulate(PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter recipientKey,
            byte[] ecdhCipherText, out byte[] ecdhPublicKey, out byte[] ecdhKeyShare)
        {
            IRawAgreement agreement;
            AsymmetricKeyParameter peerPublicKey;
            if (algorithm == PublicKeyAlgorithmTag.MLKem768_X25519)
            {
                var recipient = (X25519PrivateKeyParameters)recipientKey;
                ecdhPublicKey = recipient.GeneratePublicKey().GetEncoded();
                peerPublicKey = new X25519PublicKeyParameters(ecdhCipherText);
                agreement = new X25519Agreement();
                agreement.Init(recipient);
            }
            else
            {
                var recipient = (X448PrivateKeyParameters)recipientKey;
                ecdhPublicKey = recipient.GeneratePublicKey().GetEncoded();
                peerPublicKey = new X448PublicKeyParameters(ecdhCipherText);
                agreement = new X448Agreement();
                agreement.Init(recipient);
            }

            ecdhKeyShare = new byte[agreement.AgreementSize];
            agreement.CalculateAgreement(peerPublicKey, ecdhKeyShare, 0);
        }
    }
}
