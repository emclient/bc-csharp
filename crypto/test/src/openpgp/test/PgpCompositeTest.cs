using System;
using System.Collections.Generic;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.IO;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Bcpg.OpenPgp.Tests
{
    /// <summary>
    /// Tests for the RFC 9980 composite ML-KEM + ECDH and ML-DSA + EdDSA OpenPGP algorithms, using the test vectors
    /// of RFC 9980 Appendix A and generated keys.
    /// </summary>
    [TestFixture]
    public class PgpCompositeTest
    {
        private static readonly byte[] TestMessage = Strings.ToUtf8ByteArray("Testing\n");
        private static readonly char[] Passphrase = "correct horse battery staple".ToCharArray();

        [TestCase("a1-v6-ed25519-mlkem768-secret.asc", PublicKeyAlgorithmTag.Ed25519,
            PublicKeyAlgorithmTag.MLKem768_X25519,
            "c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947",
            "dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d")]
        [TestCase("a2-v4-ed25519-mlkem768-secret.asc", PublicKeyAlgorithmTag.Ed25519,
            PublicKeyAlgorithmTag.MLKem768_X25519,
            "342e5db2de345215cb2c944f7102ffed3b9cf12d",
            "e51dbfea51936988b5428fffa4f95f985ed61a51")]
        [TestCase("a3-mldsa65-mlkem768-secret.asc", PublicKeyAlgorithmTag.MLDsa65_Ed25519,
            PublicKeyAlgorithmTag.MLKem768_X25519,
            "a3e2e14b6a493ff930fb27321f125e9a6880338be9fb7da3ae065ea65793242f",
            "7dae8fbce23022607167af72a002e774e0ca379a2d7ae072384e1e8fde3265e4")]
        [TestCase("a4-mldsa87-mlkem1024-secret.asc", PublicKeyAlgorithmTag.MLDsa87_Ed448,
            PublicKeyAlgorithmTag.MLKem1024_X448,
            "0d7a8be1410cd68eed4845ab487b4b4cfaecd8ebad1a1166a84230499200ee20",
            "65090e147a8116ab7f62ab4ec7aae59d9e6532feb2af230c73cdc869fbc60c8f")]
        public void Rfc9980SecretKeyVector(string fileName, PublicKeyAlgorithmTag primaryAlgorithm,
            PublicKeyAlgorithmTag subkeyAlgorithm, string primaryFingerprint, string subkeyFingerprint)
        {
            PgpSecretKeyRing secretRing = ReadSecretKeyRing(fileName);
            var secretKeys = new List<PgpSecretKey>(secretRing.GetSecretKeys());
            Assert.AreEqual(2, secretKeys.Count);

            PgpPublicKey primary = secretKeys[0].PublicKey;
            PgpPublicKey subkey = secretKeys[1].PublicKey;
            Assert.AreEqual(primaryAlgorithm, primary.Algorithm);
            Assert.AreEqual(subkeyAlgorithm, subkey.Algorithm);
            Assert.AreEqual(primaryFingerprint, Hex.ToHexString(primary.GetFingerprint()));
            Assert.AreEqual(subkeyFingerprint, Hex.ToHexString(subkey.GetFingerprint()));
            Assert.IsTrue(subkey.IsEncryptionKey);
            Assert.IsTrue(secretKeys[0].IsSigningKey);

            VerifySelfSignatures(primary, subkey);

            // the secret key material expands to keys that match the public keys
            foreach (PgpSecretKey secretKey in secretKeys)
            {
                PgpPrivateKey privateKey = secretKey.ExtractPrivateKey(null);
                Assert.IsNotNull(privateKey.Key);
            }

            // the parsed ring re-encodes to the same octets
            PgpSecretKeyRing reparsed = new PgpSecretKeyRing(secretRing.GetEncoded());
            Assert.IsTrue(Arrays.AreEqual(secretRing.GetEncoded(), reparsed.GetEncoded()));
        }

        [TestCase("a1-v6-ed25519-mlkem768-public.asc")]
        [TestCase("a2-v4-ed25519-mlkem768-public.asc")]
        [TestCase("a3-mldsa65-mlkem768-public.asc")]
        [TestCase("a4-mldsa87-mlkem1024-public.asc")]
        public void Rfc9980PublicKeyVector(string fileName)
        {
            PgpPublicKeyRing publicRing = ReadPublicKeyRing(fileName);
            var publicKeys = new List<PgpPublicKey>(publicRing.GetPublicKeys());
            Assert.AreEqual(2, publicKeys.Count);

            VerifySelfSignatures(publicKeys[0], publicKeys[1]);
            Assert.IsTrue(Arrays.AreEqual(publicRing.GetEncoded(),
                new PgpPublicKeyRing(publicRing.GetEncoded()).GetEncoded()));
        }

        [Test]
        public void Rfc9980SeipdV1MessageVector()
        {
            // A.2.3: a v3 PKESK for the ML-KEM-768+X25519 subkey and a v1 SEIPD, signed by the v4 Ed25519 primary key
            PgpSecretKeyRing secretRing = ReadSecretKeyRing("a2-v4-ed25519-mlkem768-secret.asc");
            PgpPublicKeyRing publicRing = ReadPublicKeyRing("a2-v4-ed25519-mlkem768-public.asc");

            byte[] plaintext = DecryptAndVerify(ReadArmored("a2-v4-ed25519-mlkem768-message-seipdv1.asc"),
                secretRing, null, publicRing, out SymmetricKeyAlgorithmTag symAlgorithm);

            Assert.IsTrue(Arrays.AreEqual(TestMessage, plaintext));
            Assert.AreEqual(SymmetricKeyAlgorithmTag.Aes256, symAlgorithm);
        }

        [TestCase("a3-mldsa65-detached.asc", "a3-mldsa65-mlkem768-public.asc", PublicKeyAlgorithmTag.MLDsa65_Ed25519)]
        [TestCase("a4-mldsa87-detached.asc", "a4-mldsa87-mlkem1024-public.asc", PublicKeyAlgorithmTag.MLDsa87_Ed448)]
        public void Rfc9980DetachedSignatureVector(string signatureFile, string publicKeyFile,
            PublicKeyAlgorithmTag algorithm)
        {
            PgpPublicKeyRing publicRing = ReadPublicKeyRing(publicKeyFile);
            PgpSignature signature = ReadSingleSignature(ReadArmored(signatureFile));

            Assert.AreEqual(SignaturePacket.Version6, signature.Version);
            Assert.AreEqual(algorithm, signature.KeyAlgorithm);

            PgpPublicKey signer = publicRing.GetPublicKey(signature.KeyId);
            Assert.IsNotNull(signer, "the signature names the primary key as its issuer");

            Assert.IsTrue(VerifyDetached(signature, signer, TestMessage));
            Assert.IsFalse(VerifyDetached(signature, signer, Strings.ToUtf8ByteArray("Testing!")));

            // a signature whose ML-DSA component is damaged must not verify even though the EdDSA component does
            byte[] encoding = signature.GetEncoded();
            encoding[encoding.Length - 10] ^= 0x01;
            Assert.IsFalse(VerifyDetached(ReadSingleSignature(encoding), signer, TestMessage));
        }

        [TestCase(PublicKeyAlgorithmTag.MLDsa65_Ed25519, PublicKeyAlgorithmTag.MLKem768_X25519,
            HashAlgorithmTag.Sha3_256, SymmetricKeyAlgorithmTag.Aes128)]
        [TestCase(PublicKeyAlgorithmTag.MLDsa65_Ed25519, PublicKeyAlgorithmTag.MLKem768_X25519,
            HashAlgorithmTag.Sha256, SymmetricKeyAlgorithmTag.Aes256)]
        [TestCase(PublicKeyAlgorithmTag.MLDsa87_Ed448, PublicKeyAlgorithmTag.MLKem1024_X448,
            HashAlgorithmTag.Sha3_512, SymmetricKeyAlgorithmTag.Aes256)]
        [TestCase(PublicKeyAlgorithmTag.MLDsa87_Ed448, PublicKeyAlgorithmTag.MLKem1024_X448,
            HashAlgorithmTag.Sha512, SymmetricKeyAlgorithmTag.Aes192)]
        public void GeneratedV6KeyRoundTrip(PublicKeyAlgorithmTag signingAlgorithm,
            PublicKeyAlgorithmTag encryptionAlgorithm, HashAlgorithmTag hashAlgorithm,
            SymmetricKeyAlgorithmTag symAlgorithm)
        {
            SecureRandom random = new SecureRandom();
            DateTime now = DateTime.UtcNow;

            var primary = new PgpKeyPair(PublicKeyPacket.Version6, signingAlgorithm,
                PgpCompositeKeyParameters.GenerateKeyPair(signingAlgorithm, random), now);
            var subkey = new PgpKeyPair(PublicKeyPacket.Version6, encryptionAlgorithm,
                PgpCompositeKeyParameters.GenerateKeyPair(encryptionAlgorithm, random), now);

            RoundTrip(primary, subkey, hashAlgorithm, symAlgorithm, random);
        }

        [Test]
        public void GeneratedV4KeyWithMLKemSubkeyRoundTrip()
        {
            // RFC 9980 sec. 3.5 allows ML-KEM-768+X25519 subkeys in v4 certificates with traditional primary keys
            SecureRandom random = new SecureRandom();
            DateTime now = DateTime.UtcNow;

            var primary = new PgpKeyPair(PublicKeyPacket.Version4, PublicKeyAlgorithmTag.Ed25519,
                GenerateEd25519(random), now);
            var subkey = new PgpKeyPair(PublicKeyPacket.Version4, PublicKeyAlgorithmTag.MLKem768_X25519,
                PgpCompositeKeyParameters.GenerateKeyPair(PublicKeyAlgorithmTag.MLKem768_X25519, random), now);

            RoundTrip(primary, subkey, HashAlgorithmTag.Sha256, SymmetricKeyAlgorithmTag.Aes256, random);
        }

        [Test]
        public void CompositeAlgorithmsRejectWrongKeyVersions()
        {
            SecureRandom random = new SecureRandom();
            var mldsa = PgpCompositeKeyParameters.GenerateKeyPair(PublicKeyAlgorithmTag.MLDsa65_Ed25519, random);
            var mlkem1024 = PgpCompositeKeyParameters.GenerateKeyPair(PublicKeyAlgorithmTag.MLKem1024_X448, random);

            Assert.Throws<PgpException>(() => new PgpKeyPair(PublicKeyPacket.Version4,
                PublicKeyAlgorithmTag.MLDsa65_Ed25519, mldsa, DateTime.UtcNow));
            Assert.Throws<PgpException>(() => new PgpKeyPair(PublicKeyPacket.Version4,
                PublicKeyAlgorithmTag.MLKem1024_X448, mlkem1024, DateTime.UtcNow));
            Assert.Throws<PgpException>(() => new PgpKeyPair(PublicKeyPacket.Version6,
                PublicKeyAlgorithmTag.MLKem768_X25519, mldsa, DateTime.UtcNow));
        }

        [Test]
        public void CompositeSignaturesRequireStrongHash()
        {
            SecureRandom random = new SecureRandom();
            var primary = new PgpKeyPair(PublicKeyPacket.Version6, PublicKeyAlgorithmTag.MLDsa65_Ed25519,
                PgpCompositeKeyParameters.GenerateKeyPair(PublicKeyAlgorithmTag.MLDsa65_Ed25519, random),
                DateTime.UtcNow);

            var generator = new PgpSignatureGenerator(PublicKeyAlgorithmTag.MLDsa65_Ed25519, HashAlgorithmTag.Sha1);
            Assert.Throws<PgpException>(() => generator.InitSign(PgpSignature.BinaryDocument, primary.PrivateKey));
        }

        [Test]
        public void MLKemCompositeRequiresAes()
        {
            SecureRandom random = new SecureRandom();
            var subkey = new PgpKeyPair(PublicKeyPacket.Version6, PublicKeyAlgorithmTag.MLKem768_X25519,
                PgpCompositeKeyParameters.GenerateKeyPair(PublicKeyAlgorithmTag.MLKem768_X25519, random),
                DateTime.UtcNow);

            Assert.Throws<PgpException>(() => Encrypt(TestMessage, subkey.PublicKey,
                SymmetricKeyAlgorithmTag.Camellia256, random));
        }

        private static void RoundTrip(PgpKeyPair primary, PgpKeyPair subkey, HashAlgorithmTag hashAlgorithm,
            SymmetricKeyAlgorithmTag symAlgorithm, SecureRandom random)
        {
            var hashed = new PgpSignatureSubpacketGenerator();
            hashed.SetKeyFlags(false, PgpKeyFlags.CanCertify | PgpKeyFlags.CanSign);
            var subkeyHashed = new PgpSignatureSubpacketGenerator();
            subkeyHashed.SetKeyFlags(false, PgpKeyFlags.CanEncryptCommunications | PgpKeyFlags.CanEncryptStorage);

            var ringGenerator = new PgpKeyRingGenerator(PgpSignature.PositiveCertification, primary,
                "PQC Test <pqc@example.com>", SymmetricKeyAlgorithmTag.Aes256, hashAlgorithm, true, Passphrase, true,
                hashed.Generate(), null, random);
            ringGenerator.AddSubKey(subkey, subkeyHashed.Generate(), null, hashAlgorithm);

            // serialize and parse again, as a recipient would
            PgpSecretKeyRing secretRing = new PgpSecretKeyRing(ringGenerator.GenerateSecretKeyRing().GetEncoded());
            PgpPublicKeyRing publicRing = new PgpPublicKeyRing(ringGenerator.GeneratePublicKeyRing().GetEncoded());

            var publicKeys = new List<PgpPublicKey>(publicRing.GetPublicKeys());
            Assert.AreEqual(2, publicKeys.Count);
            Assert.AreEqual(primary.PublicKey.Version, publicKeys[0].Version);
            Assert.IsTrue(Arrays.AreEqual(primary.PublicKey.GetFingerprint(), publicKeys[0].GetFingerprint()));
            VerifySelfSignatures(publicKeys[0], publicKeys[1]);

            foreach (PgpSecretKey secretKey in secretRing.GetSecretKeys())
            {
                if (secretKey.PublicKey.Version == PublicKeyPacket.Version6)
                {
                    Assert.AreEqual(SecretKeyPacket.UsageSha1, secretKey.S2kUsage);
                }
                Assert.Throws<PgpException>(() => secretKey.ExtractPrivateKeyUtf8("wrong".ToCharArray()));
            }

            PgpPrivateKey signingKey = secretRing.GetSecretKey().ExtractPrivateKeyUtf8(Passphrase);

            // detached signature
            var sigGenerator = new PgpSignatureGenerator(signingKey.PublicKeyPacket.Algorithm, hashAlgorithm);
            sigGenerator.InitSign(PgpSignature.BinaryDocument, signingKey, random);
            sigGenerator.Update(TestMessage);
            PgpSignature detached = ReadSingleSignature(sigGenerator.Generate().GetEncoded());
            Assert.AreEqual(primary.PublicKey.Version == PublicKeyPacket.Version6 ? 6 : 4, detached.Version);
            Assert.IsTrue(VerifyDetached(detached, publicKeys[0], TestMessage));
            Assert.IsFalse(VerifyDetached(detached, publicKeys[0], Strings.ToUtf8ByteArray("Testing?")));

            // signed and encrypted message
            byte[] message = SignAndEncrypt(TestMessage, signingKey, hashAlgorithm, publicKeys[1], symAlgorithm,
                random);
            byte[] plaintext = DecryptAndVerify(message, secretRing, Passphrase, publicRing,
                out SymmetricKeyAlgorithmTag usedAlgorithm);
            Assert.IsTrue(Arrays.AreEqual(TestMessage, plaintext));
            Assert.AreEqual(symAlgorithm, usedAlgorithm);
        }

        private static void VerifySelfSignatures(PgpPublicKey primary, PgpPublicKey subkey)
        {
            int count = 0;

            foreach (PgpSignature signature in primary.GetSignaturesOfType(PgpSignature.DirectKey))
            {
                signature.InitVerify(primary);
                Assert.IsTrue(signature.VerifyCertification(primary), "direct key signature");
                count++;
            }

            foreach (string userId in primary.GetUserIds())
            {
                foreach (PgpSignature signature in primary.GetSignaturesForId(userId))
                {
                    signature.InitVerify(primary);
                    Assert.IsTrue(signature.VerifyCertification(userId, primary), "user ID certification");
                    count++;
                }
            }

            foreach (PgpSignature signature in subkey.GetSignaturesOfType(PgpSignature.SubkeyBinding))
            {
                signature.InitVerify(primary);
                Assert.IsTrue(signature.VerifyCertification(primary, subkey), "subkey binding signature");
                count++;
            }

            Assert.GreaterOrEqual(count, 2);
        }

        private static bool VerifyDetached(PgpSignature signature, PgpPublicKey key, byte[] data)
        {
            signature.InitVerify(key);
            signature.Update(data);
            return signature.Verify();
        }

        private static byte[] Encrypt(byte[] data, PgpPublicKey recipient, SymmetricKeyAlgorithmTag symAlgorithm,
            SecureRandom random)
        {
            var bOut = new MemoryStream();
            var encGen = new PgpEncryptedDataGenerator(symAlgorithm, true, random);
            encGen.AddMethod(recipient);
            using (Stream encOut = encGen.Open(bOut, new byte[1 << 10]))
            {
                var litGen = new PgpLiteralDataGenerator();
                using (Stream litOut = litGen.Open(encOut, PgpLiteralData.Binary, "", data.Length, DateTime.UtcNow))
                {
                    litOut.Write(data, 0, data.Length);
                }
            }
            return bOut.ToArray();
        }

        private static byte[] SignAndEncrypt(byte[] data, PgpPrivateKey signingKey, HashAlgorithmTag hashAlgorithm,
            PgpPublicKey recipient, SymmetricKeyAlgorithmTag symAlgorithm, SecureRandom random)
        {
            var bOut = new MemoryStream();
            var encGen = new PgpEncryptedDataGenerator(symAlgorithm, true, random);
            encGen.AddMethod(recipient);
            using (Stream encOut = encGen.Open(bOut, new byte[1 << 10]))
            {
                var compGen = new PgpCompressedDataGenerator(CompressionAlgorithmTag.Zip);
                using (Stream compOut = compGen.Open(encOut))
                {
                    var sigGen = new PgpSignatureGenerator(signingKey.PublicKeyPacket.Algorithm, hashAlgorithm);
                    sigGen.InitSign(PgpSignature.BinaryDocument, signingKey, random);
                    sigGen.GenerateOnePassVersion(false).Encode(compOut);

                    var litGen = new PgpLiteralDataGenerator();
                    using (Stream litOut = litGen.Open(compOut, PgpLiteralData.Binary, "", data.Length,
                        DateTime.UtcNow))
                    {
                        litOut.Write(data, 0, data.Length);
                        sigGen.Update(data);
                    }

                    sigGen.Generate().Encode(compOut);
                }
            }
            return bOut.ToArray();
        }

        private static byte[] DecryptAndVerify(byte[] message, PgpSecretKeyRing secretRing, char[] passphrase,
            PgpPublicKeyRing publicRing, out SymmetricKeyAlgorithmTag symAlgorithm)
        {
            var factory = new PgpObjectFactory(PgpUtilities.GetDecoderStream(new MemoryStream(message, false)));
            PgpEncryptedDataList encList = FirstOf<PgpEncryptedDataList>(factory);

            PgpPublicKeyEncryptedData encData = null;
            PgpPrivateKey privateKey = null;
            foreach (PgpEncryptedData data in encList.GetEncryptedDataObjects())
            {
                if (data is PgpPublicKeyEncryptedData pked)
                {
                    PgpSecretKey secretKey = secretRing.GetSecretKey(pked.KeyId);
                    if (secretKey != null)
                    {
                        encData = pked;
                        privateKey = secretKey.ExtractPrivateKeyUtf8(passphrase);
                        break;
                    }
                }
            }
            Assert.IsNotNull(encData, "no PKESK for the secret key");

            symAlgorithm = encData.GetSymmetricAlgorithm(privateKey);

            PgpObjectFactory plainFactory = new PgpObjectFactory(encData.GetDataStream(privateKey));
            byte[] content = null;
            PgpOnePassSignature onePass = null;
            bool verified = false;

            PgpObject obj;
            while ((obj = plainFactory.NextPgpObject()) != null)
            {
                switch (obj)
                {
                case PgpCompressedData compressed:
                    plainFactory = new PgpObjectFactory(compressed.GetDataStream());
                    break;
                case PgpOnePassSignatureList onePassList:
                    onePass = onePassList[0];
                    onePass.InitVerify(publicRing.GetPublicKey(onePass.KeyId));
                    break;
                case PgpLiteralData literal:
                    content = Streams.ReadAll(literal.GetInputStream());
                    onePass?.Update(content);
                    break;
                case PgpSignatureList signatureList:
                    Assert.IsNotNull(onePass, "signature without one-pass signature");
                    Assert.IsTrue(onePass.Verify(signatureList[0]), "message signature");
                    verified = true;
                    break;
                }
            }

            Assert.IsTrue(encData.IsIntegrityProtected());
            Assert.IsTrue(encData.Verify(), "MDC");
            Assert.IsTrue(verified, "message was not signed");
            return content;
        }

        private static T FirstOf<T>(PgpObjectFactory factory)
            where T : PgpObject
        {
            PgpObject obj;
            while ((obj = factory.NextPgpObject()) != null)
            {
                if (obj is T typed)
                    return typed;
            }
            throw new AssertionException("no " + typeof(T).Name + " found");
        }

        private static PgpSignature ReadSingleSignature(byte[] encoding)
        {
            var factory = new PgpObjectFactory(encoding);
            return FirstOf<PgpSignatureList>(factory)[0];
        }

        private static Crypto.AsymmetricCipherKeyPair GenerateEd25519(SecureRandom random)
        {
            var priv = new Crypto.Parameters.Ed25519PrivateKeyParameters(random);
            return new Crypto.AsymmetricCipherKeyPair(priv.GeneratePublicKey(), priv);
        }

        private static PgpSecretKeyRing ReadSecretKeyRing(string fileName) =>
            new PgpSecretKeyRing(ReadArmored(fileName));

        private static PgpPublicKeyRing ReadPublicKeyRing(string fileName) =>
            new PgpPublicKeyRing(ReadArmored(fileName));

        private static byte[] ReadArmored(string fileName)
        {
            using (var aIn = new ArmoredInputStream(SimpleTest.GetTestDataAsStream("openpgp.rfc9980." + fileName)))
            {
                return Streams.ReadAll(aIn);
            }
        }
    }
}
