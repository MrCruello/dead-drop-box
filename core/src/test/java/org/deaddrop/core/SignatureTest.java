package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.function.Consumer;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPKeyRingGenerator;
import org.bouncycastle.openpgp.PGPLiteralDataGenerator;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.KeyPairGeneratorCallback;
import org.bouncycastle.openpgp.api.OpenPGPKeyGenerator;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider;
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class SignatureTest {
    private static final char[] PASSPHRASE = "correct h\u00f6rse".toCharArray();
    private static final long DAY = 24L * 60 * 60 * 1000;
    private static final byte[] DATA = CryptoTest.random(200_000);
    private static final SigningKey.Created ALICE_KEY;
    private static final SigningKey.Created MALLORY_KEY;
    private static final Signer ALICE;
    private static final Signer MALLORY;

    static {
        try {
            ALICE_KEY = SigningKey.create("Alice <alice@example.org>", PASSPHRASE);
            MALLORY_KEY = SigningKey.create("Mallory", PASSPHRASE);
            ALICE = SigningKey.read(ALICE_KEY.privateKey).unlock(PASSPHRASE);
            MALLORY = SigningKey.read(MALLORY_KEY.privateKey).unlock(PASSPHRASE);
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @TempDir
    Path dir;

    // ---- Helpers

    private ApprovedSenders approve(String... keys) throws IOException {
        ApprovedSenders senders = new ApprovedSenders(dir.toFile());
        for (String key : keys) {
            ApprovedSenders.Sender sender = ApprovedSenders.read(key);
            senders.approve(sender, sender.name);
        }
        return senders;
    }

    private static byte[] encrypt(KeyKind kind, Signer signer) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Encryptor.encrypt(new ByteArrayInputStream(DATA), "report.pdf",
            Encryptor.readKeys(Fixture.key(kind).armoredPublicKey).get(0), signer, out);
        return out.toByteArray();
    }

    /** @return the sender's name */
    private String receive(byte[] message, ApprovedSenders senders) throws Exception {
        File file = Files.write(dir.resolve("m"), message).toFile();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Decryptor.Result result = new Decryptor(Fixture.KEYS, senders == null ? null : senders.list())
            .decrypt(file, out, 10_000_000);
        assertArrayEquals(DATA, out.toByteArray());
        return result.sender;
    }

    private void assertRefused(String reason, byte[] message, ApprovedSenders senders) {
        RejectedException e = assertThrows(RejectedException.class, () -> receive(message, senders));
        assertTrue(e.getMessage().contains(reason), e.getMessage());
    }

    /** A message put together by hand, to try what our own programs never produce. */
    private static final class Forge {
        final List<PGPKeyPair> signers = new ArrayList<>();
        int hash = HashAlgorithmTags.SHA512;
        int type = PGPSignature.BINARY_DOCUMENT;
        byte[] signed = DATA;
        boolean trailer = true;
        int repeat = 1;
        Consumer<PGPSignatureSubpacketGenerator> facts = f -> f.setSignatureCreationTime(true, new Date());

        Forge(PGPKeyPair... signers) {
            this.signers.addAll(Arrays.asList(signers));
        }

        byte[] build(KeyKind kind) throws Exception {
            ByteArrayOutputStream clear = new ByteArrayOutputStream();
            List<PGPSignatureGenerator> open = new ArrayList<>();
            for (int i = 0; i < repeat; i++) {
                for (PGPKeyPair signer : signers) {
                    PGPSignatureGenerator g = new PGPSignatureGenerator(
                        new BcPGPContentSignerBuilder(signer.getPublicKey().getAlgorithm(), hash), signer.getPublicKey());
                    g.init(type, signer.getPrivateKey());
                    PGPSignatureSubpacketGenerator f = new PGPSignatureSubpacketGenerator();
                    facts.accept(f);
                    g.setHashedSubpackets(f.generate());
                    open.add(g);
                }
            }
            for (int i = 0; i < open.size(); i++) {
                open.get(i).generateOnePassVersion(i < open.size() - 1).encode(clear);
            }
            try (OutputStream o = new PGPLiteralDataGenerator().open(clear, 'b', "x", new Date(), new byte[4096])) {
                o.write(DATA);
            }
            for (int i = open.size() - 1; i >= 0 && trailer; i--) {
                open.get(i).update(signed);
                open.get(i).generate().encode(clear);
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            PGPEncryptedDataGenerator generator = new PGPEncryptedDataGenerator(
                new BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(true));
            generator.addMethod(new BcPublicKeyKeyEncryptionMethodGenerator(
                Fixture.key(kind).recipients.get(0).publicKey));
            try (OutputStream encrypted = generator.open(out, new byte[4096])) {
                encrypted.write(clear.toByteArray());
            }
            return out.toByteArray();
        }
    }

    static PGPKeyPair pair(int daysAgo) throws Exception {
        PGPKeyPairGenerator generator = new BcPGPKeyPairGeneratorProvider()
            .get(4, new Date(System.currentTimeMillis() - daysAgo * DAY));
        return generator.generateNistP521ECDSAKeyPair();
    }

    /** Makes a certificate for a v4 key. */
    static String certificate(PGPKeyPair primary, int hash, long lifeSeconds, int flags, PGPKeyPair subkey,
                                      boolean ownershipProof) throws Exception {
        PGPSignatureSubpacketGenerator own = new PGPSignatureSubpacketGenerator();
        own.setKeyFlags(true, flags);
        own.setIssuerFingerprint(false, primary.getPublicKey());
        if (lifeSeconds > 0) {
            own.setKeyExpirationTime(true, lifeSeconds);
        }
        PGPKeyRingGenerator ring = new PGPKeyRingGenerator(PGPSignature.POSITIVE_CERTIFICATION, primary, "Test",
            new BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1), own.generate(), null, signer(primary, hash), null);
        if (subkey != null) {
            PGPSignatureSubpacketGenerator binding = new PGPSignatureSubpacketGenerator();
            binding.setKeyFlags(true, KeyFlags.SIGN_DATA);
            binding.setIssuerFingerprint(false, primary.getPublicKey());
            if (ownershipProof) {
                ring.addSubKey(subkey, binding.generate(), null, signer(subkey, HashAlgorithmTags.SHA512));
            } else {
                ring.addSubKey(subkey, binding.generate(), null);
            }
        }
        return armor(ring.generatePublicKeyRing());
    }

    private static PGPContentSignerBuilder signer(PGPKeyPair pair, int hash) {
        return new BcPGPContentSignerBuilder(pair.getPublicKey().getAlgorithm(), hash);
    }

    static String certificate(PGPKeyPair pair) throws Exception {
        return certificate(pair, HashAlgorithmTags.SHA512, 0, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA, null, false);
    }

    static String armor(PGPPublicKeyRing ring) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ArmoredOutputStream armor = new ArmoredOutputStream(out)) {
            ring.encode(armor);
        }
        return new String(out.toByteArray(), StandardCharsets.US_ASCII);
    }

    // ---- What must be accepted

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void acceptsAnApprovedSender(KeyKind kind) throws Exception {
        assertEquals("Alice", receive(encrypt(kind, ALICE), approve(ALICE_KEY.publicKey, MALLORY_KEY.publicKey)));
        // Without the option, signed files from strangers arrive as before.
        assertNull(receive(encrypt(kind, MALLORY), null));
        assertNull(receive(encrypt(kind, null), null));
    }

    @Test
    void acceptsSeveralSignersWhenOneIsApproved() throws Exception {
        PGPKeyPair approved = pair(1);
        PGPKeyPair stranger = pair(1);
        ApprovedSenders senders = approve(certificate(approved));
        for (KeyKind kind : KeyKind.values()) {
            assertEquals("Test", receive(new Forge(approved, stranger).build(kind), senders));
            assertEquals("Test", receive(new Forge(stranger, approved, stranger).build(kind), senders));
        }
        assertRefused("not signed by an approved sender", new Forge(stranger).build(KeyKind.PQ_HIGH), senders);
    }

    // ---- What must be refused

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void refusesUnsignedAndUnknown(KeyKind kind) throws Exception {
        ApprovedSenders senders = approve(ALICE_KEY.publicKey);
        assertRefused("not signed", encrypt(kind, null), senders);
        assertRefused("not signed by an approved sender", encrypt(kind, MALLORY), senders);
        assertTrue(senders.remove(ALICE_KEY.fingerprint));
        assertRefused("not signed by an approved sender", encrypt(kind, ALICE), senders);
        assertFalse(senders.remove(ALICE_KEY.fingerprint));
    }

    @Test
    void refusesWrongSignatures() throws Exception {
        PGPKeyPair key = pair(10);
        ApprovedSenders senders = approve(certificate(key));
        assertEquals("Test", receive(new Forge(key).build(KeyKind.PQ_HYBRID), senders));

        Forge otherContent = new Forge(key);
        otherContent.signed = "something else".getBytes();
        assertRefused("is not valid", otherContent.build(KeyKind.PQ_HYBRID), senders);

        Forge cutOff = new Forge(key);
        cutOff.trailer = false;
        assertRefused("missing", cutOff.build(KeyKind.PQ_HYBRID), senders);

        Forge weak = new Forge(key);
        weak.hash = HashAlgorithmTags.SHA1;
        assertRefused("not signed by an approved sender", weak.build(KeyKind.PQ_HYBRID), senders);

        Forge notAFile = new Forge(key);
        notAFile.type = PGPSignature.STAND_ALONE;
        assertRefused("not signed by an approved sender", notAFile.build(KeyKind.PQ_HYBRID), senders);

        Forge many = new Forge(key);
        many.repeat = 9;
        assertRefused("too many signatures", many.build(KeyKind.PQ_HYBRID), senders);
        many.repeat = 8;
        assertEquals("Test", receive(many.build(KeyKind.PQ_HYBRID), senders));
    }

    @Test
    void refusesImpossibleAndExpiredDates() throws Exception {
        PGPKeyPair key = pair(10);
        ApprovedSenders senders = approve(certificate(key));
        long now = System.currentTimeMillis();
        Forge forge = new Forge(key);
        forge.facts = f -> f.setSignatureCreationTime(true, new Date(now + 2 * DAY));
        assertRefused("impossible date", forge.build(KeyKind.PQ_HIGH), senders);
        forge.facts = f -> f.setSignatureCreationTime(true, new Date(now - 11 * DAY));
        assertRefused("impossible date", forge.build(KeyKind.PQ_HIGH), senders);
        forge.facts = f -> {
            f.setSignatureCreationTime(true, new Date(now - 2 * DAY));
            f.setSignatureExpirationTime(true, 24 * 60 * 60);
        };
        assertRefused("has expired", forge.build(KeyKind.PQ_HIGH), senders);
        forge.facts = f -> f.setSignatureCreationTime(true, new Date(now + 60_000));
        assertEquals("Test", receive(forge.build(KeyKind.PQ_HIGH), senders), "a clock that is a minute ahead");
    }

    @Test
    void refusesFilesPassedOnByTheirRecipient() throws Exception {
        PGPKeyPair key = pair(1);
        ApprovedSenders senders = approve(certificate(key));
        PGPPublicKey stranger = KeyFactory.generate(KeyKind.P521, "Mallory's box").getPublicKey();
        PGPPublicKeyRing box = new PGPPublicKeyRing(new org.bouncycastle.bcpg.ArmoredInputStream(new ByteArrayInputStream(
            Fixture.key(KeyKind.PQ_HIGH).armoredPublicKey.getBytes())),
            new org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator());
        Forge forge = new Forge(key);
        forge.facts = f -> {
            f.setSignatureCreationTime(true, new Date());
            f.addIntendedRecipientFingerprint(false, stranger);
        };
        assertRefused("another recipient", forge.build(KeyKind.PQ_HIGH), senders);
        forge.facts = f -> {
            f.setSignatureCreationTime(true, new Date());
            f.addIntendedRecipientFingerprint(false, stranger);
            f.addIntendedRecipientFingerprint(false, box.getPublicKey());
        };
        assertEquals("Test", receive(forge.build(KeyKind.PQ_HIGH), senders));
        assertRefused("another recipient", forge.build(KeyKind.PQ_HYBRID), senders);
    }

    @Test
    void refusesKeysThatExpireAfterApproval() throws Exception {
        PGPKeyPair key = pair(1);
        // Valid for one day and two seconds, of which one day is over.
        String certificate = certificate(key, HashAlgorithmTags.SHA512, DAY / 1000 + 2, KeyFlags.SIGN_DATA, null, false);
        ApprovedSenders senders = approve(certificate);
        byte[] message = new Forge(key).build(KeyKind.P521);
        Thread.sleep(3000);
        assertRefused("not signed by an approved sender", message, senders);
        assertEquals("expired or no longer accepted", senders.list().get(0).description());
        // The owner extends the key, and the drop box gets the new copy.
        senders.approve(ApprovedSenders.read(certificate(key)), "Test");
        assertEquals("Test", receive(message, senders));
        assertEquals(1, senders.list().size());
    }

    // ---- Old and new kinds of keys

    /** @return a key pair, and the certificate for it */
    private static Object[] sender(String kind) throws Exception {
        PGPKeyPairGenerator v4 = new BcPGPKeyPairGeneratorProvider().get(4, new Date(System.currentTimeMillis() - DAY));
        PGPKeyPair pair;
        switch (kind) {
            case "ML-DSA-65+Ed25519": return v6(g -> g.generateMLDSA65Ed25519KeyPair(), null);
            case "SLH-DSA-SHAKE-128f": return v6(g -> g.generateSLHDSAShake128fKeyPair(), null);
            case "Ed448": return v6(g -> g.generateEd448KeyPair(), null);
            case "Ed25519": pair = v4.generateLegacyEd25519KeyPair(); break;
            case "Ed25519 v6": return v6(g -> g.generateEd25519KeyPair(), null);
            case "RSA 3072": pair = v4.generateRsaKeyPair(3072); break;
            case "RSA 2048": pair = v4.generateRsaKeyPair(2048); break;
            case "RSA 1024": pair = v4.generateRsaKeyPair(1024); break;
            case "ECDSA P-256": pair = v4.generateNistP256ECDSAKeyPair(); break;
            case "ECDSA P-384": pair = v4.generateNistP384ECDSAKeyPair(); break;
            case "ECDSA P-521": pair = v4.generateNistP521ECDSAKeyPair(); break;
            case "ECDSA brainpoolP512r1": pair = v4.generateBrainpoolP512r1ECDSAKeyPair(); break;
            case "ECDSA secp256k1":
                pair = v4.generateECDSAKeyPair(new org.bouncycastle.asn1.ASN1ObjectIdentifier("1.3.132.0.10"));
                break;
            case "ECDSA P-521, vouched for by Ed25519":
                pair = v4.generateNistP521ECDSAKeyPair();
                return new Object[] {pair, certificate(v4.generateLegacyEd25519KeyPair(), HashAlgorithmTags.SHA512, 0,
                    KeyFlags.CERTIFY_OTHER, pair, true)};
            case "ML-DSA-87+Ed448, vouched for by Ed25519":
                return v6(g -> g.generateEd25519KeyPair(), g -> g.generateMLDSA87Ed448KeyPair());
            default: throw new IllegalArgumentException(kind);
        }
        return new Object[] {pair, certificate(pair)};
    }

    /** @return the key pair that signs, and the certificate */
    private static Object[] v6(KeyPairGeneratorCallback primary, KeyPairGeneratorCallback subkey) throws Exception {
        PGPKeyPair[] signs = new PGPKeyPair[1];
        OpenPGPKeyGenerator.WithPrimaryKey key = new OpenPGPKeyGenerator(new BcOpenPGPImplementation(), 6, true,
            new Date(System.currentTimeMillis() - DAY)).withPrimaryKey(g -> signs[0] = primary.generateFrom(g),
                SignatureParameters.Callback.Util.modifyHashedSubpackets(facts -> {
                    facts.removePacketsOfType(SignatureSubpacketTags.KEY_FLAGS);
                    facts.setKeyFlags(true, KeyFlags.CERTIFY_OTHER | (subkey == null ? KeyFlags.SIGN_DATA : 0));
                    return facts;
                })).addUserId("Test");
        if (subkey != null) {
            key.addSigningSubkey(g -> signs[0] = subkey.generateFrom(g));
        }
        return new Object[] {signs[0], armor(key.build().getPGPSecretKeyRing().toCertificate())};
    }

    private String receiveAt(long time, byte[] message, ApprovedSenders senders) throws Exception {
        return new Decryptor(Fixture.KEYS, senders.list(), new Date(time)).decrypt(
            Files.write(dir.resolve("m"), message).toFile(), OutputStream.nullOutputStream(), 10_000_000).sender;
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource(delimiter = ';', value = {
        "ML-DSA-65+Ed25519; new; (post-quantum)", "SLH-DSA-SHAKE-128f; new; (post-quantum)",
        "Ed448; new; (not post-quantum)", "RSA 3072; new; (not post-quantum)",
        "ECDSA P-384; new; (not post-quantum)", "ECDSA P-521; new; (not post-quantum)",
        "RSA 2048; stays; (not post-quantum). Old kind: ask for a new key",
        "Ed25519; ends; (not post-quantum). Old kind, refused after 31 December 2027: ask for a new key",
        "Ed25519 v6; ends; (not post-quantum). Old kind, refused after 31 December 2027: ask for a new key",
        "ECDSA P-256; ends; (not post-quantum). Old kind, refused after 31 December 2027: ask for a new key",
        "ECDSA secp256k1; ends; (not post-quantum). Old kind, refused after 31 December 2027: ask for a new key",
        "ECDSA brainpoolP512r1; ends; (not post-quantum). Old kind, refused after 31 December 2027: ask for a new key",
        "ECDSA P-521, vouched for by Ed25519; ends; (not post-quantum). Old kind, refused after 31 December 2027: ask for a new key",
        "ML-DSA-87+Ed448, vouched for by Ed25519; ends; (not post-quantum). Old kind, refused after 31 December 2027: ask for a new key"})
    void oldKindsEndAndAreNotApprovedAnew(String kind, String rule, String note) throws Exception {
        Object[] made = sender(kind);
        byte[] message = new Forge((PGPKeyPair) made[0]).build(KeyKind.PQ_HYBRID);
        ApprovedSenders.Sender key = ApprovedSenders.read((String) made[1]);
        assertEquals(kind.replace(" v6", "") + " " + note, key.description());
        ApprovedSenders senders = new ApprovedSenders(dir.toFile());
        PendingKeys pending = new PendingKeys(Fixture.folder(Files.createDirectories(dir.resolve("out"))));
        pending.add(key, "test.asc", dir.toFile());
        if (rule.equals("new")) {
            senders.checkKind(key);
            assertEquals("", pending.list(senders).get(0).problem);
            senders.approve(key, "Test");
        } else {
            assertEquals(PublicKeyException.Reason.OUTDATED,
                assertThrows(PublicKeyException.class, () -> senders.approve(key, "Test")).reason);
            assertTrue(senders.list().isEmpty());
            PendingKeys.Waiting waiting = pending.list(senders).get(0);
            assertTrue(waiting.problem.contains("old kind") && waiting.key != null, waiting.problem);
            Fixture.approveLikeEarlierVersions(dir.toFile(), key, "Test");
            // The same key again, for example after its owner extended it.
            senders.checkKind(key);
            assertEquals("", pending.list(senders).get(0).problem);
            senders.approve(key, "Test");
        }
        assertEquals("Test", receive(message, senders));
        assertEquals("Test", receiveAt(Strength.OUTDATED_ENDS - 1, message, senders));
        if (rule.equals("ends")) {
            assertThrows(RejectedException.class, () -> receiveAt(Strength.OUTDATED_ENDS, message, senders));
        } else {
            assertEquals("Test", receiveAt(Strength.OUTDATED_ENDS, message, senders));
        }
    }

    @Test
    void oldKindsEndAtTheRightMoment() throws Exception {
        assertEquals("2028-01-01T00:00:00Z", java.time.Instant.ofEpochMilli(Strength.OUTDATED_ENDS).toString());
        Object[] tooShort = sender("RSA 1024");
        assertTrue(assertThrows(IOException.class, () -> ApprovedSenders.read((String) tooShort[1])).getMessage()
            .contains("cannot sign"));
    }

    // ---- The list

    @Test
    void refusesUnsuitableKeys() throws Exception {
        PGPKeyPair key = pair(1);
        PGPKeyPair subkey = pair(1);
        String[] unsuitable = {
            certificate(key, HashAlgorithmTags.SHA1, 0, KeyFlags.SIGN_DATA, null, false),
            certificate(key, HashAlgorithmTags.SHA512, 60, KeyFlags.SIGN_DATA, null, false),
            certificate(key, HashAlgorithmTags.SHA512, 0, KeyFlags.CERTIFY_OTHER, null, false),
            // Someone else's subkey, claimed without the proof that its owner agrees.
            certificate(key, HashAlgorithmTags.SHA512, 0, KeyFlags.CERTIFY_OTHER, subkey, false),
        };
        for (String one : unsuitable) {
            IOException e = assertThrows(IOException.class, () -> ApprovedSenders.read(one));
            assertTrue(e.getMessage().contains("cannot sign"), e.getMessage());
        }
        String good = certificate(key, HashAlgorithmTags.SHA512, 0, KeyFlags.CERTIFY_OTHER, subkey, true);
        ApprovedSenders senders = approve(good);
        assertEquals("Test", receive(new Forge(subkey).build(KeyKind.P521), senders));
        assertRefused("not signed by an approved sender", new Forge(key).build(KeyKind.P521), senders);

        assertTrue(assertThrows(IOException.class, () -> ApprovedSenders.read(ALICE_KEY.privateKey)).getMessage()
            .contains("private key"));
        assertThrows(IOException.class, () -> ApprovedSenders.read(ALICE_KEY.publicKey + ALICE_KEY.privateKey));
        assertThrows(IOException.class, () -> ApprovedSenders.read(ALICE_KEY.publicKey + MALLORY_KEY.publicKey));
        assertThrows(IOException.class, () -> ApprovedSenders.read("nonsense"));
        assertThrows(IOException.class, () -> ApprovedSenders.read(
            ALICE_KEY.publicKey.substring(0, 3000) + "\n-----END PGP PUBLIC KEY BLOCK-----\n"));
    }

    @Test
    void namesAreUniqueAndSafeAsFolders() throws Exception {
        ApprovedSenders senders = new ApprovedSenders(dir.toFile());
        assertTrue(senders.list().isEmpty());
        ApprovedSenders.Sender alice = ApprovedSenders.read(ALICE_KEY.publicKey);
        ApprovedSenders.Sender mallory = ApprovedSenders.read(MALLORY_KEY.publicKey);
        assertEquals("Alice", alice.name);
        assertEquals("ML-DSA-87+Ed448 (post-quantum)", alice.description());
        assertEquals(ALICE_KEY.fingerprint, alice.fingerprint);
        senders.approve(alice, "Zo\u00eb");
        assertThrows(IOException.class, () -> senders.approve(mallory, "zoe\u0308"), "same name, written differently");
        assertThrows(IOException.class, () -> senders.approve(mallory, " ZO\u00cb. "));
        for (String bad : new String[] {"", "  ", "..", ".", "\u202e", "\n"}) {
            assertThrows(IOException.class, () -> senders.approve(mallory, bad), bad);
        }
        String[][] names = {{"../../etc", "_.._etc"}, {"CON", "_CON"}, {"a/b\\c", "a_b_c"}, {"C:\\x", "C__x"},
            {"line\nbreak", "linebreak"}, {"Mallory", "Mallory"}};
        for (String[] name : names) {
            assertEquals(name[1], senders.approve(mallory, name[0]).name);
        }
        assertEquals(List.of("Mallory", "Zo\u00eb"),
            senders.list().stream().map(s -> s.name).collect(java.util.stream.Collectors.toList()));
        // A name changed in the file cannot lead out of the output folder.
        Path file = dir.resolve("senders/" + MALLORY_KEY.fingerprint.replace(" ", "") + ".sender");
        Files.writeString(file, Files.readString(file).replaceFirst("Mallory", "../Mallory"));
        assertThrows(IOException.class, senders::list);
    }

    @ParameterizedTest
    @ValueSource(strings = {"wrong passphrase", ""})
    void privateKeysNeedTheirPassphrase(String wrong) throws Exception {
        SigningKey key = SigningKey.read(ALICE_KEY.privateKey);
        assertTrue(key.locked);
        assertEquals("Alice <alice@example.org>", key.name);
        assertEquals(ALICE_KEY.fingerprint, key.fingerprint);
        assertThrows(IOException.class, () -> key.unlock(wrong.toCharArray()));
        assertThrows(IOException.class, () -> SigningKey.read(ALICE_KEY.publicKey));
        assertThrows(IOException.class, () -> SigningKey.create("Bob", "short".toCharArray()));
        assertThrows(IOException.class, () -> SigningKey.create(" ", PASSPHRASE));
        assertFalse(ALICE_KEY.publicKey.contains("PRIVATE"));
    }

    // ---- The whole server

    @Test
    void serverSortsBySenderAndErasesTheRest() throws Exception {
        try (Fixture box = new Fixture()) {
            box.settings.requireSignature = true;
            ApprovedSenders senders = new ApprovedSenders(box.data());
            box.start();
            assertEquals(422, upload(box, encrypt(KeyKind.PQ_HIGH, ALICE)), "nobody is approved yet");
            senders.approve(ApprovedSenders.read(ALICE_KEY.publicKey), "Alice");
            assertEquals(200, upload(box, encrypt(KeyKind.PQ_HIGH, ALICE)), "the list applies at once");
            assertArrayEquals(DATA, Files.readAllBytes(box.output.resolve("Alice/report.pdf")));
            assertTrue(box.events.stream().anyMatch(e -> e.startsWith("Received report.pdf") && e.endsWith("signed by Alice")),
                box.events.toString());
            assertEquals(422, upload(box, encrypt(KeyKind.PQ_HIGH, null)));
            assertEquals(422, upload(box, encrypt(KeyKind.PQ_HIGH, MALLORY)));
            senders.remove(ALICE_KEY.fingerprint);
            assertEquals(422, upload(box, encrypt(KeyKind.PQ_HIGH, ALICE)));
            assertEquals(List.of("Alice"), box.leftovers());
            assertEquals(List.of("report.pdf"), Fixture.names(box.output.resolve("Alice")));
        }
    }

    private static int upload(Fixture box, byte[] message) throws Exception {
        return java.net.http.HttpClient.newHttpClient().send(java.net.http.HttpRequest.newBuilder(
            java.net.URI.create(box.url("/upload/a.pgp"))).PUT(java.net.http.HttpRequest.BodyPublishers.ofByteArray(message))
            .build(), java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode();
    }

    @Test
    void theOptionIsOffByDefaultAndNeverGuessed() throws Exception {
        File file = dir.resolve("settings.properties").toFile();
        Files.writeString(file.toPath(), "port=9000\n");
        assertFalse(Settings.load(file).requireSignature);
        Settings settings = new Settings();
        settings.requireSignature = true;
        settings.save(file);
        assertTrue(Settings.load(file).requireSignature);
        Files.writeString(file.toPath(), "requireSignature=yes\n");
        assertThrows(IOException.class, () -> Settings.load(file));
    }
}
