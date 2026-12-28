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

    private static PGPKeyPair pair(int daysAgo) throws Exception {
        PGPKeyPairGenerator generator = new BcPGPKeyPairGeneratorProvider()
            .get(4, new Date(System.currentTimeMillis() - daysAgo * DAY));
        return generator.generateLegacyEd25519KeyPair();
    }

    /** Makes a certificate for a v4 key. */
    private static String certificate(PGPKeyPair primary, int hash, long lifeSeconds, int flags, PGPKeyPair subkey,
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

    private static String certificate(PGPKeyPair pair) throws Exception {
        return certificate(pair, HashAlgorithmTags.SHA512, 0, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA, null, false);
    }

    private static String armor(PGPPublicKeyRing ring) throws IOException {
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
        PGPPublicKey stranger = KeyFactory.generate(KeyKind.CURVE25519, "Mallory's box").getPublicKey();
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
        byte[] message = new Forge(key).build(KeyKind.CURVE25519);
        Thread.sleep(3000);
        assertRefused("not signed by an approved sender", message, senders);
        assertEquals("expired or no longer accepted", senders.list().get(0).description());
        // The owner extends the key, and the drop box gets the new copy.
        senders.approve(ApprovedSenders.read(certificate(key)), "Test");
        assertEquals("Test", receive(message, senders));
        assertEquals(1, senders.list().size());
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
        assertEquals("Test", receive(new Forge(subkey).build(KeyKind.CURVE25519), senders));
        assertRefused("not signed by an approved sender", new Forge(key).build(KeyKind.CURVE25519), senders);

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
