package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPCompressedDataGenerator;
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator;
import org.bouncycastle.openpgp.PGPLiteralDataGenerator;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.operator.PGPKeyEncryptionMethodGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class CryptoTest {
    private static final long MB = 1024 * 1024;

    static byte[] random(int size) {
        byte[] data = new byte[size];
        new Random(size).nextBytes(data);
        return data;
    }

    private static MessageInspector.Verdict inspect(byte[] message) {
        byte[] prefix = Arrays.copyOf(message, Math.min(message.length, MessageInspector.PREFIX_LIMIT));
        return new MessageInspector(Fixture.KEYS).inspect(prefix, prefix.length == message.length);
    }

    private static byte[] decrypt(byte[] message, long limit) throws Exception {
        File file = File.createTempFile("msg", ".pgp");
        try {
            Files.write(file.toPath(), message);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            new Decryptor(Fixture.KEYS).decrypt(file, out, limit);
            return out.toByteArray();
        } finally {
            file.delete();
        }
    }

    private static byte[] message(PGPKeyEncryptionMethodGenerator method, boolean integrity, byte[] content)
        throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PGPEncryptedDataGenerator generator = new PGPEncryptedDataGenerator(
            new BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(integrity));
        generator.addMethod(method);
        try (OutputStream encrypted = generator.open(out, new byte[4096])) {
            encrypted.write(content);
        }
        return out.toByteArray();
    }

    private static byte[] literal(byte[] data) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (OutputStream o = new PGPLiteralDataGenerator().open(out, 'b', "x", new java.util.Date(), new byte[4096])) {
            o.write(data);
        }
        return out.toByteArray();
    }

    private static BcPublicKeyKeyEncryptionMethodGenerator to(KeyKind kind) {
        return new BcPublicKeyKeyEncryptionMethodGenerator(Fixture.key(kind).recipients.get(0).publicKey);
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void roundTrip(KeyKind kind) throws Exception {
        for (int size : new int[] {0, 1, 65536, 3_000_000}) {
            byte[] data = random(size);
            byte[] message = Fixture.encrypt(kind, "a.bin", data);
            assertEquals(MessageInspector.Verdict.ACCEPT, inspect(message));
            assertArrayEquals(data, decrypt(message, 10 * MB));
        }
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void armoredRoundTrip(KeyKind kind) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ArmoredOutputStream armor = new ArmoredOutputStream(out)) {
            armor.write(Fixture.encrypt(kind, "a.bin", random(100_000)));
        }
        assertEquals(MessageInspector.Verdict.ACCEPT, inspect(out.toByteArray()));
        assertArrayEquals(random(100_000), decrypt(out.toByteArray(), MB));
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void verdictNeverRejectsAValidPrefix(KeyKind kind) throws Exception {
        byte[] binary = Fixture.encrypt(kind, "a", random(100));
        ByteArrayOutputStream armored = new ByteArrayOutputStream();
        try (ArmoredOutputStream armor = new ArmoredOutputStream(armored)) {
            armor.write(binary);
        }
        MessageInspector inspector = new MessageInspector(Fixture.KEYS);
        for (byte[] message : List.of(binary, armored.toByteArray())) {
            for (int n = 0; n < message.length; n += 1 + n / 40) {
                assertNotEquals(MessageInspector.Verdict.REJECT, inspector.inspect(Arrays.copyOf(message, n), false),
                    "at " + n);
            }
        }
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void hiddenRecipient(KeyKind kind) throws Exception {
        BcPublicKeyKeyEncryptionMethodGenerator hidden = to(kind);
        hidden.setUseWildcardRecipient(true);
        byte[] message = message(hidden, true, literal(random(5000)));
        assertEquals(MessageInspector.Verdict.ACCEPT, inspect(message));
        assertArrayEquals(random(5000), decrypt(message, MB));
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void tamperedOrTruncatedFails(KeyKind kind) throws Exception {
        byte[] good = Fixture.encrypt(kind, "a.bin", random(200_000));
        for (int at : new int[] {good.length / 2, good.length - 40, good.length - 1}) {
            byte[] bad = good.clone();
            bad[at] ^= 1;
            assertThrows(RejectedException.class, () -> decrypt(bad, MB), "flipped " + at);
        }
        for (int keep : new int[] {good.length - 1, good.length - 16, good.length - 40, good.length / 2}) {
            assertThrows(RejectedException.class, () -> decrypt(Arrays.copyOf(good, keep), MB), "kept " + keep);
        }
    }

    @Test
    void refusesWhatIsNotForUs() throws Exception {
        assertEquals(MessageInspector.Verdict.REJECT, inspect("just text".getBytes()));
        assertEquals(MessageInspector.Verdict.REJECT, inspect(new byte[0]));
        assertEquals(MessageInspector.Verdict.REJECT, inspect(random(100_000)));
        assertEquals(MessageInspector.Verdict.REJECT, inspect(literal(random(10))));
        assertEquals(MessageInspector.Verdict.REJECT, inspect(Fixture.key(KeyKind.PQ_HIGH).armoredPublicKey.getBytes()));

        byte[] password = message(new BcPBEKeyEncryptionMethodGenerator("secret".toCharArray()), true, literal(random(9)));
        assertEquals(MessageInspector.Verdict.REJECT, inspect(password));
        assertThrows(RejectedException.class, () -> decrypt(password, MB));

        PGPSecretKeyRing stranger = KeyFactory.generate(KeyKind.PQ_HYBRID, "Someone else");
        byte[] other = message(new BcPublicKeyKeyEncryptionMethodGenerator(
            new DropKey(KeyKind.PQ_HYBRID, stranger).recipients.get(0).publicKey), true, literal(random(9)));
        assertEquals(MessageInspector.Verdict.REJECT, inspect(other));
        assertThrows(RejectedException.class, () -> decrypt(other, MB));
    }

    @Test
    void refusesMissingIntegrityProtection() throws Exception {
        byte[] message = message(to(KeyKind.CURVE25519), false, literal(random(500)));
        assertEquals(MessageInspector.Verdict.REJECT, inspect(message));
        assertThrows(RejectedException.class, () -> decrypt(message, MB));
    }

    @Test
    void refusesDecompressionBombs() throws Exception {
        byte[] bomb = message(to(KeyKind.CURVE25519), true, zip(literal(new byte[50_000_000])));
        assertTrue(bomb.length < 200_000);
        assertThrows(RejectedException.class, () -> decrypt(bomb, MB));

        // The same trick with a packet that is not a file and would be buffered in memory.
        ByteArrayOutputStream padding = new ByteArrayOutputStream();
        padding.write(0xC0 | PacketTags.PADDING);
        padding.write(new byte[] {(byte) 255, 2, (byte) 250, (byte) 240, (byte) 128});
        padding.write(new byte[50_000_000]);
        byte[] hidden = message(to(KeyKind.CURVE25519), true, zip(padding.toByteArray()));
        RejectedException e = assertThrows(RejectedException.class, () -> decrypt(hidden, MB));
        assertTrue(e.getMessage().contains("too much data"), e.getMessage());
    }

    private static byte[] zip(byte[] data) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PGPCompressedDataGenerator generator = new PGPCompressedDataGenerator(CompressionAlgorithmTags.ZIP);
        try (OutputStream zipped = generator.open(out)) {
            zipped.write(data);
        }
        generator.close();
        return out.toByteArray();
    }

    @Test
    void refusesEncryptedNonFiles() throws Exception {
        byte[] message = message(to(KeyKind.CURVE25519), true, "raw bytes, no packet".getBytes());
        assertThrows(RejectedException.class, () -> decrypt(message, MB));
    }

    @Test
    void readsAllPublishedKeysAtOnce() throws Exception {
        StringBuilder all = new StringBuilder();
        Fixture.KEYS.forEach(k -> all.append(k.armoredPublicKey));
        List<Encryptor.Recipient> found = Encryptor.readKeys(all.toString());
        assertEquals(3, found.size());
        for (int i = 0; i < 3; i++) {
            assertEquals(Fixture.KEYS.get(i).fingerprint, found.get(i).fingerprint);
        }
        assertFalse(all.toString().contains("PRIVATE"));
    }
}
