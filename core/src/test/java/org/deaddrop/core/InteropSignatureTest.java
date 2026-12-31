package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Checks signing keys and signatures against independent OpenPGP implementations. */
class InteropSignatureTest extends Interop {
    private static final String PASSPHRASE = "correct h\u00f6rse";

    /** Two texts: private and public key. */
    private String[] createSigningKey(boolean web) throws Exception {
        if (!web) {
            SigningKey.Created key = SigningKey.create("Zo\u00eb", PASSPHRASE.toCharArray());
            return new String[] {key.privateKey, key.publicKey};
        }
        File secret = dir.resolve("web-private").toFile();
        File cert = dir.resolve("web-public").toFile();
        run(file("pass", PASSPHRASE.getBytes("UTF-8")), dir.resolve("node").toFile(), "node",
            WEB + "/test/create-key.mjs", "Zo%C3%AB", secret.getPath(), cert.getPath());
        return new String[] {read(secret), read(cert)};
    }

    private static String read(File file) throws Exception {
        return new String(Files.readAllBytes(file.toPath()), "UTF-8");
    }

    private void encryptSigned(boolean web, File cert, File data, String privateKey, String passphrase, File message)
        throws Exception {
        if (web) {
            run(file("pass", passphrase.getBytes("UTF-8")), dir.resolve("node").toFile(), "node",
                WEB + "/test/encrypt-file.mjs", cert.getPath(), data.getPath(), message.getPath(), "a",
                file("private", privateKey.getBytes()).getPath());
            return;
        }
        try (InputStream in = new FileInputStream(data); OutputStream out = new FileOutputStream(message)) {
            Encryptor.encrypt(in, "a", Encryptor.readKeys(read(cert)).get(0),
                SigningKey.read(privateKey).unlock(passphrase.toCharArray()), out);
        }
    }

    private void assertSignedBy(String publicKey, String name, File message, byte[] data) throws Exception {
        ApprovedSenders senders = new ApprovedSenders(dir.resolve("box").toFile());
        Fixture.approveLikeEarlierVersions(dir.resolve("box").toFile(), ApprovedSenders.read(publicKey), name);
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        assertEquals(name, new Decryptor(Fixture.KEYS, senders.list()).decrypt(message, out, 10_000_000).sender);
        assertArrayEquals(data, out.toByteArray());
        // The same message is worth nothing when somebody else is approved.
        ApprovedSenders others = new ApprovedSenders(dir.resolve("other").toFile());
        others.approve(ApprovedSenders.read(OTHER), "Other");
        assertThrows(RejectedException.class, () -> new Decryptor(Fixture.KEYS, others.list())
            .decrypt(message, OutputStream.nullOutputStream(), 10_000_000));
    }

    private static final String OTHER;

    static {
        try {
            OTHER = SigningKey.create("Other", "12345678".toCharArray()).publicKey;
        } catch (java.io.IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /** Keys from either program work in both, for all three keys of the drop box. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void webPageAndJavaShareSigningKeys(boolean webKey) throws Exception {
        assumeTrue(!WEB.isEmpty(), "WEB not set");
        String[] key = createSigningKey(webKey);
        assertEquals("Zo\u00eb", SigningKey.read(key[0]).name);
        assertEquals("Zo\u00eb", ApprovedSenders.read(key[1]).name);
        assertEquals("ML-DSA-87+Ed448 (post-quantum)", ApprovedSenders.read(key[1]).description());
        for (KeyKind kind : KeyKind.values()) {
            File cert = file("cert.asc", Fixture.key(kind).armoredPublicKey.getBytes());
            for (int size : new int[] {0, 700_000}) {
                byte[] data = CryptoTest.random(size);
                for (boolean web : new boolean[] {false, true}) {
                    File message = dir.resolve("m").toFile();
                    encryptSigned(web, cert, file("data", data), key[0], PASSPHRASE, message);
                    assertSignedBy(key[1], "Zo\u00eb", message, data);
                }
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void rsopConfirmsOurSignatures(boolean web) throws Exception {
        assumeTrue(!RSOP.isEmpty(), "RSOP not set");
        assumeTrue(!web || !WEB.isEmpty(), "WEB not set");
        File secret = dir.resolve("recipient").toFile();
        try (OutputStream armor = new org.bouncycastle.bcpg.ArmoredOutputStream(new FileOutputStream(secret))) {
            KeyFactory.generate(KeyKind.PQ_HIGH, "Test").encode(armor);
        }
        File cert = dir.resolve("cert").toFile();
        run(secret, cert, RSOP, "extract-cert");
        String[] key = createSigningKey(web);
        byte[] data = CryptoTest.random(200_000);
        File message = dir.resolve("m").toFile();
        encryptSigned(web, cert, file("data", data), key[0], PASSPHRASE, message);
        File clear = dir.resolve("clear").toFile();
        File verified = dir.resolve("verified").toFile();
        run(message, clear, RSOP, "decrypt", "--verify-with=" + file("sender", key[1].getBytes()),
            "--verifications-out=" + verified, secret.getPath());
        assertArrayEquals(data, Files.readAllBytes(clear.toPath()));
        String fingerprint = ApprovedSenders.read(key[1]).fingerprint.replace(" ", "");
        assertTrue(read(verified).toUpperCase().contains(fingerprint), read(verified));

        // Locked private keys have several variants. Another program must understand ours.
        File box = file("box.asc", Fixture.key(KeyKind.PQ_HYBRID).armoredPublicKey.getBytes());
        run(file("data", data), message, RSOP, "encrypt", "--sign-with=" + file("private", key[0].getBytes()),
            "--with-key-password=" + file("pass", PASSPHRASE.getBytes("UTF-8")), box.getPath());
        assertSignedBy(key[1], "Zo\u00eb", message, data);
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void rsopSignsForUs(KeyKind kind) throws Exception {
        assumeTrue(!RSOP.isEmpty(), "RSOP not set");
        File cert = file("cert.asc", Fixture.key(kind).armoredPublicKey.getBytes());
        File profiles = dir.resolve("profiles").toFile();
        run(null, profiles, RSOP, "list-profiles", "generate-key");
        int tried = 0;
        for (String line : Files.readAllLines(profiles.toPath())) {
            File secret = dir.resolve("sender" + tried++).toFile();
            File password = file("password", PASSPHRASE.getBytes("UTF-8"));
            run(null, secret, RSOP, "generate-key", "--profile=" + line.split(":")[0].trim(),
                "--with-key-password=" + password, "Test");
            File sender = dir.resolve("sender.asc").toFile();
            run(secret, sender, RSOP, "extract-cert");
            byte[] data = CryptoTest.random(50_000);
            File message = dir.resolve("m").toFile();
            run(file("data", data), message, RSOP, "encrypt", "--sign-with=" + secret,
                "--with-key-password=" + password, cert.getPath());
            assertSignedBy(read(sender), "Test " + tried, message, data);
            // Our Java program signs with the same key.
            encryptSigned(false, cert, file("data", data), read(secret), PASSPHRASE, message);
            assertSignedBy(read(sender), "Test " + tried, message, data);
        }
        assertTrue(tried > 1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"ed25519", "rsa3072", "nistp256", "nistp384", "nistp521"})
    void gnupgSignsForUsAndConfirmsOurSignatures(String algorithm) throws Exception {
        assumeTrue(new File("/usr/bin/gpg").exists(), "gpg not installed");
        File log = dir.resolve("log").toFile();
        String[] pass = {"gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "secret pass"};
        run(null, log, with(pass, "--quick-generate-key", "Bob <bob@example.org>", algorithm, "sign", "0"));
        File sender = dir.resolve("sender.asc").toFile();
        run(null, sender, "gpg", "--batch", "--armor", "--export", "Bob");
        File secret = dir.resolve("secret.asc").toFile();
        run(null, secret, with(pass, "--armor", "--export-secret-keys", "Bob"));
        assertEquals("Bob", ApprovedSenders.read(read(sender)).name);
        File binary = dir.resolve("sender.gpg").toFile();
        run(null, binary, "gpg", "--batch", "--export", "Bob");
        assertEquals("Bob", ApprovedSenders.read(Files.readAllBytes(binary.toPath())).name);
        assertTrue(ApprovedSenders.read(read(sender)).description().contains("not post-quantum"));

        File cert = file("box.asc", Fixture.key(KeyKind.P521).armoredPublicKey.getBytes());
        run(cert, log, "gpg", "--batch", "--import");
        byte[] data = "line one\nline two \r\nend".repeat(3000).getBytes();
        File message = dir.resolve("m.gpg").toFile();
        for (String mode : List.of("--no-textmode", "--textmode")) {
            run(null, message, with(pass, "--trust-model", "always", "-o", "-", mode, "-u", "Bob", "-r", "Dead drop box",
                "--sign", "--encrypt", file("data.txt", data).getPath()));
            if (mode.equals("--textmode")) {
                // GnuPG itself changes line ends in this mode, so only the signature is compared.
                ApprovedSenders senders = new ApprovedSenders(dir.resolve("box").toFile());
                assertEquals("Bob", new Decryptor(Fixture.KEYS, senders.list())
                    .decrypt(message, OutputStream.nullOutputStream(), 10_000_000).sender);
            } else {
                assertSignedBy(read(sender), "Bob", message, data);
            }
        }

        // The other direction: we sign with Bob's key, and GnuPG checks.
        run(null, log, "gpg", "--batch", "--passphrase", "", "--quick-generate-key", "Reader", "default", "default", "0");
        run(null, cert, "gpg", "--batch", "--armor", "--export", "Reader");
        encryptSigned(false, cert, file("data", data), read(secret), "secret pass", message);
        File clear = dir.resolve("clear").toFile();
        File status = dir.resolve("status").toFile();
        run(null, clear, "gpg", "--batch", "--trust-model", "always", "--status-file", status.getPath(), "--decrypt",
            message.getPath());
        assertArrayEquals(data, Files.readAllBytes(clear.toPath()));
        assertTrue(read(status).contains("GOODSIG"), read(status));
    }

    private static String[] with(String[] first, String... more) {
        List<String> all = new ArrayList<>(Arrays.asList(first));
        all.addAll(Arrays.asList(more));
        return all.toArray(new String[0]);
    }
}
