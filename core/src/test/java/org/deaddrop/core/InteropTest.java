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
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Checks encryption against independent OpenPGP implementations. */
class InteropTest extends Interop {
    /** Encrypts with either of our two implementations. */
    private void encrypt(boolean web, File cert, File data, String name, File message) throws Exception {
        if (web) {
            run(null, dir.resolve("node").toFile(), "node", WEB + "/test/encrypt-file.mjs", cert.getPath(),
                data.getPath(), message.getPath(),
                java.net.URLEncoder.encode(name, "UTF-8").replace("+", "%20"));
            return;
        }
        try (InputStream in = new FileInputStream(data); OutputStream out = new FileOutputStream(message)) {
            Encryptor.encrypt(in, name, Encryptor.readKeys(new String(Files.readAllBytes(cert.toPath()))).get(0), out);
        }
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void webPageEncryptsForUs(KeyKind kind) throws Exception {
        assumeTrue(!WEB.isEmpty(), "WEB not set");
        File cert = file("cert.asc", Fixture.key(kind).armoredPublicKey.getBytes());
        // With the 13 octets in front of the content, 262131 fills a chunk exactly.
        for (int size : new int[] {0, 1, 3, 262_130, 262_131, 262_132, 1_000_000}) {
            byte[] data = CryptoTest.random(size);
            File message = dir.resolve("m").toFile();
            encrypt(true, cert, file("data", data), "a", message);
            assertDecrypts(message, data, kind);
        }
        File message = dir.resolve("m").toFile();
        String name = "Zo\u00eb \u6587\u4ef6 " + "x".repeat(200) + ".pdf";
        encrypt(true, cert, file("data", new byte[5]), name, message);
        String received = new Decryptor(Fixture.KEYS).decrypt(message, OutputStream.nullOutputStream(), 100).fileName;
        assertTrue(received.startsWith("Zo\u00eb \u6587\u4ef6 xx") && received.endsWith("x.pdf"), received);
        assertEquals(150, received.getBytes("UTF-8").length);
    }

    @ParameterizedTest
    @ValueSource(strings = {"java nistp521/ecdsa nistp521", "web nistp521/ecdsa nistp521", "java ed25519 cv25519", "web ed25519 cv25519"})
    void gnupgReadsWhatWeEncryptToItsOwnKey(String kind) throws Exception {
        boolean web = kind.startsWith("web");
        String[] algorithm = {kind.split(" ")[1], kind.split(" ")[2]};
        assumeTrue(new File("/usr/bin/gpg").exists(), "gpg not installed");
        assumeTrue(!web || !WEB.isEmpty(), "WEB not set");
        File cert = dir.resolve("cert").toFile();
        run(null, cert, "gpg", "--batch", "--passphrase", "", "--quick-generate-key", "Test", algorithm[0], "default", "0");
        String fingerprint = "";
        run(null, cert, "gpg", "--batch", "--with-colons", "--list-keys");
        for (String line : Files.readAllLines(cert.toPath())) {
            fingerprint = line.startsWith("fpr") && fingerprint.isEmpty() ? line.split(":")[9] : fingerprint;
        }
        run(null, cert, "gpg", "--batch", "--passphrase", "", "--quick-add-key", fingerprint, algorithm[1], "encr", "0");
        run(null, cert, "gpg", "--batch", "--armor", "--export");
        for (int size : new int[] {0, 700_000}) {
            byte[] data = CryptoTest.random(size);
            File message = dir.resolve("m").toFile();
            encrypt(web, cert, file("data", data), "a", message);
            File clear = dir.resolve("clear").toFile();
            run(null, clear, "gpg", "--batch", "--decrypt", message.getPath());
            assertArrayEquals(data, Files.readAllBytes(clear.toPath()));
        }
    }

    private void assertDecrypts(File message, byte[] data, KeyKind kind) throws Exception {
        byte[] prefix = Files2.readPrefix(message, MessageInspector.PREFIX_LIMIT);
        assertEquals(MessageInspector.Verdict.ACCEPT, new MessageInspector(Fixture.KEYS).inspect(prefix, true));
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        assertEquals(kind, new Decryptor(Fixture.KEYS).decrypt(message, out, 10_000_000).kind);
        assertArrayEquals(data, out.toByteArray());
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void rsopEncryptsForUs(KeyKind kind) throws Exception {
        assumeTrue(!RSOP.isEmpty(), "RSOP not set");
        byte[] data = CryptoTest.random(50_000);
        File cert = file("cert.asc", Fixture.key(kind).armoredPublicKey.getBytes());
        for (String armor : List.of("", "--no-armor")) {
            List<String> command = new ArrayList<>(List.of(RSOP, "encrypt"));
            if (!armor.isEmpty()) {
                command.add(armor);
            }
            command.add(cert.getPath());
            File message = dir.resolve("m").toFile();
            run(file("data", data), message, command.toArray(new String[0]));
            assertDecrypts(message, data, kind);
        }
    }

    @ParameterizedTest
    @EnumSource(value = KeyKind.class)
    void rsopReadsWhatOurToolEncrypts(KeyKind kind) throws Exception {
        assumeTrue(!RSOP.isEmpty(), "RSOP not set");
        File secret = dir.resolve("key").toFile();
        if (kind == KeyKind.PQ_HIGH) {
            // rsop can use this key type but has no profile to generate it.
            try (OutputStream armor = new org.bouncycastle.bcpg.ArmoredOutputStream(new FileOutputStream(secret))) {
                KeyFactory.generate(kind, "Test").encode(armor);
            }
            readBack(secret);
            return;
        }
        String profile = "";
        run(null, dir.resolve("profiles").toFile(), RSOP, "list-profiles", "generate-key");
        for (String line : Files.readAllLines(dir.resolve("profiles"))) {
            String text = line.toLowerCase();
            boolean match = text.startsWith(kind == KeyKind.PQ_HYBRID ? "security:" : "default:");
            if (match && profile.isEmpty()) {
                profile = line.split(":")[0].trim();
            }
        }
        assumeTrue(!profile.isEmpty(), "no matching profile in " + Files.readAllLines(dir.resolve("profiles")));
        run(null, secret, RSOP, "generate-key", "--profile=" + profile, "Test");
        readBack(secret);
    }

    private void readBack(File secret) throws Exception {
        File cert = dir.resolve("cert").toFile();
        run(secret, cert, RSOP, "extract-cert");
        byte[] data = CryptoTest.random(200_000);
        for (boolean web : WEB.isEmpty() ? new boolean[] {false} : new boolean[] {false, true}) {
            File message = dir.resolve("m").toFile();
            encrypt(web, cert, file("data", data), "a", message);
            File clear = dir.resolve("clear").toFile();
            run(message, clear, RSOP, "decrypt", secret.getPath());
            assertArrayEquals(data, Files.readAllBytes(clear.toPath()));
        }
    }

    @Test
    void gnupgEncryptsForKeyFour() throws Exception {
        assumeTrue(new File("/usr/bin/gpg").exists(), "gpg not installed");
        byte[] data = "compressible ".repeat(9000).getBytes();
        File out = dir.resolve("log").toFile();
        run(file("k.asc", Fixture.key(KeyKind.P521).armoredPublicKey.getBytes()), out, "gpg", "--batch", "--import");
        File message = dir.resolve("m.gpg").toFile();
        for (String recipient : List.of("--recipient", "--hidden-recipient")) {
            run(null, message, "gpg", "--batch", "--yes", "--trust-model", "always", "-o", "-", recipient,
                "Dead drop box", "--encrypt", file("data.txt", data).getPath());
            assertDecrypts(message, data, KeyKind.P521);
        }
    }
}
