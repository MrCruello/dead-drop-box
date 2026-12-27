package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Checks against independent OpenPGP implementations. Set RSOP to the path of rsop 0.14 or later. */
class InteropTest {
    private static final String RSOP = System.getProperty("deaddrop.rsop", "");

    @TempDir
    Path dir;

    private void run(File in, File out, String... command) throws Exception {
        File err = dir.resolve("err").toFile();
        ProcessBuilder b = new ProcessBuilder(command).redirectError(err);
        b.environment().put("GNUPGHOME", dir.toString());
        b.redirectInput(in == null ? new File("/dev/null") : in).redirectOutput(out);
        Process p = b.start();
        assertTrue(p.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, p.exitValue(), () -> {
            try {
                return Arrays.toString(command) + new String(Files.readAllBytes(err.toPath()));
            } catch (java.io.IOException e) {
                return e.toString();
            }
        });
    }

    private File file(String name, byte[] data) throws Exception {
        return Files.write(dir.resolve(name), data).toFile();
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
        File message = dir.resolve("m").toFile();
        try (OutputStream out = new FileOutputStream(message)) {
            Encryptor.encrypt(new ByteArrayInputStream(data), "a",
                Encryptor.readKeys(new String(Files.readAllBytes(cert.toPath()))).get(0), out);
        }
        File clear = dir.resolve("clear").toFile();
        run(message, clear, RSOP, "decrypt", secret.getPath());
        assertArrayEquals(data, Files.readAllBytes(clear.toPath()));
    }

    @Test
    void gnupgEncryptsForKeyThree() throws Exception {
        assumeTrue(new File("/usr/bin/gpg").exists(), "gpg not installed");
        byte[] data = "compressible ".repeat(9000).getBytes();
        File out = dir.resolve("log").toFile();
        run(file("k.asc", Fixture.key(KeyKind.CURVE25519).armoredPublicKey.getBytes()), out, "gpg", "--batch", "--import");
        File message = dir.resolve("m.gpg").toFile();
        for (String recipient : List.of("--recipient", "--hidden-recipient")) {
            run(null, message, "gpg", "--batch", "--yes", "--trust-model", "always", "-o", "-", recipient,
                "Dead drop box", "--encrypt", file("data.txt", data).getPath());
            assertDecrypts(message, data, KeyKind.CURVE25519);
        }
    }
}
