package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SubmittedKeyTest {
    private static final SigningKey.Created ALICE;
    private static final SigningKey.Created BOB;

    static {
        try {
            ALICE = SigningKey.create("Alice <alice@example.org>", "12345678".toCharArray());
            BOB = SigningKey.create("Bob", "12345678".toCharArray());
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    private Fixture f;

    @BeforeEach
    void create() throws IOException {
        f = new Fixture();
        f.settings.acceptKeys = true;
    }

    @AfterEach
    void stop() throws IOException {
        f.close();
    }

    private HttpResponse<String> put(String path, byte[] body) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(f.url(path))).PUT(HttpRequest.BodyPublishers.ofByteArray(body))
            .build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> form(String path, String name, byte[]... files) throws Exception {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (byte[] file : files) {
            body.write(("--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name + "\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            body.write(file);
            body.write("\r\n".getBytes());
        }
        body.write("--XX--\r\n".getBytes());
        return http.send(HttpRequest.newBuilder(URI.create(f.url(path)))
            .header("Content-Type", "multipart/form-data; boundary=XX").header("Accept", "text/html")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body.toByteArray())).build(),
            HttpResponse.BodyHandlers.ofString());
    }

    private String page() throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(f.url("/"))).build(), HttpResponse.BodyHandlers.ofString())
            .body();
    }

    private static byte[] binary(String armored) throws IOException {
        return new ArmoredInputStream(new ByteArrayInputStream(armored.getBytes())).readAllBytes();
    }

    private static byte[] join(byte[]... parts) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part);
        }
        return out.toByteArray();
    }

    private static String hex(SigningKey.Created key) {
        return key.fingerprint.replace(" ", "");
    }

    private List<String> waiting() throws IOException {
        Path folder = f.output.resolve("Pending_Public_Key");
        return Files.exists(folder) ? Fixture.names(folder) : List.of();
    }

    private void assertNothingKept() throws IOException {
        assertEquals(List.of(), waiting());
        assertEquals(List.of(), Fixture.names(f.root.resolve("data/tmp")));
    }

    @Test
    void keepsPublicKeysForApproval() throws Exception {
        f.start();
        assertTrue(page().contains("action=\"/key\""));
        HttpResponse<String> answer = put("/key/alice.asc",
            ("Hello, here is my key:\n" + ALICE.publicKey + "\nBest regards").getBytes());
        assertEquals(200, answer.statusCode());
        assertTrue(answer.body().contains(ALICE.fingerprint), answer.body());
        assertEquals(200, form("/key", "Bob's key.GPG", binary(BOB.publicKey)).statusCode());
        assertEquals(200, put("/key", binary(BOB.publicKey)).statusCode());
        assertEquals(List.of("Bob's key_" + hex(BOB) + ".gpg", "alice_" + hex(ALICE) + ".asc", "key_" + hex(BOB) + ".asc"),
            waiting());
        String saved = Files.readString(f.output.resolve("Pending_Public_Key/alice_" + hex(ALICE) + ".asc"));
        assertTrue(saved.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assertFalse(saved.contains("regards"), "only the key is kept");
        assertArrayEquals(binary(ALICE.publicKey), binary(saved));

        // Sent again: same answer, one copy.
        assertEquals(answer.body(), put("/key/alice.asc", ALICE.publicKey.getBytes()).body());
        assertEquals(3, waiting().size());
        assertEquals(List.of(), Fixture.names(f.root.resolve("data/tmp")));
        assertTrue(f.events.toString().contains("alice_" + hex(ALICE) + ".asc, waiting for approval"));
        assertFalse(new File(f.data(), "senders").exists(), "nothing is approved by itself");

        PendingKeys pending = new PendingKeys(Fixture.folder(f.output));
        List<PendingKeys.Waiting> list = pending.list();
        assertEquals("Alice", list.get(1).key.name);
        assertEquals(2, pending.delete(BOB.fingerprint));
        assertEquals(1, waiting().size());
        pending.delete(list.get(1));
        assertEquals(List.of(), waiting());
    }

    @Test
    void acceptsOtherKeysThatCanBeApproved() throws Exception {
        f.start();
        String classic = SignatureTest.certificate(SignatureTest.pair(1));
        assertEquals(200, form("/key", "x.key", classic.getBytes()).statusCode());
        assertEquals(200, form("/key", "y.pgp", binary(classic)).statusCode());
        assertEquals(2, waiting().size());
        assertTrue(waiting().get(0).matches("x_[0-9A-F]{40}\\.key"), waiting().get(0));
    }

    @Test
    void refusesAndErasesEverythingElse() throws Exception {
        f.start();
        byte[] key = binary(ALICE.publicKey);
        byte[] damaged = key.clone();
        damaged[key.length / 2] ^= 1;
        org.bouncycastle.openpgp.PGPKeyPair pair = SignatureTest.pair(1);
        List<byte[]> bad = new ArrayList<>(List.of(new byte[0], "hello".getBytes(), CryptoTest.random(5000),
            Fixture.encrypt(KeyKind.PQ_HIGH, "a", ALICE.publicKey.getBytes()), damaged,
            java.util.Arrays.copyOf(key, key.length - 100), join(key, binary(BOB.publicKey)), join(key, "extra".getBytes()),
            (ALICE.publicKey + BOB.publicKey).getBytes(),
            SignatureTest.certificate(pair, HashAlgorithmTags.SHA1, 0, KeyFlags.SIGN_DATA, null, false).getBytes(),
            SignatureTest.certificate(pair, HashAlgorithmTags.SHA512, 60, KeyFlags.SIGN_DATA, null, false).getBytes(),
            SignatureTest.certificate(pair, HashAlgorithmTags.SHA512, 0, KeyFlags.CERTIFY_OTHER, null, false).getBytes()));
        for (int i = 0; i < bad.size(); i++) {
            assertEquals(422, put("/key/a.asc", bad.get(i)).statusCode(), "file " + i);
            assertEquals(422, form("/key", "a.asc", bad.get(i)).statusCode(), "file " + i);
        }
        assertEquals(422, form("/key", "a.asc", key, key).statusCode(), "two files");
        assertEquals(422, form("/key", "a.asc").statusCode(), "no file");
        assertNothingKept();
        for (byte[] secret : List.of(ALICE.privateKey.getBytes(), binary(ALICE.privateKey), join(key, binary(BOB.privateKey)),
            (ALICE.publicKey + ALICE.privateKey).getBytes())) {
            HttpResponse<String> answer = put("/key/a.asc", secret);
            assertEquals(422, answer.statusCode());
            assertTrue(answer.body().contains("PRIVATE"), answer.body());
        }
        assertEquals(413, put("/key/a.asc", new byte[1100 * 1024]).statusCode());
        assertNothingKept();
        // A public key is still no file for the normal upload.
        assertEquals(422, put("/upload/a.asc", ALICE.publicKey.getBytes()).statusCode());
        assertEquals(405, http.send(HttpRequest.newBuilder(URI.create(f.url("/key"))).build(),
            HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    @Test
    void stopsWhenTooManyWait() throws Exception {
        Path folder = Files.createDirectory(f.output.resolve("Pending_Public_Key"));
        for (int i = 1; i < PendingKeys.MAX_WAITING; i++) {
            Files.writeString(folder.resolve(i + ".asc"), "x");
        }
        f.start();
        assertEquals(200, put("/key/a.asc", ALICE.publicKey.getBytes()).statusCode());
        assertEquals(503, put("/key/b.asc", ALICE.publicKey.getBytes()).statusCode());
        assertEquals(200, put("/key/a.asc", ALICE.publicKey.getBytes()).statusCode(), "already there");
        assertEquals(PendingKeys.MAX_WAITING, waiting().size());
        // Files that are no keys are shown, so the owner can delete them.
        PendingKeys.Waiting odd = new PendingKeys(Fixture.folder(f.output)).list().get(0);
        assertNull(odd.key);
        assertFalse(odd.problem.isEmpty());
    }

    @Test
    void refusesOldKindsWithTheReason() throws Exception {
        f.start();
        org.bouncycastle.openpgp.PGPKeyPair old = new org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider()
            .get(4, new java.util.Date(System.currentTimeMillis() - 1000)).generateLegacyEd25519KeyPair();
        String certificate = SignatureTest.certificate(old);
        HttpResponse<String> answer = put("/key/a.asc", certificate.getBytes());
        assertEquals(422, answer.statusCode());
        assertTrue(answer.body().contains("old kind"), answer.body());
        assertNothingKept();
        // Someone who is approved with this key may send it again.
        Fixture.approveLikeEarlierVersions(f.data(), ApprovedSenders.read(certificate), "Old");
        assertEquals(200, put("/key/a.asc", certificate.getBytes()).statusCode());
    }

    @Test
    void offUnlessSwitchedOn() throws Exception {
        assertFalse(new Settings().acceptKeys);
        f.settings.acceptKeys = false;
        f.settings.requireSignature = true;
        f.start();
        assertEquals(404, put("/key/a.asc", ALICE.publicKey.getBytes()).statusCode());
        assertEquals(404, form("/key", "a.asc", ALICE.publicKey.getBytes()).statusCode());
        assertFalse(page().contains("/key\""));
        assertNothingKept();
    }

    @Test
    void needsTheLoginAndKnowsThePrefix() throws Exception {
        f.settings.pathPrefix = "/drop";
        f.settings.requireSignature = true;
        f.start();
        assertTrue(page().contains("action=\"/drop/key\""));
        assertTrue(page().contains("href=\"#key\""));
        assertEquals(200, put("/drop/key/a.asc", ALICE.publicKey.getBytes()).statusCode());
        f.close();
        f.settings.setLogin("alice", "correct horse".toCharArray());
        f.start();
        assertEquals(401, put("/drop/key/b.asc", ALICE.publicKey.getBytes()).statusCode());
        assertEquals(1, waiting().size());
    }

    @Test
    void namesAreSafeAndKeepTheWholeFingerprint() throws Exception {
        String hex = hex(ALICE);
        String[][] names = {{"../../etc/passwd", "passwd_" + hex + ".asc"}, {"CON.asc", "_CON_" + hex + ".asc"},
            {"", "key_" + hex + ".asc"}, {null, "key_" + hex + ".asc"}, {".asc", "asc_" + hex + ".asc"},
            {"C:\\keys\\Zo\u00eb.PGP", "Zo\u00eb_" + hex + ".pgp"}, {"evil.exe", "evil.exe_" + hex + ".asc"},
            {"a\u202egnp.asc", "agnp_" + hex + ".asc"}};
        for (String[] name : names) {
            assertEquals(name[1], PendingKeys.fileName(name[0], ALICE.fingerprint));
        }
        String longest = PendingKeys.fileName("\ud83d\ude00".repeat(200) + ".asc", ALICE.fingerprint);
        assertTrue(longest.endsWith("_" + hex + ".asc"));
        assertTrue(longest.getBytes(StandardCharsets.UTF_8).length <= 150);

        ApprovedSenders senders = new ApprovedSenders(f.data());
        assertThrows(IOException.class, () -> senders.approve(ApprovedSenders.read(ALICE.publicKey), "pending_public_key"));
        // A received file must not take the place of the folder.
        f.start();
        assertEquals(200, put("/upload/x", Fixture.encrypt(KeyKind.PQ_HIGH, "Pending_Public_Key", new byte[3])).statusCode());
        assertEquals(200, put("/key/a.asc", ALICE.publicKey.getBytes()).statusCode());
        assertEquals(List.of("Pending_Public_Key", "_Pending_Public_Key"), Fixture.names(f.output));
    }
}
