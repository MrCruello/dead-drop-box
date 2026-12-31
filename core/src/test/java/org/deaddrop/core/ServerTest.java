package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class ServerTest {
    private Fixture f;
    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @BeforeEach
    void create() throws IOException {
        f = new Fixture();
    }

    @AfterEach
    void stop() throws IOException {
        f.close();
    }

    private HttpResponse<String> get(String path, String... headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(f.url(path)));
        if (headers.length > 0) {
            b.headers(headers);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> put(String name, byte[] body) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(f.url("/upload/" + name)))
            .PUT(HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> form(byte[]... files) throws Exception {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (byte[] file : files) {
            body.write(("--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"up.pgp\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n").getBytes());
            body.write(file);
            body.write("\r\n".getBytes());
        }
        body.write("--XX--\r\n".getBytes());
        return http.send(HttpRequest.newBuilder(URI.create(f.url("/upload")))
            .header("Content-Type", "multipart/form-data; boundary=XX").header("Accept", "text/html")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body.toByteArray())).build(),
            HttpResponse.BodyHandlers.ofString());
    }

    private static byte[] encryptTo(String key) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Encryptor.encrypt(new java.io.ByteArrayInputStream(new byte[400_000]), "a", Encryptor.readKeys(key).get(0), out);
        return out.toByteArray();
    }

    @Test
    void refusesFilesForTheRetiredKeyWithTheReason() throws Exception {
        java.nio.file.Path stored = f.root.resolve("data/keys/key-3.secret");
        org.bouncycastle.openpgp.PGPSecretKeyRing old = Fixture.retiredKey("Dead drop box");
        Files.write(stored, old.getEncoded());
        f.start();
        assertEquals(List.of("1", "2", "4"), f.box.keys().stream().map(k -> k.kind.id).collect(java.util.stream.Collectors.toList()));
        assertEquals(404, get("/keys/3.asc").statusCode());
        assertFalse(get("/").body().contains("Key 3") || get("/").body().contains("keys/3"));
        assertEquals(3, Encryptor.readKeys(get("/keys/all.asc").body()).size());
        String armored = new DropKey(null, old).armoredPublicKey;
        assertFalse(Encryptor.readKeys(armored).get(0).warning.isEmpty());
        byte[] message = encryptTo(armored);
        for (HttpResponse<String> answer : List.of(put("a", message), form(message))) {
            assertEquals(422, answer.statusCode());
            assertTrue(answer.body().contains("encrypted to key 3") && answer.body().contains("key 1, 2 or 4"), answer.body());
        }
        assertEquals(List.of(), f.leftovers());
        assertTrue(f.events.toString().contains("Key 3 (Curve25519) is no longer offered"));
        assertTrue(f.events.toString().contains("encrypted to key 3, which is no longer accepted"));
        assertArrayEquals(old.getEncoded(), Files.readAllBytes(stored), "the old key stays as it is");
        f.box.close();
        KeyVault.eraseAll(f.root.resolve("data/keys").toFile());
        assertEquals(List.of(), Fixture.names(f.root.resolve("data/keys")));
    }

    @Test
    void theP521KeyCanBeSwitchedOff() throws Exception {
        assertTrue(new Settings().offerP521);
        f.start();
        String key = get("/keys/4.asc").body();
        assertTrue(get("/").body().contains("use key 4"));
        byte[] message = encryptTo(key);
        assertEquals(200, put("a", message).statusCode());
        Files.delete(f.output.resolve("a"));
        f.box.close();

        f.settings.offerP521 = false;
        f.start();
        assertEquals(404, get("/keys/4.asc").statusCode());
        assertFalse(get("/").body().contains("P-521") || get("/").body().contains("use key 4"));
        assertEquals(2, Encryptor.readKeys(get("/keys/all.asc").body()).size());
        HttpResponse<String> answer = put("a", message);
        assertEquals(422, answer.statusCode());
        assertTrue(answer.body().contains("encrypted to key 4") && answer.body().contains("key 1 or 2."), answer.body());
        assertEquals(List.of(), f.leftovers());
        f.box.close();

        f.settings.offerP521 = true;
        f.start();
        assertEquals(key, get("/keys/4.asc").body());
        assertEquals(200, put("a", message).statusCode());
    }

    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void acceptsFilesForEachKey(KeyKind kind) throws Exception {
        f.start();
        byte[] data = CryptoTest.random(2_000_000);
        assertEquals(200, put("x.pgp", Fixture.encrypt(kind, "one.bin", data)).statusCode());
        assertEquals(200, form(Fixture.encrypt(kind, "two.bin", data)).statusCode());
        assertEquals(200, form(Fixture.encrypt(kind, "small.bin", new byte[3])).statusCode());
        assertEquals(List.of("one.bin", "small.bin", "two.bin"), f.leftovers());
        assertArrayEquals(data, Files.readAllBytes(f.output.resolve("one.bin")));
        assertArrayEquals(data, Files.readAllBytes(f.output.resolve("two.bin")));
    }

    @Test
    void rejectsAndErasesEverythingElse() throws Exception {
        f.start();
        byte[] good = Fixture.encrypt(KeyKind.PQ_HYBRID, "a.bin", CryptoTest.random(300_000));
        byte[] tampered = good.clone();
        tampered[good.length - 5] ^= 1;
        for (byte[] bad : List.of(new byte[0], "hello".getBytes(), CryptoTest.random(3_000_000), tampered)) {
            assertEquals(422, put("a", bad).statusCode());
            assertEquals(422, form(bad).statusCode());
        }
        assertEquals(422, form(good, good).statusCode(), "two files");
        assertEquals(422, form().statusCode(), "no file");
        assertEquals(List.of(), f.leftovers());
    }

    @Test
    void rejectsEarlyWithoutTheWholeBody() throws Exception {
        f.start();
        try (Socket s = new Socket("127.0.0.1", f.settings.port)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write(("PUT /upload/x HTTP/1.1\r\nHost: a\r\nContent-Length: 400000000\r\n\r\n"
                + "this is plain text").getBytes());
            assertTrue(firstLine(s).contains(" 422 "));
        }
        assertEquals(List.of(), f.leftovers());
    }

    private static String firstLine(Socket s) throws IOException {
        return new java.io.BufferedReader(new java.io.InputStreamReader(s.getInputStream())).readLine();
    }

    @Test
    void enforcesTheSizeLimit() throws Exception {
        f.settings.maxUploadMb = 1;
        f.start();
        byte[] big = Fixture.encrypt(KeyKind.PQ_HYBRID, "a", new byte[1_500_000]);
        assertEquals(413, put("a", big).statusCode());
        assertEquals(413, form(big).statusCode());
        // Chunked, so the size is not announced.
        HttpResponse<String> chunked = http.send(HttpRequest.newBuilder(URI.create(f.url("/upload/a")))
            .PUT(HttpRequest.BodyPublishers.ofInputStream(() -> new java.io.ByteArrayInputStream(big))).build(),
            HttpResponse.BodyHandlers.ofString());
        assertEquals(413, chunked.statusCode());
        assertEquals(List.of(), f.leftovers());
    }

    @Test
    void erasesAbortedUploads() throws Exception {
        f.start();
        byte[] good = Fixture.encrypt(KeyKind.PQ_HIGH, "a", CryptoTest.random(500_000));
        try (Socket s = new Socket("127.0.0.1", f.settings.port)) {
            s.getOutputStream().write(("PUT /upload/x HTTP/1.1\r\nHost: a\r\nContent-Length: " + good.length
                + "\r\n\r\n").getBytes());
            s.getOutputStream().write(good, 0, 300_000);
            for (int i = 0; i < 50 && f.leftovers().isEmpty(); i++) {
                Thread.sleep(50);
            }
            assertEquals(1, f.leftovers().size(), "upload in progress");
        }
        for (int i = 0; i < 100 && !f.leftovers().isEmpty(); i++) {
            Thread.sleep(50);
        }
        assertEquals(List.of(), f.leftovers());
    }

    @Test
    void publishesOnlyPublicKeys() throws Exception {
        f.settings.title = "<b>Box</b>";
        f.start();
        String page = get("/").body();
        String all = get("/keys/all.asc").body();
        for (DropKey key : Fixture.KEYS) {
            assertTrue(page.contains(key.fingerprint));
            assertTrue(page.contains(key.armoredPublicKey.trim()));
            assertEquals(key.armoredPublicKey, get("/keys/" + key.kind.id + ".asc").body());
            assertTrue(all.contains(key.armoredPublicKey));
        }
        assertFalse((page + all).contains("PRIVATE KEY"));
        assertFalse(page.contains("<b>Box"));
        assertEquals(404, get("/keys/3.asc").statusCode());
        assertEquals(404, get("/keys/../keys/key-1.secret").statusCode());
        assertTrue(get("/").headers().firstValue("Content-Security-Policy").isPresent());
    }

    @Test
    void otherPagesMayReadOnlyTheAnswersToUploads() throws Exception {
        f.settings.setLogin("alice", "correct horse".toCharArray());
        f.start();
        String allow = "Access-Control-Allow-Origin";
        for (String path : List.of("/upload/", "/key/", "/", "/keys/all.asc", "/uploads")) {
            boolean upload = path.equals("/upload/") || path.equals("/key/");
            HttpResponse<String> asked = http.send(HttpRequest.newBuilder(URI.create(f.url(path)))
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(upload ? 200 : 401, asked.statusCode(), path);
            assertEquals(upload, asked.headers().firstValue(allow).isPresent(), path);
            assertEquals("", upload ? asked.body() : "");
            HttpResponse<String> got = get(path);
            assertEquals(401, got.statusCode());
            assertEquals(upload, got.headers().firstValue(allow).isPresent(), path);
            assertTrue(got.headers().firstValue("Access-Control-Allow-Credentials").isEmpty());
        }
    }

    @Test
    void loginProtectsEverything() throws Exception {
        f.settings.setLogin("alice", "correct horse".toCharArray());
        f.start();
        for (String path : List.of("/", "/keys/all.asc", "/upload", "/nothing")) {
            assertEquals(401, get(path).statusCode(), path);
        }
        assertEquals(401, put("a", Fixture.encrypt(KeyKind.PQ_HYBRID, "a", new byte[9])).statusCode());
        String good = "Basic " + Base64.getEncoder().encodeToString("alice:correct horse".getBytes());
        assertEquals(200, get("/", "Authorization", good).statusCode());
        assertEquals(List.of(), f.leftovers());
    }

    @Test
    void forwardedAddressCountsOnlyFromTrustedGateways() throws Exception {
        f.settings.setLogin("alice", "correct horse".toCharArray());
        f.start();
        // Sender-supplied entries come before the one added by the gateway and must not help an attacker.
        int last = 0;
        for (int i = 0; i <= LoginGuard.MAX_FAILURES; i++) {
            last = get("/", "Authorization", "Basic eDp5", "X-Forwarded-For", "1.1.1." + i + ", 9.9.9.9").statusCode();
        }
        assertEquals(429, last);
        assertEquals(401, get("/", "Authorization", "Basic eDp5", "X-Forwarded-For", "8.8.8.8").statusCode());
        f.close();

        f.settings.trustedProxies = "";
        f.start();
        for (int i = 0; i <= LoginGuard.MAX_FAILURES; i++) {
            last = get("/", "Authorization", "Basic eDp5", "X-Forwarded-For", "1.1.1." + i).statusCode();
        }
        assertEquals(429, last);
    }

    @Test
    void worksWithAndWithoutTheGatewayPrefix() throws Exception {
        f.settings.pathPrefix = "/drop";
        f.start();
        assertTrue(get("/drop/").body().contains("action=\"/drop/upload\""));
        assertEquals(200, get("/").statusCode());
        assertEquals("/drop/", get("/drop").headers().firstValue("Location").orElse(""));
        assertEquals(200, http.send(HttpRequest.newBuilder(URI.create(f.url("/drop/upload/a%20b.pgp")))
            .PUT(HttpRequest.BodyPublishers.ofByteArray(Fixture.encrypt(KeyKind.P521, "", new byte[5]))).build(),
            HttpResponse.BodyHandlers.ofString()).statusCode());
        assertEquals(1, f.leftovers().size());
    }

    @Test
    void parallelUploadsAreBoundedNotLost() throws Exception {
        f.start();
        List<CompletableFuture<Integer>> all = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            byte[] body = Fixture.encrypt(KeyKind.PQ_HYBRID, "f" + i, CryptoTest.random(200_000));
            all.add(http.sendAsync(HttpRequest.newBuilder(URI.create(f.url("/upload/f")))
                .PUT(HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString())
                .thenApply(HttpResponse::statusCode));
        }
        int ok = 0;
        for (CompletableFuture<Integer> r : all) {
            int code = r.get();
            assertTrue(code == 200 || code == 503, "status " + code);
            ok += code == 200 ? 1 : 0;
        }
        assertTrue(ok >= 1);
        assertEquals(ok, f.leftovers().size());
        // Every slot must have been returned.
        for (int i = 0; i < DropServer.MAX_UPLOADS + 1; i++) {
            assertEquals(200, put("g", Fixture.encrypt(KeyKind.PQ_HYBRID, "g" + i, new byte[10])).statusCode());
        }
    }

    @Test
    void malformedHttpIsAnswered() throws Exception {
        f.start();
        try (Socket s = new Socket("127.0.0.1", f.settings.port)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write("GET / HTTP/1.1\r\nHost: a\r\nX: ".getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().write("y".repeat(20_000).getBytes());
            s.getOutputStream().write("\r\n\r\n".getBytes());
            assertTrue(firstLine(s).contains(" 400 "));
        }
        assertEquals(400, rawStatus("PUT /upload/%zz HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"));
        assertEquals(200, get("/").statusCode());
    }

    private int rawStatus(String request) throws IOException {
        try (Socket s = new Socket("127.0.0.1", f.settings.port)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write(request.getBytes());
            return Integer.parseInt(firstLine(s).split(" ")[1]);
        }
    }

    @Test
    void secondInstanceIsRefused() throws Exception {
        f.start();
        assertThrows(IOException.class, () -> DropBox.start(f.data(), Fixture.PLAIN, f.settings, Fixture.folder(f.output), m -> { }));
        assertEquals(200, get("/").statusCode());
    }

    @Test
    void failedStorageIsReportedAndErased() throws Exception {
        f.start();
        Files.delete(f.output);
        assertEquals(500, put("a", Fixture.encrypt(KeyKind.PQ_HYBRID, "a", new byte[9])).statusCode());
        assertEquals(List.of(), Fixture.names(f.root.resolve("data/tmp")));
    }
}
