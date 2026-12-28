package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Downloads of the apps for senders. The files are stand-ins that core/build.gradle generates. */
class DownloadTest {
    private static final String BIG = "/apps/DeadDropEncrypt-portable.zip";
    private Fixture f;
    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @BeforeEach
    void create() throws IOException {
        f = new Fixture();
    }

    @AfterEach
    void stop() throws IOException {
        f.close();
        DropServer.idleSeconds = 60;
    }

    private HttpResponse<byte[]> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(f.url(path))).build(),
            HttpResponse.BodyHandlers.ofByteArray());
    }

    private String page() throws Exception {
        return new String(get(f.settings.pathPrefix + "/").body());
    }

    private static String sha256(byte[] data) throws Exception {
        StringBuilder hex = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(data)) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    /** Asks for the big file but reads only the headers. */
    private Socket begin(String path) throws IOException {
        Socket s = new Socket();
        s.setReceiveBufferSize(32 * 1024);
        s.connect(new java.net.InetSocketAddress("127.0.0.1", f.settings.port));
        s.setSoTimeout(20_000);
        s.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: a\r\n\r\n").getBytes());
        StringBuilder head = new StringBuilder();
        while (head.indexOf("\r\n\r\n") < 0) {
            int c = s.getInputStream().read();
            assertTrue(c >= 0, head.toString());
            head.append((char) c);
        }
        assertTrue(head.toString().startsWith("HTTP/1.1 200 "), head.toString());
        return s;
    }

    @Test
    void everyAppArrivesUnchanged() throws Exception {
        for (String prefix : List.of("", "/drop")) {
            f.settings.pathPrefix = prefix;
            f.start();
            List<SenderApps.App> apps = SenderApps.builtIn();
            assertEquals(4, apps.size());
            for (SenderApps.App app : apps) {
                String path = prefix + "/apps/" + app.name;
                assertTrue(page().contains("href=\"" + path + "\""));
                assertTrue(page().contains(app.sha256));
                HttpResponse<byte[]> answer = get(path);
                assertEquals(200, answer.statusCode());
                assertEquals(app.sha256, sha256(answer.body()));
                // Nothing may ever run from the server's own address.
                assertEquals("attachment; filename=\"" + app.name + "\"",
                    answer.headers().firstValue("Content-Disposition").orElse(""));
                assertFalse(answer.headers().firstValue("Content-Type").orElse("").contains("html"));
                assertEquals("nosniff", answer.headers().firstValue("X-Content-Type-Options").orElse(""));

                HttpResponse<byte[]> head = http.send(HttpRequest.newBuilder(URI.create(f.url(path)))
                    .method("HEAD", HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofByteArray());
                assertEquals("" + app.size, head.headers().firstValue("Content-Length").orElse(""));
                assertEquals(0, head.body().length);
            }
            f.close();
        }
    }

    @Test
    void onlyTheListedNamesExist() throws Exception {
        f.start();
        for (String path : List.of("/apps/", "/apps", "/apps/index.txt", "/apps/../index.txt",
            "/apps/%2e%2e/keys/key-1.secret", "/apps/DeadDropEncrypt.html/", "/apps//DeadDropEncrypt.html")) {
            try (Socket s = new Socket("127.0.0.1", f.settings.port)) {
                s.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").getBytes());
                assertTrue(new String(s.getInputStream().readNBytes(13)).startsWith("HTTP/1.1 404"), path);
            }
        }
        assertEquals(405, http.send(HttpRequest.newBuilder(URI.create(f.url("/apps/DeadDropEncrypt.html")))
            .DELETE().build(), HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    @Test
    void canBeSwitchedOff() throws Exception {
        f.settings.offerApps = false;
        f.start();
        assertFalse(page().contains("/apps/"));
        assertTrue(page().contains("2. Upload"));
        assertEquals(404, get(BIG).statusCode());
    }

    @Test
    void needsTheLogin() throws Exception {
        f.settings.setLogin("alice", "correct horse".toCharArray());
        f.start();
        assertEquals(401, get(BIG).statusCode());
        HttpResponse<byte[]> answer = http.send(HttpRequest.newBuilder(URI.create(f.url(BIG))).header("Authorization",
            "Basic " + java.util.Base64.getEncoder().encodeToString("alice:correct horse".getBytes())).build(),
            HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, answer.statusCode());
        assertEquals(24_000_000, answer.body().length);
    }

    @Test
    void waitingDownloadsAreBoundedAndBlockNobody() throws Exception {
        f.start();
        List<Socket> open = new ArrayList<>();
        try {
            for (int i = 0; i < DropServer.MAX_DOWNLOADS; i++) {
                open.add(begin(BIG));
            }
            assertEquals(503, get(BIG).statusCode());
            // More downloads are waiting than there are worker threads, yet uploads go on.
            byte[] message = Fixture.encrypt(KeyKind.PQ_HYBRID, "a.bin", CryptoTest.random(1_000_000));
            assertEquals(200, http.send(HttpRequest.newBuilder(URI.create(f.url("/upload/a")))
                .PUT(HttpRequest.BodyPublishers.ofByteArray(message)).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
        } finally {
            for (Socket s : open) {
                s.close();
            }
        }
        // Aborted downloads give their slots back.
        for (int i = 0; i < 100 && get("/apps/DeadDropEncrypt.html").statusCode() != 200; i++) {
            Thread.sleep(50);
        }
        for (int i = 0; i < 2 * DropServer.MAX_DOWNLOADS; i++) {
            assertEquals(200, get("/apps/DeadDropEncrypt.html").statusCode());
        }
    }

    @Test
    void slowDownloadsFinishButStalledOnesEnd() throws Exception {
        DropServer.idleSeconds = 1;
        f.start();
        try (Socket slow = begin(BIG); Socket stalled = begin(BIG)) {
            InputStream in = slow.getInputStream();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[1_000_000];
            long started = System.nanoTime();
            for (int i = 0; i < 24; i++) {
                new DataInputStream(in).readFully(buffer);
                digest.update(buffer);
                Thread.sleep(150);
            }
            assertTrue(System.nanoTime() - started > 3_000_000_000L);
            assertEquals(-1, in.read());
            StringBuilder hex = new StringBuilder();
            for (byte b : digest.digest()) {
                hex.append(String.format("%02x", b));
            }
            assertTrue(page().contains(hex));
            // By now the other one has been cut off, so less than the whole file is left to read.
            long rest = 0;
            try {
                for (int n = 0; n >= 0; n = stalled.getInputStream().read(buffer)) {
                    rest += n;
                }
            } catch (IOException e) {
                // Reset by the server, which is just as good.
            }
            assertTrue(rest < 24_000_000, "" + rest);
        }
    }
}
