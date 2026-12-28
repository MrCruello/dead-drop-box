package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.deaddrop.core.Courier.Answer;
import org.deaddrop.core.Courier.Login;
import org.deaddrop.core.Courier.Status;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class DeliveryTest {
    private static SigningKey alice;
    private static final Courier.Progress QUIET = (done, total) -> { };

    @BeforeAll
    static void createKey() throws Exception {
        alice = SigningKey.read(SigningKey.create("Zo\u00eb / ACME", "12345678".toCharArray()).privateKey);
    }

    private static Answer file(String address, byte[] content, Login login) {
        return Courier.find().sendFile(address, () -> new ByteArrayInputStream(content), content.length, login, QUIET);
    }

    private static Answer check(Status status, String text, Answer answer) {
        assertEquals(status, answer.status, answer.message);
        assertTrue(answer.message.contains(text), answer.message);
        return answer;
    }

    // ---- The address in the key

    private static String armor(byte[] key) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ArmoredOutputStream armor = new ArmoredOutputStream(out)) {
            armor.write(key);
        }
        return out.toString();
    }

    private static PGPPublicKeyRing named(KeyKind kind, String name) throws Exception {
        return KeyFactory.generate(kind, name).toCertificate();
    }

    private static List<String> addresses(String keys) throws Exception {
        List<String> all = new ArrayList<>();
        for (Encryptor.Recipient r : Encryptor.readKeys(keys)) {
            all.add(String.valueOf(r.address));
        }
        String web = System.getProperty("deaddrop.web");
        assumeFalse(web == null || web.isEmpty(), "needs the web page's code");
        File file = File.createTempFile("keys", ".asc");
        Files.write(file.toPath(), keys.getBytes(StandardCharsets.UTF_8));
        Process node = new ProcessBuilder("node", web + "/test/read-address.mjs", file.getPath())
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        assertEquals(String.join("\n", all), new String(node.getInputStream().readAllBytes()).trim(), "Java and web page agree");
        return all;
    }

    @Test
    void keysOfEveryKindCarryTheAddress() throws Exception {
        String[] urls = {"https://drop.example.org", "http://192.0.2.7:8080/a/b", "http://abcdefghij234567.onion/box/"};
        StringBuilder keys = new StringBuilder();
        for (KeyKind kind : KeyKind.values()) {
            Settings s = new Settings();
            s.publicUrl = urls[kind.ordinal()];
            keys.append(armor(named(kind, s.validate().keyName()).getEncoded()));
        }
        assertEquals(Arrays.asList("https://drop.example.org", "http://192.0.2.7:8080/a/b",
            "http://abcdefghij234567.onion/box"), addresses(keys.toString()));
    }

    @Test
    void otherNamesGiveNoAddress() throws Exception {
        StringBuilder keys = new StringBuilder();
        String[] names = {"Dead drop box", "dead drop box (https://a.example)", "Dead drop box (https://a.example) ",
            "Dead drop box (https://me@a.example)", "Dead drop box (https://a.example/?q=1)", "Dead drop box (ftp://a.example)",
            "Dead drop box (https://a.example:99999)", "Dead drop box (https://a.example\n)", "Dead drop box (https://b\u00fccher.example)"};
        for (String name : names) {
            assertNull(DropAddress.fromKeyName(name), name);
            keys.append(armor(named(KeyKind.CURVE25519, name).getEncoded()));
        }
        assertTrue(addresses(keys.toString()).stream().allMatch("null"::equals));
    }

    @Test
    void namesTheKeyDidNotSignAreIgnored() throws Exception {
        PGPPublicKeyRing ring = named(KeyKind.CURVE25519, "Dead drop box (https://good.example)");
        PGPPublicKey key = ring.getPublicKey();
        PGPSignature real = key.getSignaturesForID("Dead drop box (https://good.example)").next();
        PGPPublicKey forged = PGPPublicKey.addCertification(key, "Dead drop box (https://evil.example)", real);
        assertEquals(Arrays.asList("https://good.example"),
            addresses(armor(PGPPublicKeyRing.insertPublicKey(ring, forged).getEncoded())));
        PGPPublicKey only = PGPPublicKey.removeCertification(forged, "Dead drop box (https://good.example)");
        // The web page refuses a key without any valid name altogether.
        assertNull(Encryptor.readKeys(armor(PGPPublicKeyRing.insertPublicKey(ring, only).getEncoded())).get(0).address);
    }

    @Test
    void warnsAboutPlainConnectionsOnly() {
        assertTrue(DropAddress.isExposed("http://drop.example.org/a"));
        assertFalse(DropAddress.isExposed("https://drop.example.org"));
        assertFalse(DropAddress.isExposed("http://abc.onion"));
        assertFalse(DropAddress.isExposed("http://127.0.0.1:8080"));
    }

    // ---- The real drop box

    @Test
    void sendsFilesAndReportsRefusals() throws Exception {
        try (Fixture f = new Fixture()) {
            f.settings.maxUploadMb = 1;
            f.settings.pathPrefix = "/drop";
            f.start();
            String address = f.url("/drop");
            byte[] data = new byte[900_000];
            new Random(1).nextBytes(data);
            check(Status.ACCEPTED, "accepted the file", file(address, Fixture.encrypt(KeyKind.PQ_HIGH, "Zo\u00eb.bin", data), null));
            assertArrayEquals(data, Files.readAllBytes(f.output.resolve("Zo\u00eb.bin")));
            check(Status.NOT_ACCEPTED, "It says: Rejected", file(address, "plain".getBytes(), null));
            check(Status.NOT_ACCEPTED, "too large", file(address, new byte[30_000_000], null));
            check(Status.NOT_ACCEPTED, "does not take public keys", Courier.find().sendPublicKey(address, alice, null));
            assertEquals(List.of("Zo\u00eb.bin"), f.leftovers());
        }
    }

    @Test
    void sendsOnlyThePublicKey() throws Exception {
        assertFalse(alice.publicKey().contains("PRIVATE"));
        try (Fixture f = new Fixture()) {
            f.settings.acceptKeys = true;
            f.start();
            check(Status.ACCEPTED, alice.fingerprint, Courier.find().sendPublicKey(f.url(""), alice, null));
            List<String> waiting = Fixture.names(f.output.resolve(PendingKeys.FOLDER));
            assertEquals(1, waiting.size());
            assertTrue(waiting.get(0).endsWith("ACME public key_" + alice.fingerprint.replace(" ", "") + ".asc"), waiting.get(0));
        }
    }

    @Test
    void asksForTheLogin() throws Exception {
        try (Fixture f = new Fixture()) {
            f.settings.username = "zo\u00eb";
            f.settings.passwordHash = PasswordHash.create("p\u00e4ss:word".toCharArray());
            f.start();
            byte[] message = Fixture.encrypt(KeyKind.CURVE25519, "a.txt", "hello".getBytes());
            check(Status.LOGIN_NEEDED, "asks for", file(f.url(""), message, null));
            check(Status.LOGIN_NEEDED, "wrong", file(f.url(""), message, new Login("zo\u00eb", "no".toCharArray())));
            assertEquals(List.of(), f.leftovers());
            check(Status.ACCEPTED, "", file(f.url(""), message, new Login("zo\u00eb", "p\u00e4ss:word".toCharArray())));
        }
    }

    // ---- Servers that are not a drop box

    /** Answers the first request on each connection with the next text. "-" closes without an answer. */
    private static final class Fake implements AutoCloseable {
        final ServerSocket server;
        final List<String> requests = new CopyOnWriteArrayList<>();
        final String address;

        Fake(String... answers) throws IOException {
            server = new ServerSocket(0, 9, InetAddress.getLoopbackAddress());
            address = "http://127.0.0.1:" + server.getLocalPort();
            Thread thread = new Thread(() -> {
                for (String answer : answers) {
                    try (Socket s = server.accept()) {
                        requests.add(serve(s, answer));
                    } catch (IOException e) {
                        requests.add(e.toString());
                    }
                }
            });
            thread.setDaemon(true);
            thread.start();
        }

        static String serve(Socket s, String answer) throws IOException {
            InputStream in = s.getInputStream();
            StringBuilder head = new StringBuilder();
            while (head.indexOf("\r\n\r\n") < 0) {
                head.append((char) in.read());
            }
            if (head.toString().contains("Expect:")) {
                s.getOutputStream().write("HTTP/1.1 100 Continue\r\n\r\n".getBytes());
                int length = Integer.parseInt(head.toString().replaceAll("(?s).*Content-Length: ([0-9]+).*", "$1"));
                in.readNBytes(answer.equals("-") ? length / 2 : length);
            }
            if (!answer.startsWith("-")) {
                s.getOutputStream().write(answer.getBytes(StandardCharsets.UTF_8));
            }
            return head.toString();
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }

    private static final String READY = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 20\r\n\r\n";

    private static Answer fake(String... answers) throws IOException {
        try (Fake fake = new Fake(answers)) {
            // Far more than fits into the buffers of the system.
            return file(fake.address, new byte[40_000_000], null);
        }
    }

    @Test
    void onlyADropBoxCanConfirm() throws Exception {
        check(Status.UNKNOWN, "does not come from a drop box", fake("HTTP/1.1 200 OK\r\n\r\n"));
        check(Status.UNKNOWN, "does not come from a drop box", fake(READY, "HTTP/1.1 200 OK\r\n\r\n<html>Received: login"));
        check(Status.ACCEPTED, "", fake(READY, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nRecei\r\n6;x\r\nved: x\r\n0\r\n\r\n"));
        check(Status.NOT_ACCEPTED, "another address, https://evil.example/", fake("HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\n\r\n"));
        check(Status.NOT_ACCEPTED, "another address", fake(READY, "HTTP/1.1 307 Moved\r\nLocation: /x\r\n\r\n"));
        check(Status.NOT_ACCEPTED, "no drop box at this address", fake("HTTP/1.1 404 Not Found\r\n\r\n"));
        check(Status.NOT_ACCEPTED, "Wait a minute", fake("HTTP/1.1 429 Slow\r\n\r\n"));
        check(Status.NOT_ACCEPTED, "code 503. It says: Busy: a b", fake(READY, "HTTP/1.1 503 Busy\r\n\r\nBusy: a\u0007\u202e\nb"));
        check(Status.NOT_ACCEPTED, "does not speak HTTP", fake("SSH-2.0-x\r\n\r\n"));
        check(Status.NOT_ACCEPTED, "code 502", fake("HTTP/1.1 502 Bad Gateway\r\n\r\n"));
        try (Fake fake = new Fake(READY, "HTTP/1.1 200 OK\r\n\r\nReceived: 0000 1111")) {
            check(Status.UNKNOWN, "different key", Courier.find().sendPublicKey(fake.address, alice, null));
            assertTrue(fake.requests.get(1).startsWith("PUT /key/Zo%C3%AB%20%2F%20ACME%20public%20key.asc HTTP/1.1\r\n"));
        }
    }

    @Test
    void tellsWhetherABrokenConnectionLostTheFile() throws Exception {
        check(Status.NOT_ACCEPTED, "Not sent", fake(READY, "-"));
        check(Status.UNKNOWN, "no answer came back", fake(READY, "-all"));
        check(Status.NOT_ACCEPTED, "Not sent", file("http://127.0.0.1:1", new byte[9], null));
        check(Status.NOT_ACCEPTED, "secure connection failed", fakeTls());
    }

    private static Answer fakeTls() throws IOException {
        try (ServerSocket server = new ServerSocket(0, 9, InetAddress.getLoopbackAddress())) {
            Thread thread = new Thread(() -> {
                try (Socket s = server.accept()) {
                    s.getInputStream().read();
                    s.getOutputStream().write("HTTP/1.1 400 no TLS here\r\n\r\n".getBytes());
                } catch (IOException e) {
                    // The client gave up.
                }
            });
            thread.start();
            return file("https://127.0.0.1:" + server.getLocalPort(), new byte[9], null);
        }
    }

    @Test
    void changedFilesAndStoppingEndTheDelivery() throws Exception {
        try (Fixture f = new Fixture()) {
            f.start();
            check(Status.NOT_ACCEPTED, "changed", Courier.find().sendFile(f.url(""), () -> new ByteArrayInputStream(new byte[5]), 9, null, QUIET));
            check(Status.NOT_ACCEPTED, "changed", Courier.find().sendFile(f.url(""), () -> new ByteArrayInputStream(new byte[9]), 5, null, QUIET));
            Courier courier = Courier.find();
            check(Status.NOT_ACCEPTED, "You stopped it", courier.sendFile(f.url(""),
                () -> new ByteArrayInputStream(new byte[9_000_000]), 9_000_000, null, (done, total) -> courier.stop()));
            for (int i = 0; i < 100 && !f.leftovers().isEmpty(); i++) {
                Thread.sleep(50);
            }
            assertEquals(List.of(), f.leftovers());
        }
    }

    // ---- Tor

    private static Answer throughTor(int port) throws Exception {
        java.lang.reflect.Field ports = Courier.find().getClass().getDeclaredField("torPorts");
        ports.setAccessible(true);
        Object before = ports.get(null);
        ports.set(null, new int[] {1, port});
        try {
            return file("http://abcdefghij234567.onion/box", new byte[5_000], null);
        } finally {
            ports.set(null, before);
        }
    }

    @Test
    void onionAddressesGoToTorByName() throws Exception {
        check(Status.NOT_ACCEPTED, "Start Tor", throughTor(2));
        List<String> asked = new CopyOnWriteArrayList<>();
        String[] answers = {READY, "HTTP/1.1 200 OK\r\n\r\nReceived: ok"};
        try (ServerSocket tor = new ServerSocket(0, 9, InetAddress.getLoopbackAddress())) {
            Thread thread = new Thread(() -> {
                for (String answer : answers) {
                    try (Socket s = tor.accept()) {
                        DataInputStream in = new DataInputStream(s.getInputStream());
                        OutputStream out = s.getOutputStream();
                        in.readFully(new byte[3]);
                        out.write(new byte[] {5, 0});
                        byte[] start = new byte[5];
                        in.readFully(start);
                        byte[] name = new byte[start[4]];
                        in.readFully(name);
                        asked.add(start[3] + " " + new String(name) + " " + in.readUnsignedShort());
                        out.write(new byte[] {5, 0, 0, 1, 0, 0, 0, 0, 0, 0});
                        asked.add(Fake.serve(s, answer).split("\r\n")[1]);
                    } catch (IOException e) {
                        asked.add(e.toString());
                    }
                }
            });
            thread.start();
            check(Status.ACCEPTED, "", throughTor(tor.getLocalPort()));
        }
        assertEquals(Arrays.asList("3 abcdefghij234567.onion 80", "Host: abcdefghij234567.onion",
            "3 abcdefghij234567.onion 80", "Host: abcdefghij234567.onion"), asked);
    }
}
