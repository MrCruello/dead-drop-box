package org.deaddrop.encrypt;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.Component;
import java.awt.Container;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import org.deaddrop.core.ApprovedSenders;
import org.deaddrop.core.Decryptor;
import org.deaddrop.core.DropKey;
import org.deaddrop.core.KeyVault;
import org.deaddrop.core.SecretProtector;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EncryptTest {
    @TempDir
    static Path keyDir;
    static List<DropKey> keys;

    @TempDir
    Path dir;

    @BeforeAll
    static void createKeys() throws Exception {
        keys = new KeyVault(keyDir.toFile(), PLAIN).loadOrCreate(new org.deaddrop.core.Settings(), m -> { });
    }

    private static final SecretProtector PLAIN = new SecretProtector() {
            public byte[] protect(byte[] secret) {
                return secret.clone();
            }

            public byte[] unprotect(byte[] stored) {
                return stored.clone();
            }
    };

    /** Key 3 of a drop box before version 1.6, created for tests and thrown away. */
    private static final String RETIRED = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        + "\n"
        + "mDMEazGkFhYJKwYBBAHaRw8BAQdAf3k5A15hAguixAtevcqB0QeOy8NG+JH5lv7Z\n"
        + "U+gYv3W0DURlYWQgZHJvcCBib3jCgwQTFgoAKwWCazGkFgKbAwMLCQcDFQoIAh4B\n"
        + "FiEEbqBHCuR9DAHw1jKN0CJ0gtps2X0ACgkQ0CJ0gtps2X3BWAD9G+mVB0kdF0kc\n"
        + "jxsYKkQxjEiy8Jw/j9gpvacP3CacG3UA/2utcBVuLycTvmNa1vquftr10m4ftpCn\n"
        + "jksPZ3dTKXsGuDgEazGkFhIKKwYBBAGXVQEFAQEHQCpXQTnwErkmuHwanY1DNEfO\n"
        + "h0GRpa0sBmjcB4pyqMNXAwEIB8J4BBgWCgAgBYJrMaQWApsMFiEEbqBHCuR9DAHw\n"
        + "1jKN0CJ0gtps2X0ACgkQ0CJ0gtps2X3HQwEAvBzc8LKuVAo60DqgLn0SRZWblr50\n"
        + "+svVh3yhC27DTqUA/2mfwy9LFxIQdVwDCoVepVmTt/J+FaFYlRH5YVLs1g4F\n"
        + "=QjA7\n"
        + "-----END PGP PUBLIC KEY BLOCK-----\n";

    /** Null accepts everyone. */
    private List<ApprovedSenders.Sender> senders;

    private Decryptor.Result decrypt(File message, byte[] expected) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Decryptor.Result result = new Decryptor(keys, senders).decrypt(message, out, 1_000_000);
        assertArrayEquals(expected, out.toByteArray());
        return result;
    }

    @Test
    void commandUsesTheStrongestKeyWhateverTheOrder() throws Exception {
        // Weakest first in the file.
        StringBuilder all = new StringBuilder();
        for (int i = keys.size() - 1; i >= 0; i--) {
            all.append(keys.get(i).armoredPublicKey);
        }
        Path key = Files.writeString(dir.resolve("all.asc"), all);
        Path file = Files.writeString(dir.resolve("Zo\u00eb.txt"), "hello");
        assertEquals(0, Main.run(new String[] {key.toString(), file.toString()}));
        Decryptor.Result result = decrypt(dir.resolve("Zo\u00eb.txt.pgp").toFile(), "hello".getBytes());
        assertEquals("1", result.kind.id);
        assertEquals("Zo\u00eb.txt", result.fileName);
    }

    @Test
    void neverOverwritesAndLeavesNothingBehind() throws Exception {
        Path key = Files.writeString(dir.resolve("4.asc"), keys.get(2).armoredPublicKey);
        Path file = Files.writeString(dir.resolve("a"), "hello");
        Path out = Files.writeString(dir.resolve("a.pgp"), "mine");
        assertEquals(1, Main.run(new String[] {key.toString(), file.toString()}));
        assertEquals("mine", Files.readString(out));
        assertEquals(1, Main.run(new String[] {key.toString(), dir.resolve("missing").toString()}));
        assertEquals(1, Main.run(new String[] {file.toString(), file.toString(), dir.resolve("b").toString()}));
        assertFalse(Files.exists(dir.resolve("missing.pgp")));
        assertFalse(Files.exists(dir.resolve("b")));
        assertEquals(2, Main.run(new String[] {"one"}));
    }

    private static int run(String input, String... args) {
        InputStream before = System.in;
        System.setIn(new ByteArrayInputStream(input.getBytes(StandardCharsets.UTF_8)));
        try {
            return Main.run(args);
        } finally {
            System.setIn(before);
        }
    }

    @Test
    void commandCreatesAKeyAndSigns() throws Exception {
        assertEquals(0, run("correct h\u00f6rse\n", "--new-key", "Zo\u00eb / ACME", dir.toString()));
        Path secret = dir.resolve("Zo\u00eb _ ACME private signing key.asc");
        Path shared = dir.resolve("Zo\u00eb _ ACME public key.asc");
        assertFalse(Files.readString(shared).contains("PRIVATE"));
        if (Files.getFileStore(secret).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(
                Files.getPosixFilePermissions(secret)));
        }
        String before = Files.readString(secret);
        assertEquals(1, run("correct h\u00f6rse", "--new-key", "Zo\u00eb / ACME", dir.toString()), "never overwrites a key");
        assertEquals(before, Files.readString(secret));
        assertEquals(1, run("short", "--new-key", "Bob", dir.toString()));
        assertEquals(2, run("", "--new-key"));

        String key = Files.writeString(dir.resolve("1.asc"), keys.get(0).armoredPublicKey).toString();
        String file = Files.writeString(dir.resolve("a.txt"), "hello").toString();
        assertEquals(1, run("wrong passphrase", "--sign", secret.toString(), key, file));
        assertFalse(Files.exists(dir.resolve("a.txt.pgp")), "never falls back to an unsigned file");
        assertEquals(1, run("correct h\u00f6rse", "--sign", shared.toString(), key, file));
        assertEquals(2, run("", "--sign", secret.toString(), key));
        assertEquals(0, run("correct h\u00f6rse", "--sign", secret.toString(), key, file));

        ApprovedSenders list = new ApprovedSenders(dir.toFile());
        list.approve(ApprovedSenders.read(Files.readString(shared)), "Zo\u00eb");
        senders = list.list();
        assertEquals("Zo\u00eb", decrypt(dir.resolve("a.txt.pgp").toFile(), "hello".getBytes()).sender);
    }

    /** A server that behaves like a drop box and keeps what it gets. */
    private static com.sun.net.httpserver.HttpServer server(java.util.Map<String, byte[]> received) throws Exception {
        var server = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 9);
        server.createContext("/", exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            boolean put = exchange.getRequestMethod().equals("PUT");
            String said = "";
            if (put) {
                received.put(exchange.getRequestURI().getPath(), body);
                said = "Received: ok";
                if (exchange.getRequestURI().getPath().startsWith("/key/")) {
                    said += " " + ApprovedSenders.read(new String(body)).fingerprint;
                }
            }
            exchange.sendResponseHeaders(put ? 200 : 405, put ? said.length() : -1);
            exchange.getResponseBody().write(said.getBytes());
            exchange.close();
        });
        server.start();
        return server;
    }

    @Test
    void commandSendsTheFileAndThePublicKey() throws Exception {
        java.util.Map<String, byte[]> received = new java.util.concurrent.ConcurrentHashMap<>();
        var server = server(received);
        try {
            org.deaddrop.core.Settings settings = new org.deaddrop.core.Settings();
            settings.publicUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            Path with = Files.createDirectory(dir.resolve("with"));
            keys = new KeyVault(with.toFile(), PLAIN).loadOrCreate(settings.validate(), m -> { });
            String key = Files.writeString(dir.resolve("1.asc"), keys.get(0).armoredPublicKey).toString();
            String file = Files.writeString(dir.resolve("a.txt"), "hello").toString();
            assertEquals(0, run("12345678", "--new-key", "Bob", dir.toString()));
            String secret = dir.resolve("Bob private signing key.asc").toString();
            assertEquals(0, run("", "--send-key", secret, key));
            assertEquals(Files.readString(dir.resolve("Bob public key.asc")), new String(received.get("/key/Bob public key.asc")));
            assertEquals(0, run("12345678", "--send", "--sign", secret, key, file));
            assertArrayEquals(Files.readAllBytes(dir.resolve("a.txt.pgp")), received.get("/upload/message.pgp"));
            server.stop(0);
            assertEquals(1, run("", "--send", key, file, dir.resolve("b.pgp").toString()));
            assertTrue(Files.exists(dir.resolve("b.pgp")), "stays for uploading by hand");
            assertEquals(2, run("", "--send-key", secret));
        } finally {
            server.stop(0);
            createKeys();
        }
    }

    @Test
    void withoutAnAddressNothingIsEncryptedForSending() throws Exception {
        String key = Files.writeString(dir.resolve("1.asc"), keys.get(0).armoredPublicKey).toString();
        String file = Files.writeString(dir.resolve("a.txt"), "hello").toString();
        assertEquals(1, run("", "--send", key, file));
        assertFalse(Files.exists(dir.resolve("a.txt.pgp")));
    }

    @SuppressWarnings("unchecked")
    private static <T extends Component> T find(Container in, String name) {
        for (Component c : in.getComponents()) {
            if (name.equals(c.getName())) {
                return (T) c;
            }
            if (c instanceof Container inner) {
                T found = find(inner, name);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    @Test
    void panelListsKeysAndRefusesOtherText() throws Exception {
        EncryptPanel[] panel = new EncryptPanel[1];
        SwingUtilities.invokeAndWait(() -> panel[0] = new EncryptPanel());
        JTextArea text = find(panel[0], "key");
        JComboBox<String> choice = find(panel[0], "choice");
        JButton encrypt = find(panel[0], "encrypt");
        assertFalse(encrypt.isEnabled());
        SwingUtilities.invokeAndWait(() -> text.setText(keys.get(2).armoredPublicKey + keys.get(0).armoredPublicKey));
        for (int i = 0; i < 200 && !encrypt.isEnabled(); i++) {
            Thread.sleep(50);
        }
        assertEquals(2, choice.getItemCount());
        assertEquals("ML-KEM-1024+X448", choice.getItemAt(0));
        assertEquals(keys.get(0).fingerprint, EncryptTest.<JTextArea>find(panel[0], "fingerprint").getText());
        JTextArea warning = find(panel[0], "warning");
        assertEquals("", warning.getText());
        SwingUtilities.invokeAndWait(() -> text.setText(RETIRED));
        for (int i = 0; i < 200 && warning.getText().isEmpty(); i++) {
            Thread.sleep(50);
        }
        assertTrue(warning.getText().contains("old kind") && warning.isVisible(), warning.getText());
        SwingUtilities.invokeAndWait(() -> text.setText("nonsense"));
        assertFalse(encrypt.isEnabled());
        Thread.sleep(1000);
        assertFalse(encrypt.isEnabled());
        assertTrue(choice.getItemAt(0).contains("No usable"));
    }
}
