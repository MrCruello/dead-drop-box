package org.deaddrop.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider;

/** One set of keys per test process, plus helpers to run a drop box in a temporary directory. */
final class Fixture implements AutoCloseable {
    static final SecretProtector PLAIN = new SecretProtector() {
        public byte[] protect(byte[] secret) {
            return secret.clone();
        }

        public byte[] unprotect(byte[] stored) {
            return stored.clone();
        }
    };

    private static final Path KEY_DIR;
    static final List<DropKey> KEYS;

    static {
        try {
            KEY_DIR = Files.createTempDirectory("dropkeys");
            KEYS = new KeyVault(KEY_DIR.toFile(), PLAIN).loadOrCreate(new Settings(), m -> { });
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    final Path root;
    final Path output;
    final Settings settings = new Settings();
    final List<String> events = new CopyOnWriteArrayList<>();
    DropBox box;

    Fixture() throws IOException {
        root = Files.createTempDirectory("dropbox");
        output = Files.createDirectory(root.resolve("out"));
        Path keys = Files.createDirectories(root.resolve("data/keys"));
        try (Stream<Path> files = Files.list(KEY_DIR)) {
            for (Path file : files.collect(Collectors.toList())) {
                Files.copy(file, keys.resolve(file.getFileName()));
            }
        }
        try (ServerSocket socket = new ServerSocket(0)) {
            settings.port = socket.getLocalPort();
        }
    }

    Fixture start() throws IOException {
        box = DropBox.start(data(), PLAIN, settings, folder(output), events::add);
        return this;
    }

    static OutputFolder folder(Path output) {
        return new OutputFolder() {
            public String save(File file, String sender, String name) throws IOException {
                Path folder = sender == null ? output : Files.createDirectories(output.resolve(sender));
                Files.copy(file.toPath(), folder.resolve(name));
                return name;
            }

            public List<String> list(String folder) throws IOException {
                return Files.isDirectory(output.resolve(folder)) ? names(output.resolve(folder)) : List.of();
            }

            public byte[] read(String folder, String name, int limit) throws IOException {
                return Files.readAllBytes(output.resolve(folder).resolve(name));
            }

            public void delete(String folder, String name) throws IOException {
                Files.deleteIfExists(output.resolve(folder).resolve(name));
            }
        };
    }

    File data() {
        return root.resolve("data").toFile();
    }

    String url(String path) {
        return "http://127.0.0.1:" + settings.port + path;
    }

    static List<String> names(Path dir) throws IOException {
        try (Stream<Path> files = Files.list(dir)) {
            return files.map(f -> f.getFileName().toString()).sorted().collect(Collectors.toList());
        }
    }

    /** Files left in either place would mean rejected data was kept. */
    List<String> leftovers() throws IOException {
        List<String> all = new java.util.ArrayList<>(names(output));
        all.addAll(names(root.resolve("data/tmp")));
        return all;
    }

    static DropKey key(KeyKind kind) {
        return KEYS.get(kind.ordinal());
    }

    static byte[] encrypt(KeyKind kind, String name, byte[] data) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Encryptor.encrypt(new ByteArrayInputStream(data), name,
            Encryptor.readKeys(key(kind).armoredPublicKey).get(0), out);
        return out.toByteArray();
    }

    /** The key 3 that versions before 1.6 created. */
    static PGPSecretKeyRing retiredKey(String name) throws PGPException {
        PGPKeyPairGenerator generator = new BcPGPKeyPairGeneratorProvider().get(4, new Date());
        return KeyFactory.v4(generator.generateLegacyEd25519KeyPair(), generator.generateLegacyX25519KeyPair(), name);
    }

    /** Stores a sender without today's rules for new ones. */
    static void approveLikeEarlierVersions(File dataDir, ApprovedSenders.Sender key, String name) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((name + "\n").getBytes("UTF-8"));
        key.writeTo(out);
        Path folder = Files.createDirectories(dataDir.toPath().resolve("senders"));
        Files.write(folder.resolve(key.fingerprint.replace(" ", "") + ".sender"), out.toByteArray());
    }

    @Override
    public void close() throws IOException {
        if (box != null) {
            box.close();
        }
    }
}
