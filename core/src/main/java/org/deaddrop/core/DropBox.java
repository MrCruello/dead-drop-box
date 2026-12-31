package org.deaddrop.core;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** Ties keys, settings, storage and the HTTP server together. One running instance per data directory. */
public final class DropBox implements AutoCloseable {
    private static final long MIN_FREE_BYTES = 64L * 1024 * 1024;

    private final Settings settings;
    private final OutputFolder output;
    private final PendingKeys pending;
    private final DropListener listener;
    private final File tempDir;
    private final ApprovedSenders senders;
    private final FileChannel lockChannel;
    private final List<DropKey> keys;
    /** Keys on this computer that are not offered, by number. */
    private final Map<String, DropKey> inactive;
    private final DropServer server;

    private DropBox(File dataDir, SecretProtector protector, Settings settings, OutputFolder output,
                    DropListener listener) throws IOException {
        this.settings = settings.validate();
        this.output = output;
        pending = new PendingKeys(output);
        this.listener = listener;
        prepare(dataDir);
        senders = new ApprovedSenders(dataDir);
        lockChannel = FileChannel.open(new File(dataDir, "running.lock").toPath(),
            StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        boolean started = false;
        try {
            if (!lock(lockChannel)) {
                throw new IOException("The drop box is already running, probably as the background service");
            }
            tempDir = new File(dataDir, "tmp");
            prepare(tempDir);
            eraseLeftovers();
            KeyVault vault = new KeyVault(new File(dataDir, "keys"), protector);
            keys = vault.loadOrCreate(settings, listener);
            inactive = vault.inactive(settings, listener);
            if (inactive.containsKey(KeyKind.RETIRED)) {
                listener.onEvent("Key 3 (Curve25519) is no longer offered or accepted. Senders who use GnuPG need key 4"
                    + (settings.offerP521 ? "" : ", which is switched off in the settings"));
            }
            warnAboutSenders();
            server = new DropServer(this);
            started = true;
        } finally {
            if (!started) {
                lockChannel.close();
            }
        }
    }

    private void warnAboutSenders() {
        if (!settings.requireSignature) {
            return;
        }
        try {
            for (ApprovedSenders.Sender sender : senders.list()) {
                if (sender.needsNewKey()) {
                    listener.onEvent("Approved sender " + sender.name + ": " + sender.description());
                }
            }
        } catch (IOException e) {
            // Not a reason to stop: every upload reads the list again and is refused while it is damaged.
            listener.onEvent("The approved senders cannot be read: " + e.getMessage());
        }
    }

    /** @throws UnusedKeyException when this refused file starts like one for a key that is not offered */
    void explainRefusal(byte[] prefix, boolean complete) throws UnusedKeyException {
        for (Map.Entry<String, DropKey> key : inactive.entrySet()) {
            MessageInspector inspector = new MessageInspector(Collections.singletonList(key.getValue()), false);
            if (inspector.inspect(prefix, complete) == MessageInspector.Verdict.ACCEPT) {
                throw new UnusedKeyException(key.getKey(),
                    keys.stream().map(k -> k.kind.id).collect(Collectors.joining(", ")).replaceFirst(", (\\d+)$", " or $1"));
            }
        }
    }

    /** Generates missing keys, which can take a while, then starts listening. */
    public static DropBox start(File dataDir, SecretProtector protector, Settings settings, OutputFolder output,
                                DropListener listener) throws IOException {
        DropBox box = new DropBox(dataDir, protector, settings, output, listener);
        listener.onEvent("Listening on " + settings.bindAddress + " port " + settings.port);
        return box;
    }

    /** True when another process is serving this data directory. */
    public static boolean isRunningElsewhere(File dataDir) throws IOException {
        File file = new File(dataDir, "running.lock");
        if (!file.exists()) {
            return false;
        }
        // Closing the channel releases the lock again.
        try (FileChannel channel = FileChannel.open(file.toPath(), StandardOpenOption.WRITE)) {
            return !lock(channel);
        }
    }

    private static boolean lock(FileChannel channel) throws IOException {
        try {
            FileLock lock = channel.tryLock();
            return lock != null;
        } catch (OverlappingFileLockException e) {
            return false;
        }
    }

    private static void prepare(File dir) throws IOException {
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Cannot create " + dir);
        }
        OwnerOnly.apply(dir);
    }

    private void eraseLeftovers() throws IOException {
        File[] files = tempDir.listFiles();
        if (files != null) {
            for (File file : files) {
                Files.deleteIfExists(file.toPath());
            }
        }
    }

    Settings settings() {
        return settings;
    }

    File tempDir() {
        return tempDir;
    }

    void log(String message) {
        listener.onEvent(message);
    }

    public List<DropKey> keys() {
        return keys;
    }

    boolean hasSpaceFor(long bytes) {
        return tempDir.getUsableSpace() - MIN_FREE_BYTES > bytes;
    }

    /**
     * Keeps a visitor's public key for the owner to approve. Always deletes the upload.
     *
     * @return the fingerprint
     */
    String receiveKey(File upload, String uploadName) throws IOException {
        try {
            ApprovedSenders.Sender key = ApprovedSenders.read(Files.readAllBytes(upload.toPath()));
            senders.checkKind(key);
            String name = pending.add(key, uploadName, tempDir);
            listener.onEvent("Received a public key from a visitor: " + name + ", waiting for approval");
            return key.fingerprint;
        } finally {
            Files.deleteIfExists(upload.toPath());
        }
    }

    /** Decrypts an upload into the output folder. Always deletes the upload and any partial result. */
    void receive(File upload, String uploadName) throws RejectedException, IOException {
        File clear = null;
        try {
            clear = File.createTempFile("clear", ".tmp", tempDir);
            Decryptor.Result result;
            try (OutputStream out = new BufferedOutputStream(new SpaceGuard(new FileOutputStream(clear)))) {
                result = new Decryptor(keys, settings.requireSignature ? senders.list() : null)
                    .decrypt(upload, out, settings.maxDecryptedMb * 1024L * 1024);
            }
            String name = SafeName.choose(result.fileName, uploadName);
            if (name.equalsIgnoreCase(PendingKeys.FOLDER)) {
                // Otherwise one such file could keep the folder of this name from being created.
                name = "_" + name;
            }
            name = output.save(clear, result.sender, name);
            listener.onEvent("Received " + name + " (" + result.size + " bytes, key " + result.kind.id + ")"
                + (result.sender == null ? "" : ", signed by " + result.sender));
        } finally {
            Files.deleteIfExists(upload.toPath());
            if (clear != null) {
                Files.deleteIfExists(clear.toPath());
            }
        }
    }

    /** Keeps a decompression bomb within the size limit from filling the disk anyway. */
    private final class SpaceGuard extends java.io.FilterOutputStream {
        private long untilCheck;

        SpaceGuard(OutputStream out) {
            super(out);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            untilCheck -= len;
            if (untilCheck < 0) {
                if (!hasSpaceFor(0)) {
                    throw new IOException("Not enough free space");
                }
                untilCheck = 16L * 1024 * 1024;
            }
            out.write(b, off, len);
        }
    }

    @Override
    public void close() throws IOException {
        server.close();
        eraseLeftovers();
        lockChannel.close();
        listener.onEvent("Stopped");
    }
}
