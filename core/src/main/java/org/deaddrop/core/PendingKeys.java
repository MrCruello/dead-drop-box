package org.deaddrop.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Public keys that visitors submitted and nobody approved yet, in a subfolder of the output folder. Everything about
 * them except the fingerprint is only what an unknown visitor claims.
 */
public final class PendingKeys {
    /** One waiting file. */
    public static final class Waiting {
        public final String fileName;
        /** Null when the file does not contain a key that can sign. */
        public final ApprovedSenders.Sender key;
        /** Why it could not be approved, or empty. */
        public final String problem;

        private Waiting(String fileName, ApprovedSenders.Sender key, String problem) {
            this.fileName = fileName;
            this.key = key;
            this.problem = problem;
        }
    }

    /** So many keys are waiting that no more are taken. */
    static final class FullException extends IOException {
        private static final long serialVersionUID = 1L;

        FullException() {
            super(MAX_WAITING + " public keys are already waiting for approval");
        }
    }

    public static final String FOLDER = "Pending_Public_Key";
    static final int MAX_WAITING = 100;
    /** Leaves room for the fingerprint and the extension in every file system. */
    private static final int MAX_NAME_BYTES = 80;
    private static final Pattern EXTENSION = Pattern.compile("(?i)\\.(asc|gpg|pgp|key)$");

    private final OutputFolder folder;

    public PendingKeys(OutputFolder folder) {
        this.folder = folder;
    }

    /**
     * Stores a clean copy with nothing but the key in it.
     *
     * @return the name of the file
     */
    synchronized String add(ApprovedSenders.Sender key, String uploadName, File tempDir) throws IOException {
        String name = fileName(uploadName, key.fingerprint);
        List<String> waiting = folder.list(FOLDER);
        for (String other : waiting) {
            if (other.equalsIgnoreCase(name)) {
                return other;
            }
        }
        if (waiting.size() >= MAX_WAITING) {
            throw new FullException();
        }
        ByteArrayOutputStream text = new ByteArrayOutputStream();
        key.writeTo(text);
        File file = File.createTempFile("key", ".tmp", tempDir);
        try {
            Files.write(file.toPath(), text.toByteArray());
            return folder.save(file, FOLDER, name);
        } finally {
            Files.deleteIfExists(file.toPath());
        }
    }

    /** "alice.asc" becomes "alice_FINGERPRINT.asc". */
    static String fileName(String uploadName, String fingerprint) {
        String name = SafeName.clean(uploadName);
        Matcher extension = EXTENSION.matcher(name);
        String ending = ".asc";
        if (extension.find()) {
            ending = extension.group().toLowerCase(Locale.ROOT);
            name = name.substring(0, extension.start());
        }
        name = SafeName.shorten(name, MAX_NAME_BYTES);
        return (name.isEmpty() ? "key" : name) + "_" + fingerprint.replace(" ", "") + ending;
    }

    /** All waiting files by name. Reads every one of them, so it can take a moment. */
    public List<Waiting> list(ApprovedSenders senders) throws IOException {
        List<Waiting> found = new ArrayList<>();
        for (Waiting waiting : list()) {
            String problem = waiting.problem;
            if (waiting.key != null) {
                try {
                    senders.checkKind(waiting.key);
                } catch (PublicKeyException e) {
                    problem = e.getMessage();
                }
            }
            found.add(new Waiting(waiting.fileName, waiting.key, problem));
        }
        return found;
    }

    /** Without looking for old kinds of keys, which can only be deleted. */
    List<Waiting> list() throws IOException {
        List<String> names = new ArrayList<>(folder.list(FOLDER));
        Collections.sort(names);
        List<Waiting> found = new ArrayList<>();
        for (String name : names) {
            try {
                found.add(new Waiting(name, ApprovedSenders.read(folder.read(FOLDER, name, ApprovedSenders.MAX_KEY_BYTES)),
                    ""));
            } catch (IOException e) {
                found.add(new Waiting(name, null, String.valueOf(e.getMessage())));
            }
        }
        return found;
    }

    public void delete(Waiting waiting) throws IOException {
        folder.delete(FOLDER, waiting.fileName);
    }

    /**
     * Deletes every waiting copy of this key, after it was approved or refused.
     *
     * @return the number of files deleted
     */
    public int delete(String fingerprint) throws IOException {
        int deleted = 0;
        for (Waiting waiting : list()) {
            if (waiting.key != null && waiting.key.hasFingerprint(fingerprint)) {
                delete(waiting);
                deleted++;
            }
        }
        return deleted;
    }
}
