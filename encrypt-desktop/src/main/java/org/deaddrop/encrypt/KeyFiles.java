package org.deaddrop.encrypt;

import java.io.Console;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.deaddrop.core.OwnerOnly;
import org.deaddrop.core.SafeName;
import org.deaddrop.core.Signer;
import org.deaddrop.core.SigningKey;

/** A sender's signing key in files. The program itself keeps no copy, and never keeps the passphrase. */
final class KeyFiles {
    /** Where a new key was saved. */
    record Saved(Path privateKey, Path publicKey, String fingerprint) {
    }

    private static final long MAX_KEY_BYTES = 1024 * 1024;

    private KeyFiles() {
    }

    static SigningKey read(Path file) throws IOException {
        if (!Files.isRegularFile(file)) {
            throw new IOException("There is no file " + file);
        }
        if (Files.size(file) > MAX_KEY_BYTES) {
            throw new IOException("This file is too large to be a private key");
        }
        return SigningKey.read(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
    }

    /** Creates a key and saves both parts. Never overwrites: an overwritten private key would be lost for good. */
    static Saved create(String name, char[] passphrase, Path folder) throws IOException {
        SigningKey.Created key = SigningKey.create(name, passphrase);
        String base = SafeName.choose(name.trim().replaceAll("[/\\\\]", "_"), "key");
        Path privateKey = folder.resolve(base + " private signing key.asc");
        Path publicKey = folder.resolve(base + " public key.asc");
        for (Path file : new Path[] {privateKey, publicKey}) {
            if (Files.exists(file)) {
                throw new IOException(file + " already exists");
            }
        }
        boolean complete = false;
        write(privateKey, key.privateKey, true);
        try {
            write(publicKey, key.publicKey, false);
            complete = true;
        } finally {
            if (!complete) {
                Files.deleteIfExists(privateKey);
            }
        }
        return new Saved(privateKey, publicKey, key.fingerprint);
    }

    private static void write(Path path, String text, boolean secret) throws IOException {
        try {
            Files.createFile(path);
        } catch (FileAlreadyExistsException e) {
            throw new IOException(path + " already exists", e);
        }
        boolean complete = false;
        try {
            File file = path.toFile();
            if (secret) {
                restrict(file);
            }
            Files.write(path, text.getBytes(StandardCharsets.US_ASCII));
            complete = true;
        } finally {
            if (!complete) {
                Files.deleteIfExists(path);
            }
        }
    }

    /** USB sticks cannot restrict access. The passphrase protects the key there. */
    private static void restrict(File file) {
        try {
            OwnerOnly.apply(file);
        } catch (IOException | UnsupportedOperationException e) {
            System.err.println("Other accounts may be able to read " + file);
        }
    }

    /** For the command line. */
    static Signer unlock(Path file) throws IOException {
        SigningKey key = read(file);
        return key.unlock(key.locked ? askPassphrase(false) : new char[0]);
    }

    /** Java 22 and later can have a console even when the input comes from another program. */
    private static boolean isTerminal(Console console) {
        try {
            return (boolean) Console.class.getMethod("isTerminal").invoke(console);
        } catch (ReflectiveOperationException e) {
            return true;
        }
    }

    /** Asks on the terminal, or reads the whole input when there is none. */
    static char[] askPassphrase(boolean twice) throws IOException {
        Console console = System.console();
        if (console == null || !isTerminal(console)) {
            return new String(System.in.readAllBytes(), StandardCharsets.UTF_8).replaceAll("[\r\n]+$", "").toCharArray();
        }
        char[] first = console.readPassword("Passphrase of the signing key: ");
        if (first == null || twice && !java.util.Arrays.equals(first, console.readPassword("Repeat: "))) {
            throw new IOException("The passphrases are different");
        }
        return first;
    }
}
