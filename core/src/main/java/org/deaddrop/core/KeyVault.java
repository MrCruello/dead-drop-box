package org.deaddrop.core;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;

/** Creates, stores and loads the three keys. */
public final class KeyVault {
    private static final String USER_ID = "Dead drop box";

    private final File dir;
    private final SecretProtector protector;

    public KeyVault(File dir, SecretProtector protector) {
        this.dir = dir;
        this.protector = protector;
    }

    /** Loads every key, generating only those that do not exist yet. */
    public synchronized List<DropKey> loadOrCreate(DropListener progress) throws IOException {
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Cannot create " + dir);
        }
        OwnerOnly.apply(dir);
        List<DropKey> keys = new ArrayList<>();
        for (KeyKind kind : KeyKind.values()) {
            File file = file(dir, kind);
            try {
                if (!file.exists()) {
                    progress.onEvent("Generating key " + kind.id + " (" + kind.title + ")...");
                    store(file, KeyFactory.generate(kind, USER_ID));
                }
                // Always go through the stored form, so a key that cannot be read back is noticed now.
                keys.add(new DropKey(kind, load(file)));
            } catch (GeneralSecurityException | PGPException | RuntimeException e) {
                // Never replace an unreadable key silently: senders may already be using it.
                throw new IOException("Key " + kind.id + " cannot be opened: " + e.getMessage(), e);
            }
        }
        return keys;
    }

    /** Permanently removes all keys, so the next start creates new ones. Old messages become unreadable. */
    static void eraseAll(File dir) throws IOException {
        for (KeyKind kind : KeyKind.values()) {
            Files.deleteIfExists(file(dir, kind).toPath());
        }
    }

    private static File file(File dir, KeyKind kind) {
        return new File(dir, "key-" + kind.id + ".secret");
    }

    private void store(File file, PGPSecretKeyRing ring) throws IOException, GeneralSecurityException {
        byte[] encoded = ring.getEncoded();
        try {
            Files2.writeAtomically(file, protector.protect(encoded));
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    private PGPSecretKeyRing load(File file) throws IOException, GeneralSecurityException, PGPException {
        byte[] encoded = protector.unprotect(Files.readAllBytes(file.toPath()));
        try {
            return new PGPSecretKeyRing(encoded, new BcKeyFingerprintCalculator());
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }
}
