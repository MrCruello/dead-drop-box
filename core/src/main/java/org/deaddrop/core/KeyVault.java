package org.deaddrop.core;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;

/** Creates, stores and loads the keys. */
public final class KeyVault {
    private final File dir;
    private final SecretProtector protector;

    public KeyVault(File dir, SecretProtector protector) {
        this.dir = dir;
        this.protector = protector;
    }

    /** Loads every key on offer, generating only those that do not exist yet. Existing keys keep their name. */
    public synchronized List<DropKey> loadOrCreate(Settings settings, DropListener progress) throws IOException {
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Cannot create " + dir);
        }
        OwnerOnly.apply(dir);
        List<DropKey> keys = new ArrayList<>();
        for (KeyKind kind : KeyKind.values()) {
            if (!kind.isOffered(settings)) {
                continue;
            }
            File file = file(dir, kind.id);
            try {
                if (!file.exists()) {
                    progress.onEvent("Generating key " + kind.id + " (" + kind.title + ")...");
                    store(file, KeyFactory.generate(kind, settings.keyName()));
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

    /**
     * Keys that exist but are not offered, by number. They only serve to tell senders why their file is refused, so
     * one that cannot be opened is left out.
     */
    synchronized Map<String, DropKey> inactive(Settings settings, DropListener progress) {
        List<String> ids = new ArrayList<>();
        ids.add(KeyKind.RETIRED);
        for (KeyKind kind : KeyKind.values()) {
            if (!kind.isOffered(settings)) {
                ids.add(kind.id);
            }
        }
        Map<String, DropKey> found = new LinkedHashMap<>();
        for (String id : ids) {
            File file = file(dir, id);
            if (file.exists()) {
                try {
                    found.put(id, new DropKey(KeyKind.byId(id), load(file)));
                } catch (GeneralSecurityException | PGPException | IOException | RuntimeException e) {
                    progress.onEvent("The unused key " + id + " cannot be opened: " + e.getMessage());
                }
            }
        }
        return found;
    }

    /** Permanently removes all keys, so the next start creates new ones. Old messages become unreadable. */
    static void eraseAll(File dir) throws IOException {
        for (KeyKind kind : KeyKind.values()) {
            Files.deleteIfExists(file(dir, kind.id).toPath());
        }
        Files.deleteIfExists(file(dir, KeyKind.RETIRED).toPath());
    }

    private static File file(File dir, String id) {
        return new File(dir, "key-" + id + ".secret");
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
