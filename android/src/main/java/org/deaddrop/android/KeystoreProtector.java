package org.deaddrop.android;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import org.deaddrop.core.SecretProtector;

/** Encrypts the OpenPGP secret keys with an AES key that never leaves the phone's Keystore. */
final class KeystoreProtector implements SecretProtector {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "deaddrop-wrap";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    @Override
    public byte[] protect(byte[] secret) throws GeneralSecurityException {
        Key key = load();
        if (key == null) {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT).setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            key = generator.generateKey();
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] encrypted = cipher.doFinal(secret);
        if (cipher.getIV().length != IV_BYTES) {
            throw new GeneralSecurityException("Unexpected IV length");
        }
        return ByteBuffer.allocate(IV_BYTES + encrypted.length).put(cipher.getIV()).put(encrypted).array();
    }

    @Override
    public byte[] unprotect(byte[] stored) throws GeneralSecurityException {
        Key key = load();
        if (key == null || stored.length < IV_BYTES) {
            throw new GeneralSecurityException("The phone's key storage no longer has the unlocking key");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, stored, 0, IV_BYTES));
        return cipher.doFinal(stored, IV_BYTES, stored.length - IV_BYTES);
    }

    private static Key load() throws GeneralSecurityException {
        try {
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            return store.getKey(ALIAS, null);
        } catch (IOException e) {
            throw new GeneralSecurityException(e);
        }
    }
}
