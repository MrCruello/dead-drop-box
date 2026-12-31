package org.deaddrop.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;

/** One loaded key, ready to publish and to decrypt with. */
public final class DropKey {
    /** An encryption subkey with its private part. */
    static final class Recipient {
        final PGPPublicKey publicKey;
        final PGPPrivateKey privateKey;

        Recipient(PGPPublicKey publicKey, PGPPrivateKey privateKey) {
            this.publicKey = publicKey;
            this.privateKey = privateKey;
        }
    }

    /** Null for the retired key 3, which is never offered. */
    public final KeyKind kind;
    /** ASCII-armored public key, exactly as published. */
    public final String armoredPublicKey;
    public final String fingerprint;
    final byte[] primaryFingerprint;
    final List<Recipient> recipients;

    DropKey(KeyKind kind, PGPSecretKeyRing ring) throws IOException, PGPException {
        this.kind = kind;
        List<PGPPublicKey> publicKeys = new ArrayList<>();
        List<Recipient> found = new ArrayList<>();
        for (Iterator<PGPSecretKey> it = ring.getSecretKeys(); it.hasNext(); ) {
            PGPSecretKey secret = it.next();
            publicKeys.add(secret.getPublicKey());
            if (!secret.isMasterKey() && secret.getPublicKey().isEncryptionKey()) {
                found.add(new Recipient(secret.getPublicKey(), secret.extractPrivateKey(null)));
            }
        }
        this.recipients = Collections.unmodifiableList(found);
        this.primaryFingerprint = ring.getPublicKey().getFingerprint();
        this.fingerprint = Fingerprint.group(primaryFingerprint);

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        ArmoredOutputStream.Builder armor = ArmoredOutputStream.builder().clearHeaders();
        // RFC 9580 advises against the CRC with v6 keys; older tools such as GnuPG still expect it with v4.
        armor.enableCRC(ring.getPublicKey().getVersion() == 4);
        try (ArmoredOutputStream out = armor.build(bytes)) {
            for (PGPPublicKey key : publicKeys) {
                key.encode(out);
            }
        }
        this.armoredPublicKey = new String(bytes.toByteArray(), java.nio.charset.StandardCharsets.US_ASCII);
    }
}
