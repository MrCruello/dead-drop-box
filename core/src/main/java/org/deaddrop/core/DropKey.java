package org.deaddrop.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.util.encoders.Hex;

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

    public final KeyKind kind;
    /** ASCII-armored public key, exactly as published. */
    public final String armoredPublicKey;
    public final String fingerprint;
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
        this.fingerprint = group(ring.getPublicKey().getFingerprint());

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        ArmoredOutputStream.Builder armor = ArmoredOutputStream.builder().clearHeaders();
        // RFC 9580 advises against the CRC with v6 keys; older tools such as GnuPG still expect it with v4.
        armor.enableCRC(kind == KeyKind.CURVE25519);
        try (ArmoredOutputStream out = armor.build(bytes)) {
            for (PGPPublicKey key : publicKeys) {
                key.encode(out);
            }
        }
        this.armoredPublicKey = new String(bytes.toByteArray(), java.nio.charset.StandardCharsets.US_ASCII);
    }

    static String group(byte[] fingerprint) {
        String hex = Hex.toHexString(fingerprint).toUpperCase(Locale.ROOT);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < hex.length(); i += 4) {
            if (i > 0) {
                out.append(' ');
            }
            out.append(hex, i, Math.min(hex.length(), i + 4));
        }
        return out.toString();
    }
}
