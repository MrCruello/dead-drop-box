package org.deaddrop.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyGenerator;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;

/** A sender's own private key, still locked. */
public final class SigningKey {
    /** A new key as two texts to save: the private one stays with the sender, the public one goes to the drop box. */
    public static final class Created {
        public final String privateKey;
        public final String publicKey;
        public final String fingerprint;

        Created(String privateKey, String publicKey, String fingerprint) {
            this.privateKey = privateKey;
            this.publicKey = publicKey;
            this.fingerprint = fingerprint;
        }
    }

    public static final int MIN_PASSPHRASE = 8;
    private static final int MAX_NAME = 100;
    private static final Pattern BLOCK = Pattern.compile(
        "-----BEGIN PGP PRIVATE KEY BLOCK-----.*?-----END PGP PRIVATE KEY BLOCK-----", Pattern.DOTALL);

    /** The name the key gives itself. May be empty. */
    public final String name;
    public final String fingerprint;
    public final String description;
    /** False when the file is not protected by a passphrase. */
    public final boolean locked;
    /** Why its owner should create a new one, or empty. */
    public final String warning;
    private final OpenPGPKey.OpenPGPSecretKey secret;
    private final OpenPGPKey key;

    private SigningKey(String name, String fingerprint, String description, OpenPGPKey.OpenPGPSecretKey secret,
                       OpenPGPKey key) {
        Strength strength = SigningKeys.strength(key, secret.getPGPPublicKey());
        this.warning = !strength.isWorseThan(Strength.ACCEPTABLE) ? ""
            : "Your signing key is of an old kind. Drop boxes no longer approve new senders with such a key"
                + (strength == Strength.OUTDATED ? ", and refuse it from everyone after 31 December 2027" : "")
                + ". Create a new signing key.";
        this.key = key;
        this.name = name;
        this.fingerprint = fingerprint;
        this.description = description;
        this.secret = secret;
        this.locked = secret.isLocked();
    }

    /** Creates a key that can only sign: ML-DSA-87+Ed448, locked with Argon2id and AES-256. */
    public static Created create(String name, char[] passphrase) throws IOException {
        String owner = name.trim();
        if (owner.isEmpty() || owner.length() > MAX_NAME || owner.codePoints().anyMatch(Character::isISOControl)) {
            throw new IOException("Enter a name of up to " + MAX_NAME + " characters");
        }
        if (passphrase.length < MIN_PASSPHRASE) {
            throw new IOException("The passphrase needs at least " + MIN_PASSPHRASE + " characters");
        }
        try {
            OpenPGPKey key = new OpenPGPKeyGenerator(
                new BcOpenPGPImplementation(), PublicKeyPacket.VERSION_6, true, new Date())
                .withPrimaryKey(PGPKeyPairGenerator::generateMLDSA87Ed448KeyPair,
                    SignatureParameters.Callback.Util.modifyHashedSubpackets(subpackets -> {
                        // The library defaults to a certify-only primary that expires after five years.
                        subpackets.removePacketsOfType(SignatureSubpacketTags.KEY_FLAGS);
                        subpackets.setKeyFlags(true, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA);
                        subpackets.removePacketsOfType(SignatureSubpacketTags.KEY_EXPIRE_TIME);
                        return subpackets;
                    }))
                .addUserId(owner).build();
            PGPSecretKeyRing ring = key.getPGPSecretKeyRing();
            // The generator can lock keys too, but adds a checksum that the standard does not allow here.
            ring = PGPSecretKeyRing.insertSecretKey(ring, PGPSecretKey.copyWithNewPassword(ring.getSecretKey(), null,
                new BcAEADSecretKeyEncryptorBuilder(AEADAlgorithmTags.OCB, SymmetricKeyAlgorithmTags.AES_256,
                    S2K.Argon2Params.memoryConstrainedParameters())
                    // The library erases the passphrase it gets.
                    .build(passphrase.clone(), ring.getPublicKey().getPublicKeyPacket())));
            return new Created(armor(ring.getEncoded()), armor(key.toCertificate().getEncoded()),
                Fingerprint.group(key.getFingerprint()));
        } catch (PGPException e) {
            throw new IOException("The key could not be created: " + e.getMessage(), e);
        } catch (OutOfMemoryError e) {
            throw new IOException("Not enough memory to create the key", e);
        }
    }

    private static String armor(byte[] key) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ArmoredOutputStream out = ArmoredOutputStream.builder().clearHeaders().enableCRC(false).build(bytes)) {
            out.write(key);
        }
        return new String(bytes.toByteArray(), StandardCharsets.US_ASCII);
    }

    /** Reads the first private key in the text. */
    public static SigningKey read(String armored) throws IOException {
        Matcher block = BLOCK.matcher(armored);
        if (!block.find()) {
            throw new IOException("This is not an OpenPGP private key");
        }
        OpenPGPKey key;
        PGPPublicKey best = null;
        try (InputStream in = new ArmoredInputStream(
            new ByteArrayInputStream((block.group() + "\n").getBytes(StandardCharsets.UTF_8)))) {
            key = (OpenPGPKey) SigningKeys.certificate(new PGPSecretKeyRing(in, new BcKeyFingerprintCalculator()));
            for (PGPPublicKey candidate : SigningKeys.usable(key, new Date())) {
                OpenPGPKey.OpenPGPSecretKey own = key.getSecretKey(candidate.getKeyIdentifier());
                // GnuPG can export a key without its private part.
                if (own != null && !own.getPGPSecretKey().isPrivateKeyEmpty() && isBetter(candidate, best)) {
                    best = candidate;
                }
            }
        } catch (PGPException | RuntimeException e) {
            throw new IOException("Unreadable private key: " + e.getMessage(), e);
        }
        if (best == null) {
            throw new IOException("This key cannot sign: it is expired, revoked, too weak, or not made for signing");
        }
        return new SigningKey(ownerName(key), Fingerprint.group(key.getFingerprint()), SigningKeys.name(best),
            key.getSecretKey(best.getKeyIdentifier()), key);
    }

    /** The part that others may have. */
    public String publicKey() throws IOException {
        String text = armor(key.toCertificate().getEncoded());
        // Read again as nothing but a public key, because a mistake here would give the private key away.
        try (InputStream in = new ArmoredInputStream(new ByteArrayInputStream(text.getBytes(StandardCharsets.US_ASCII)))) {
            PGPPublicKeyRing ring = new PGPPublicKeyRing(in, new BcKeyFingerprintCalculator());
            if (in.read() >= 0 || !Fingerprint.group(ring.getPublicKey().getFingerprint()).equals(fingerprint)) {
                throw new IOException("The public key could not be separated from the private one");
            }
        }
        return text;
    }

    private static boolean isBetter(PGPPublicKey a, PGPPublicKey b) {
        if (b == null || Strength.of(a) != Strength.of(b)) {
            return b == null || Strength.of(b).isWorseThan(Strength.of(a));
        }
        return !a.getCreationTime().before(b.getCreationTime());
    }

    static String ownerName(OpenPGPCertificate certificate) {
        OpenPGPCertificate.OpenPGPUserId user = certificate.getPrimaryUserId();
        return user == null ? "" : user.getUserId();
    }

    /** @param passphrase ignored when the key is not locked */
    public Signer unlock(char[] passphrase) throws IOException {
        try {
            return new Signer(this, secret.getPGPPublicKey(),
                secret.unlock(locked ? passphrase.clone() : null).getKeyPair().getPrivateKey());
        } catch (PGPException | RuntimeException e) {
            throw new IOException("The passphrase is wrong, or the private key is damaged", e);
        } catch (OutOfMemoryError e) {
            throw new IOException("Not enough memory to unlock the private key", e);
        }
    }
}
