package org.deaddrop.core;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPLiteralDataGenerator;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator;

/** The sender side: encrypts a file to a public key copied from a drop box page. */
public final class Encryptor {
    /** A usable public key read from text. */
    public static final class Recipient {
        public final String fingerprint;
        public final String description;
        /** The drop box's web address, or null when its key does not contain one. */
        public final String address;
        /** Why another key would be better, or empty. */
        public final String warning;
        final PGPPublicKey primaryKey;
        final PGPPublicKey encryptionKey;

        Recipient(String fingerprint, String description, PGPPublicKey primaryKey, PGPPublicKey encryptionKey,
                  String address) {
            this.fingerprint = fingerprint;
            this.description = description;
            this.primaryKey = primaryKey;
            this.encryptionKey = encryptionKey;
            this.address = address;
            this.warning = Strength.of(encryptionKey).isWorseThan(Strength.ACCEPTABLE) ? OLD_KIND : "";
        }

        @Override
        public String toString() {
            return description + " " + fingerprint;
        }
    }

    private static final String OLD_KIND = "This key is of an old kind that is no longer recommended, and newer drop"
        + " boxes refuse it. Get the current public key from the drop box page.";
    private static final Pattern BLOCK = Pattern.compile(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----", Pattern.DOTALL);

    private Encryptor() {
    }

    /** Reads all public keys in the text, the strongest first. */
    public static List<Recipient> readKeys(String armored) throws IOException {
        List<Recipient> found = new ArrayList<>();
        Matcher blocks = BLOCK.matcher(armored);
        while (blocks.find()) {
            byte[] block = (blocks.group() + "\n").getBytes(StandardCharsets.UTF_8);
            try (InputStream in = new ArmoredInputStream(new ByteArrayInputStream(block))) {
                OpenPGPCertificate certificate = new OpenPGPCertificate(
                    new PGPPublicKeyRing(in, new BcKeyFingerprintCalculator()), new BcOpenPGPImplementation());
                // Only returns subkeys whose signatures by the primary key are valid.
                List<OpenPGPCertificate.OpenPGPComponentKey> usable = certificate.getEncryptionKeys(new Date());
                if (!usable.isEmpty()) {
                    PGPPublicKey key = usable.get(0).getPGPPublicKey();
                    found.add(new Recipient(Fingerprint.group(certificate.getFingerprint()),
                        describe(key), certificate.getPrimaryKey().getPGPPublicKey(), key,
                        address(certificate)));
                }
            } catch (RuntimeException e) {
                throw new IOException("Unreadable public key: " + e.getMessage(), e);
            }
        }
        if (found.isEmpty()) {
            throw new IOException("No usable OpenPGP public key found");
        }
        found.sort(Comparator.comparingInt(r -> rank(r.encryptionKey)));
        return found;
    }

    /** Only names that the key itself has signed count, and they must agree. */
    private static String address(OpenPGPCertificate certificate) {
        String found = null;
        for (OpenPGPCertificate.OpenPGPUserId user : certificate.getValidUserIds(new Date())) {
            String address = DropAddress.fromKeyName(user.getUserId());
            if (address != null && found != null && !found.equals(address)) {
                return null;
            }
            found = address == null ? found : address;
        }
        return found;
    }

    private static int rank(PGPPublicKey key) {
        return key.getAlgorithm() == org.bouncycastle.bcpg.PublicKeyAlgorithmTags.MLKEM1024_X448 ? 0
            : 1 + Strength.of(key).ordinal();
    }

    private static String describe(PGPPublicKey key) {
        switch (key.getAlgorithm()) {
            case org.bouncycastle.bcpg.PublicKeyAlgorithmTags.MLKEM1024_X448:
                return "ML-KEM-1024+X448";
            case org.bouncycastle.bcpg.PublicKeyAlgorithmTags.MLKEM768_X25519:
                return "ML-KEM-768+X25519";
            case org.bouncycastle.bcpg.PublicKeyAlgorithmTags.ECDH:
                return Strength.curve(key) + " (not post-quantum)";
            case org.bouncycastle.bcpg.PublicKeyAlgorithmTags.X25519:
                return "Curve25519 (not post-quantum)";
            default:
                return "Algorithm " + key.getAlgorithm();
        }
    }

    /** Encrypts without a signature. */
    public static void encrypt(InputStream in, String fileName, Recipient recipient, OutputStream out)
        throws IOException {
        encrypt(in, fileName, recipient, null, out);
    }

    /** @param signer signs the file inside the encryption, or null */
    public static void encrypt(InputStream in, String fileName, Recipient recipient, Signer signer, OutputStream out)
        throws IOException {
        BcPGPDataEncryptorBuilder cipher = new BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256);
        if (recipient.encryptionKey.getVersion() == 6) {
            cipher.setWithAEAD(AEADAlgorithmTags.OCB, 16).setUseV6AEAD();
        } else {
            cipher.setWithIntegrityPacket(true);
        }
        PGPEncryptedDataGenerator generator = new PGPEncryptedDataGenerator(cipher);
        generator.addMethod(new BcPublicKeyKeyEncryptionMethodGenerator(recipient.encryptionKey));
        byte[] buffer = new byte[64 * 1024];
        try (OutputStream encrypted = generator.open(out, new byte[64 * 1024])) {
            PGPSignatureGenerator signature = signer == null ? null : signer.start(recipient.primaryKey);
            if (signature != null) {
                signature.generateOnePassVersion(false).encode(encrypted);
            }
            try (OutputStream literal = new PGPLiteralDataGenerator().open(encrypted, PGPLiteralData.BINARY,
                SafeName.choose(fileName, null), PGPLiteralData.NOW, new byte[64 * 1024])) {
                for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
                    literal.write(buffer, 0, n);
                    if (signature != null) {
                        signature.update(buffer, 0, n);
                    }
                }
            }
            if (signature != null) {
                signature.generate().encode(encrypted);
            }
        } catch (PGPException e) {
            throw new IOException("Encryption failed: " + e.getMessage(), e);
        }
    }
}
