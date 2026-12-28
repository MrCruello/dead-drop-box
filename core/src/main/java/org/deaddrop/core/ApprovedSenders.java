package org.deaddrop.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;

/**
 * The people whose signed files this drop box accepts. One file per sender: the name on the first line, then the
 * public key. The server reads the list for every upload, so changes apply at once.
 */
public final class ApprovedSenders {
    /** A sender's public key with the name the owner of this drop box gave it. */
    public static final class Sender {
        /** Also the name of the sender's folder, so it is always safe as one. */
        public final String name;
        public final String fingerprint;
        final PGPPublicKeyRing ring;

        private Sender(String name, PGPPublicKeyRing ring) {
            this.name = name;
            this.ring = ring;
            this.fingerprint = Fingerprint.group(ring.getPublicKey().getFingerprint());
        }

        /** Empty when the key has expired and its signatures are refused. */
        List<PGPPublicKey> signingKeys() {
            return SigningKeys.usable(SigningKeys.certificate(ring), new Date());
        }

        /** The kinds of signature this key makes, for people. */
        public String description() {
            List<PGPPublicKey> keys = signingKeys();
            if (keys.isEmpty()) {
                return "expired or no longer accepted";
            }
            Set<String> names = new LinkedHashSet<>();
            boolean postQuantum = true;
            for (PGPPublicKey key : keys) {
                names.add(SigningKeys.name(key));
                postQuantum &= SigningKeys.isPostQuantum(key);
            }
            return String.join(", ", names) + (postQuantum ? " (post-quantum)" : " (not post-quantum)");
        }
    }

    public static final int MAX_KEY_BYTES = 1024 * 1024;
    private static final String SUFFIX = ".sender";
    private static final Pattern BLOCK = Pattern.compile(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----", Pattern.DOTALL);

    private final File folder;

    public ApprovedSenders(File dataDir) {
        folder = new File(dataDir, "senders");
    }

    /** Reads a public key without approving it. Its name is only a suggestion: anyone can write anything there. */
    public static Sender read(String armored) throws IOException {
        if (armored.contains("PRIVATE KEY BLOCK")) {
            throw new IOException("This is a private key. It belongs to the sender alone: ask for the public key");
        }
        Matcher blocks = BLOCK.matcher(armored);
        if (!blocks.find()) {
            throw new IOException("This is not an OpenPGP public key");
        }
        PGPPublicKeyRing ring = parse(blocks.group());
        if (blocks.find()) {
            throw new IOException("Add one public key at a time");
        }
        try {
            if (new Sender("", ring).signingKeys().isEmpty()) {
                throw new IOException(
                    "This key cannot sign files: it is expired, revoked, too weak, or not made for signing");
            }
            String own = SigningKey.ownerName(SigningKeys.certificate(ring));
            // "Alice <alice@example.org>" becomes "Alice".
            String withoutAddress = own.replaceFirst("\\s*<[^<>]*>\\s*$", "");
            return new Sender(safe(withoutAddress.isEmpty() ? own : withoutAddress), ring);
        } catch (RuntimeException e) {
            throw new IOException("Unreadable public key: " + e.getMessage(), e);
        }
    }

    private static PGPPublicKeyRing parse(String block) throws IOException {
        try (InputStream in = new ArmoredInputStream(
            new ByteArrayInputStream((block + "\n").getBytes(StandardCharsets.UTF_8)))) {
            return new PGPPublicKeyRing(in, new BcKeyFingerprintCalculator());
        } catch (RuntimeException e) {
            throw new IOException("Unreadable public key: " + e.getMessage(), e);
        }
    }

    private static String safe(String name) {
        return SafeName.clean(Normalizer.normalize(name, Normalizer.Form.NFC).trim().replaceAll("[/\\\\]", "_"));
    }

    /** All approved senders by name. */
    public List<Sender> list() throws IOException {
        List<Sender> found = new ArrayList<>();
        File[] files = folder.listFiles((dir, name) -> name.endsWith(SUFFIX));
        if (files == null) {
            if (folder.exists()) {
                throw new IOException("Cannot read " + folder);
            }
            return found;
        }
        for (File file : files) {
            String text;
            try {
                text = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
            } catch (NoSuchFileException e) {
                continue; // Removed in this moment.
            }
            int line = text.indexOf('\n');
            Matcher block = BLOCK.matcher(text);
            // Checked again because the name becomes a folder.
            if (line < 1 || !block.find(line) || !safe(text.substring(0, line)).equals(text.substring(0, line))) {
                throw new IOException("Damaged file: " + file);
            }
            found.add(new Sender(text.substring(0, line), parse(block.group())));
        }
        found.sort((a, b) -> comparable(a.name).compareTo(comparable(b.name)));
        return found;
    }

    /** Approves a key, or replaces the stored copy of the same key, for example after its owner extended it. */
    public synchronized Sender approve(Sender key, String name) throws IOException {
        Sender sender = new Sender(safe(name), key.ring);
        if (sender.name.isEmpty()) {
            throw new IOException("Enter a name for this sender");
        }
        for (Sender other : list()) {
            if (!other.fingerprint.equals(sender.fingerprint) && comparable(other.name).equals(comparable(sender.name))) {
                throw new IOException("There is already a sender named " + other.name);
            }
        }
        if (!folder.isDirectory() && !folder.mkdirs()) {
            throw new IOException("Cannot create " + folder);
        }
        OwnerOnly.apply(folder);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((sender.name + "\n").getBytes(StandardCharsets.UTF_8));
        try (ArmoredOutputStream armor = ArmoredOutputStream.builder().clearHeaders().enableCRC(false).build(out)) {
            sender.ring.encode(armor);
        }
        Files2.writeAtomically(file(sender.fingerprint), out.toByteArray());
        return sender;
    }

    /** To be called before the option is switched on: with an empty list, nobody could send anything. */
    public void checkNotEmpty() throws IOException {
        if (list().isEmpty()) {
            throw new IOException("Approve at least one sender first");
        }
    }

    /** @return false when no such sender was approved */
    public boolean remove(String fingerprint) throws IOException {
        return Files.deleteIfExists(file(fingerprint).toPath());
    }

    private File file(String fingerprint) throws IOException {
        String hex = fingerprint.replaceAll("\\s", "").toUpperCase(Locale.ROOT);
        if (!hex.matches("[0-9A-F]{40,64}")) {
            throw new IOException("This is not a complete fingerprint: " + fingerprint);
        }
        return new File(folder, hex + SUFFIX);
    }

    /** Names that differ only in upper and lower case would share a folder on Windows and Android. */
    private static String comparable(String name) {
        return name.toUpperCase(Locale.ROOT).toLowerCase(Locale.ROOT);
    }
}
