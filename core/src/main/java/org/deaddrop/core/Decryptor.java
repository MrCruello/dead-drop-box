package org.deaddrop.core;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import org.bouncycastle.openpgp.PGPCompressedData;
import org.bouncycastle.openpgp.PGPEncryptedData;
import org.bouncycastle.openpgp.PGPEncryptedDataList;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPMarker;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPOnePassSignatureList;
import org.bouncycastle.openpgp.PGPPadding;
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory;

/** Decrypts one message. The output must be thrown away unless {@link #decrypt} returns normally. */
public final class Decryptor {
    /** A decrypted and integrity-checked message. */
    public static final class Result {
        public final KeyKind kind;
        public final String fileName;
        public final long size;
        /** Name of the approved sender who signed it, or null when signatures were not checked. */
        public final String sender;

        Result(KeyKind kind, String fileName, long size, String sender) {
            this.kind = kind;
            this.fileName = fileName;
            this.size = size;
            this.sender = sender;
        }
    }

    /** Writing the output failed: a local problem, not a bad message. */
    public static final class OutputException extends IOException {
        private static final long serialVersionUID = 1L;

        OutputException(IOException cause) {
            super(cause.getMessage(), cause);
        }
    }

    /** Signatures and wrappers before the file content, and again behind it, may not exceed this. */
    private static final long OVERHEAD_LIMIT = 1024 * 1024;
    private static final int MAX_NESTING = 4;

    private final List<DropKey> keys;
    private final List<ApprovedSenders.Sender> senders;
    /** Decides which kinds of signing keys are still accepted. */
    private final Date now;

    /** Accepts files from anyone and ignores signatures. */
    public Decryptor(List<DropKey> keys) {
        this(keys, null);
    }

    /** @param senders accepts only files signed by one of these; null accepts files from anyone */
    public Decryptor(List<DropKey> keys, List<ApprovedSenders.Sender> senders) {
        this(keys, senders, new Date());
    }

    Decryptor(List<DropKey> keys, List<ApprovedSenders.Sender> senders, Date now) {
        this.keys = keys;
        this.senders = senders;
        this.now = now;
    }

    public Result decrypt(File encrypted, OutputStream out, long maxSize) throws RejectedException, OutputException {
        try (InputStream raw = new BufferedInputStream(new FileInputStream(encrypted), 64 * 1024)) {
            byte[] prefix = Files2.readPrefix(encrypted, 256);
            if (prefix.length == 0) {
                throw new RejectedException("empty upload");
            }
            PGPEncryptedDataList list = new PGPEncryptedDataList(MessageInspector.open(raw, prefix));
            if (!list.isIntegrityProtected()) {
                throw new RejectedException("no integrity protection");
            }
            return decrypt(list, out, maxSize);
        } catch (RejectedException | OutputException e) {
            throw e;
        } catch (IOException | PGPException | RuntimeException e) {
            // Malformed input surfaces as many exception types; to the sender they are all the same.
            throw new RejectedException("cannot be decrypted: " + e.getMessage(), e);
        }
    }

    private Result decrypt(PGPEncryptedDataList list, OutputStream out, long maxSize)
        throws RejectedException, IOException, PGPException {
        for (PGPEncryptedData method : list) {
            if (!(method instanceof PGPPublicKeyEncryptedData)) {
                continue;
            }
            PGPPublicKeyEncryptedData session = (PGPPublicKeyEncryptedData) method;
            for (DropKey key : keys) {
                for (DropKey.Recipient recipient : candidates(key, session)) {
                    BcPublicKeyDataDecryptorFactory factory =
                        new BcPublicKeyDataDecryptorFactory(recipient.privateKey);
                    try {
                        session.getSessionKey(factory);
                    } catch (PGPException | RuntimeException e) {
                        continue; // A hidden recipient that was not this key.
                    }
                    InputStream clear = session.getDataStream(factory);
                    Result result = extract(key, clear, out, maxSize);
                    // Reads to the end and checks the authentication code over everything, not just the file.
                    if (!session.verify()) {
                        throw new RejectedException("integrity check failed");
                    }
                    return result;
                }
            }
        }
        throw new RejectedException("not encrypted to one of our keys");
    }

    private static List<DropKey.Recipient> candidates(DropKey key, PGPPublicKeyEncryptedData session) {
        List<DropKey.Recipient> found = new ArrayList<>();
        for (DropKey.Recipient recipient : key.recipients) {
            boolean hidden = session.getKeyIdentifier().isWildcard();
            if (recipient.publicKey.getAlgorithm() == session.getAlgorithm()
                && (hidden || session.getKeyIdentifier().matchesExplicit(recipient.publicKey.getKeyIdentifier()))) {
                found.add(recipient);
            }
        }
        return Collections.unmodifiableList(found);
    }

    private Result extract(DropKey key, InputStream clear, OutputStream out, long maxSize)
        throws RejectedException, IOException, PGPException {
        InputStream current = clear;
        for (int depth = 0; depth < MAX_NESTING; depth++) {
            Budget budget = new Budget(current);
            PGPObjectFactory packets = new PGPObjectFactory(budget, new BcKeyFingerprintCalculator());
            Object packet = packets.nextObject();
            PGPOnePassSignatureList announced = null;
            while (packet instanceof PGPOnePassSignatureList || packet instanceof PGPSignatureList
                || packet instanceof PGPMarker || packet instanceof PGPPadding) {
                if (packet instanceof PGPOnePassSignatureList) {
                    announced = (PGPOnePassSignatureList) packet;
                }
                packet = packets.nextObject();
            }
            if (packet instanceof PGPLiteralData) {
                budget.lift();
                PGPLiteralData literal = (PGPLiteralData) packet;
                SignatureCheck check = senders == null ? null : new SignatureCheck(announced, senders, now);
                long size = copy(literal.getInputStream(), out, maxSize, check);
                String sender = null;
                if (check != null) {
                    budget.restrict();
                    sender = check.verify(signatures(packets), key.primaryFingerprint).name;
                }
                return new Result(key.kind, literal.getFileName(), size, sender);
            }
            if (!(packet instanceof PGPCompressedData)) {
                throw new RejectedException("contains no file");
            }
            budget.lift();
            current = ((PGPCompressedData) packet).getDataStream();
        }
        throw new RejectedException("nested too deeply");
    }

    /** The signatures behind the file, or null. */
    private static PGPSignatureList signatures(PGPObjectFactory packets) throws IOException {
        Object packet = packets.nextObject();
        while (packet instanceof PGPMarker || packet instanceof PGPPadding) {
            packet = packets.nextObject();
        }
        return packet instanceof PGPSignatureList ? (PGPSignatureList) packet : null;
    }

    private static long copy(InputStream in, OutputStream out, long maxSize, SignatureCheck check)
        throws RejectedException, IOException {
        byte[] buffer = new byte[64 * 1024];
        long total = 0;
        for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
            total += n;
            if (total > maxSize) {
                throw new RejectedException("larger than allowed after decryption");
            }
            if (check != null) {
                check.update(buffer, n);
            }
            try {
                out.write(buffer, 0, n);
            } catch (IOException e) {
                throw new OutputException(e);
            }
        }
        return total;
    }

    /** Stops a tiny compressed upload from expanding into a huge packet that would be held in memory. */
    private static final class Budget extends FilterInputStream {
        private long left = OVERHEAD_LIMIT;

        Budget(InputStream in) {
            super(in);
        }

        void restrict() {
            left = OVERHEAD_LIMIT;
        }

        void lift() {
            left = Long.MAX_VALUE;
        }

        private int spend(int n) throws IOException {
            if (n > 0 && (left -= n) < 0) {
                throw new IOException("too much data around the file");
            }
            return n;
        }

        @Override
        public int read() throws IOException {
            int b = super.read();
            spend(b < 0 ? 0 : 1);
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            return spend(super.read(b, off, len));
        }
    }
}
