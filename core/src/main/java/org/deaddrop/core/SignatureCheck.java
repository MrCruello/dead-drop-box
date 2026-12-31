package org.deaddrop.core;

import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.bcpg.sig.IntendedRecipientFingerprint;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPOnePassSignature;
import org.bouncycastle.openpgp.PGPOnePassSignatureList;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.PGPSignatureSubpacketVector;
import org.bouncycastle.openpgp.api.OpenPGPDefaultPolicy;
import org.bouncycastle.openpgp.api.OpenPGPPolicy;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider;

/** Checks the signatures of approved senders while a file passes by. One valid signature is enough. */
final class SignatureCheck {
    /** Each one costs a hash calculation over the whole file. */
    private static final int MAX_SIGNATURES = 8;
    /** Clocks of phones and computers are not always right. */
    private static final long CLOCK_TOLERANCE_MS = 24L * 60 * 60 * 1000;
    private static final OpenPGPPolicy POLICY = new OpenPGPDefaultPolicy();

    private static final class Pending {
        final ApprovedSenders.Sender sender;
        final PGPPublicKey key;
        final PGPOnePassSignature announced;

        Pending(ApprovedSenders.Sender sender, PGPPublicKey key, PGPOnePassSignature announced) {
            this.sender = sender;
            this.key = key;
            this.announced = announced;
        }
    }

    private final int count;
    /** By position of the announcement in front of the file. */
    private final Map<Integer, Pending> pending = new LinkedHashMap<>();

    /** @param announced what stands in front of the file, or null when it is not signed */
    SignatureCheck(PGPOnePassSignatureList announced, List<ApprovedSenders.Sender> senders, Date now)
        throws RejectedException, PGPException {
        if (announced == null || announced.isEmpty()) {
            throw new RejectedException("not signed");
        }
        count = announced.size();
        if (count > MAX_SIGNATURES) {
            throw new RejectedException("too many signatures");
        }
        for (int i = 0; i < count; i++) {
            PGPOnePassSignature signature = announced.get(i);
            Pending found = find(signature, senders, now);
            if (found != null && isDocument(signature.getSignatureType())
                && POLICY.isAcceptableDocumentSignatureHashAlgorithm(signature.getHashAlgorithm(), now)) {
                signature.init(new BcPGPContentVerifierBuilderProvider(), found.key);
                pending.put(i, found);
            }
        }
        if (pending.isEmpty()) {
            throw new RejectedException("not signed by an approved sender, but by key "
                + announced.get(0).getKeyIdentifier());
        }
    }

    private static Pending find(PGPOnePassSignature signature, List<ApprovedSenders.Sender> senders, Date now) {
        KeyIdentifier wanted = signature.getKeyIdentifier();
        for (ApprovedSenders.Sender sender : senders) {
            // The cheap test first: judging whether a key may sign takes several signature checks.
            if (wanted.isWildcard() || sender.ring.getPublicKey(wanted) == null) {
                continue;
            }
            for (PGPPublicKey key : sender.signingKeys(now)) {
                if (wanted.matchesExplicit(key.getKeyIdentifier())) {
                    return new Pending(sender, key, signature);
                }
            }
        }
        return null;
    }

    private static boolean isDocument(int type) {
        return type == PGPSignature.BINARY_DOCUMENT || type == PGPSignature.CANONICAL_TEXT_DOCUMENT;
    }

    void update(byte[] data, int length) {
        for (Pending p : pending.values()) {
            p.announced.update(data, 0, length);
        }
    }

    /**
     * @param signatures what follows the file, or null
     * @param recipient the primary key fingerprint of the drop box key the message was encrypted to
     */
    ApprovedSenders.Sender verify(PGPSignatureList signatures, byte[] recipient) throws RejectedException {
        if (signatures == null || signatures.size() != count) {
            throw new RejectedException("the signature is missing");
        }
        String problem = "";
        for (Map.Entry<Integer, Pending> entry : pending.entrySet()) {
            Pending p = entry.getValue();
            // The signatures follow the file in the opposite order of their announcements.
            String found = problem(signatures.get(count - 1 - entry.getKey()), p, recipient);
            if (found == null) {
                return p.sender;
            }
            problem = "of " + p.sender.name + " " + found;
        }
        throw new RejectedException("signature " + problem);
    }

    /** @return null when the signature is good */
    private static String problem(PGPSignature signature, Pending p, byte[] recipient) {
        try {
            PGPSignatureSubpacketVector facts = signature.getHashedSubPackets();
            if (signature.getVersion() != p.key.getVersion() || signature.getKeyAlgorithm() != p.key.getAlgorithm()
                || signature.getSignatureType() != p.announced.getSignatureType()
                || signature.getHashAlgorithm() != p.announced.getHashAlgorithm()
                || facts == null || facts.getSignatureCreationTime() == null
                || !POLICY.hasAcceptableDocumentSignatureHashAlgorithm(signature)
                || !POLICY.hasNoCriticalUnknownNotations(signature)
                || !POLICY.hasNoCriticalUnknownSubpackets(signature)
                || !p.announced.verify(signature)) {
                return "is not valid";
            }
            long created = facts.getSignatureCreationTime().getTime();
            long now = System.currentTimeMillis();
            long life = facts.getSignatureExpirationTime() * 1000;
            if (created > now + CLOCK_TOLERANCE_MS || created < p.key.getCreationTime().getTime()) {
                return "has an impossible date";
            }
            if (life > 0 && created + life <= now) {
                return "has expired";
            }
            IntendedRecipientFingerprint[] intended = facts.getIntendedRecipientFingerprints();
            for (IntendedRecipientFingerprint one : intended) {
                if (Arrays.equals(one.getFingerprint(), recipient)) {
                    return null;
                }
            }
            return intended.length == 0 ? null : "was made for another recipient";
        } catch (PGPException | RuntimeException e) {
            return "is damaged";
        }
    }
}
