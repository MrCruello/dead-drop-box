package org.deaddrop.core;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPKeyRing;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

/** Decides which OpenPGP keys may sign files. Senders and drop boxes follow the same rules. */
final class SigningKeys {
    private SigningKeys() {
    }

    static OpenPGPCertificate certificate(PGPKeyRing ring) {
        // The library's default policy refuses SHA-1, MD5 and signing subkeys that do not confirm their owner.
        return ring instanceof PGPSecretKeyRing
            ? new OpenPGPKey((PGPSecretKeyRing) ring, new BcOpenPGPImplementation())
            : new OpenPGPCertificate(ring, new BcOpenPGPImplementation());
    }

    /** The keys of this owner that may sign files now: not expired, not revoked, and strong enough. */
    static List<PGPPublicKey> usable(OpenPGPCertificate certificate, Date now) {
        List<PGPPublicKey> found = new ArrayList<>();
        for (OpenPGPCertificate.OpenPGPComponentKey component : certificate.getSigningKeys(now)) {
            PGPPublicKey key = component.getPGPPublicKey();
            boolean ended = strength(certificate, key) == Strength.OUTDATED && now.getTime() >= Strength.OUTDATED_ENDS;
            if (Strength.of(key) != Strength.UNSUPPORTED && name(key) != null && !ended) {
                found.add(key);
            }
        }
        return found;
    }

    /** A signing key is worth no more than the main key that vouches for it: who breaks that one can add others. */
    static Strength strength(OpenPGPCertificate certificate, PGPPublicKey key) {
        return Strength.worse(Strength.of(key), mainStrength(certificate));
    }

    /** Main keys of a kind that may not sign files itself, such as DSA, were tolerated so far. They end as well. */
    static Strength mainStrength(OpenPGPCertificate certificate) {
        Strength main = Strength.of(certificate.getPrimaryKey().getPGPPublicKey());
        return main == Strength.UNSUPPORTED ? Strength.OUTDATED : main;
    }

    /** For people, or null when this kind of key is not accepted. */
    static String name(PGPPublicKey key) {
        switch (key.getAlgorithm()) {
            case PublicKeyAlgorithmTags.MLDSA87_Ed448:
                return "ML-DSA-87+Ed448";
            case PublicKeyAlgorithmTags.MLDSA65_Ed25519:
                return "ML-DSA-65+Ed25519";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
                return "SLH-DSA-SHAKE-128s";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
                return "SLH-DSA-SHAKE-128f";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
                return "SLH-DSA-SHAKE-256s";
            case PublicKeyAlgorithmTags.Ed448:
                return "Ed448";
            case PublicKeyAlgorithmTags.Ed25519:
            case PublicKeyAlgorithmTags.EDDSA_LEGACY:
                return "Ed25519";
            case PublicKeyAlgorithmTags.ECDSA:
                return "ECDSA " + Strength.curve(key);
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_SIGN:
                return "RSA " + key.getBitStrength();
            default:
                return null;
        }
    }
}
