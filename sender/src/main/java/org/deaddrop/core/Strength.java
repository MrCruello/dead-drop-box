package org.deaddrop.core;

import org.bouncycastle.bcpg.BCPGKey;
import org.bouncycastle.bcpg.ECPublicBCPGKey;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPPublicKey;

/**
 * Rates public keys by NIST's transition timeline of 30 December 2026, from best to worst:
 * https://csrc.nist.gov/projects/crypto-transitions/timelines
 */
enum Strength {
    /** Also combinations with an older curve, which NIST allows beside an approved algorithm. */
    POST_QUANTUM,
    /** Acceptable through 2028: RSA from 3072 bits, P-384, P-521. Curve448 counts as one of these. */
    ACCEPTABLE,
    /** RSA below 3072 bits. Acceptable to NIST as well, but not for new senders here. */
    WEAK,
    /** Curves below 384 bits and other special curves: disallowed after 2027. */
    OUTDATED,
    UNSUPPORTED;

    /** 1 January 2028, 00:00 UTC. */
    static final long OUTDATED_ENDS = 1_830_297_600_000L;

    static Strength of(PGPPublicKey key) {
        switch (key.getAlgorithm()) {
            case PublicKeyAlgorithmTags.MLDSA65_Ed25519:
            case PublicKeyAlgorithmTags.MLDSA87_Ed448:
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
            case PublicKeyAlgorithmTags.MLKEM768_X25519:
            case PublicKeyAlgorithmTags.MLKEM1024_X448:
                return POST_QUANTUM;
            case PublicKeyAlgorithmTags.Ed448:
            case PublicKeyAlgorithmTags.X448:
                return ACCEPTABLE;
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_SIGN:
            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
                return key.getBitStrength() >= 3072 ? ACCEPTABLE : key.getBitStrength() >= 2048 ? WEAK : UNSUPPORTED;
            case PublicKeyAlgorithmTags.ECDSA:
            case PublicKeyAlgorithmTags.ECDH:
                String curve = curve(key);
                return curve.equals("P-384") || curve.equals("P-521") ? ACCEPTABLE : OUTDATED;
            case PublicKeyAlgorithmTags.Ed25519:
            case PublicKeyAlgorithmTags.EDDSA_LEGACY:
            case PublicKeyAlgorithmTags.X25519:
                return OUTDATED;
            default:
                return UNSUPPORTED;
        }
    }

    /** The name of the elliptic curve of an ECDSA or ECDH key. */
    static String curve(PGPPublicKey key) {
        BCPGKey material = key.getPublicKeyPacket().getKey();
        String id = material instanceof ECPublicBCPGKey ? ((ECPublicBCPGKey) material).getCurveOID().getId() : "";
        switch (id) {
            case "1.2.840.10045.3.1.7":
                return "P-256";
            case "1.3.132.0.34":
                return "P-384";
            case "1.3.132.0.35":
                return "P-521";
            case "1.3.132.0.10":
                return "secp256k1";
            case "1.3.36.3.3.2.8.1.1.7":
                return "brainpoolP256r1";
            case "1.3.36.3.3.2.8.1.1.11":
                return "brainpoolP384r1";
            case "1.3.36.3.3.2.8.1.1.13":
                return "brainpoolP512r1";
            case "1.3.6.1.4.1.3029.1.5.1":
                return "Curve25519";
            default:
                return "curve " + id;
        }
    }

    boolean isWorseThan(Strength other) {
        return compareTo(other) > 0;
    }

    static Strength worse(Strength a, Strength b) {
        return a.isWorseThan(b) ? a : b;
    }
}
