package org.deaddrop.core;

/**
 * The keys a drop box offers, in the order a sender should prefer them. Number 3 was a Curve25519 key until version
 * 1.5 and is not used again, so that nobody confuses the two.
 */
public enum KeyKind {
    PQ_HIGH("1", "Post-quantum, highest security",
        "OpenPGP v6: ML-DSA-87+Ed448, SLH-DSA-SHAKE-256s, ML-KEM-1024+X448"),
    PQ_HYBRID("2", "Post-quantum, Curve25519 hybrid",
        "OpenPGP v6: ML-DSA-65+Ed25519, ML-KEM-768+X25519"),
    P521("4", "Classic P-521, works with GnuPG",
        "OpenPGP v4: ECDSA P-521, ECDH P-521. Not post-quantum: a file recorded today could be read by a future quantum"
            + " computer. Use key 1 or 2 if you can");

    /** The number of the Curve25519 key that earlier versions offered. */
    static final String RETIRED = "3";

    public final String id;
    public final String title;
    public final String algorithms;

    KeyKind(String id, String title, String algorithms) {
        this.id = id;
        this.title = title;
        this.algorithms = algorithms;
    }

    public static KeyKind byId(String id) {
        for (KeyKind k : values()) {
            if (k.id.equals(id)) {
                return k;
            }
        }
        return null;
    }

    boolean isOffered(Settings settings) {
        return this != P521 || settings.offerP521;
    }
}
