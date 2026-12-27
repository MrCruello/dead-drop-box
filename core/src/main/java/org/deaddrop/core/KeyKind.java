package org.deaddrop.core;

/** The three keys a drop box offers, in the order a sender should prefer them. */
public enum KeyKind {
    PQ_HIGH("1", "Post-quantum, highest security",
        "OpenPGP v6: ML-DSA-87+Ed448, SLH-DSA-SHAKE-256s, ML-KEM-1024+X448"),
    PQ_HYBRID("2", "Post-quantum, Curve25519 hybrid",
        "OpenPGP v6: ML-DSA-65+Ed25519, ML-KEM-768+X25519"),
    CURVE25519("3", "Classic Curve25519, works with GnuPG",
        "OpenPGP v4: Ed25519, X25519. Not post-quantum");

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
}
