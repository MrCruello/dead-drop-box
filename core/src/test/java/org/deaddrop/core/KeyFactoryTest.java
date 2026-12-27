package org.deaddrop.core;

import static org.bouncycastle.bcpg.PublicKeyAlgorithmTags.*;
import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class KeyFactoryTest {
    @ParameterizedTest
    @EnumSource(KeyKind.class)
    void generatesTheRequestedAlgorithms(KeyKind kind) throws Exception {
        long start = System.nanoTime();
        PGPSecretKeyRing ring = KeyFactory.generate(kind, "Dead drop");
        System.out.println(kind + " generated in " + (System.nanoTime() - start) / 1_000_000 + " ms");

        List<Integer> algorithms = new ArrayList<>();
        for (java.util.Iterator<PGPPublicKey> it = ring.getPublicKeys(); it.hasNext(); ) {
            PGPPublicKey key = it.next();
            algorithms.add(key.getAlgorithm());
            assertEquals(kind == KeyKind.CURVE25519 ? 4 : 6, key.getVersion());
            assertEquals(0, key.getValidSeconds(), "must not expire");
        }
        switch (kind) {
            case PQ_HIGH:
                assertEquals(List.of(MLDSA87_Ed448, SLHDSA_SHAKE_256s, MLKEM1024_X448), algorithms);
                break;
            case PQ_HYBRID:
                assertEquals(List.of(MLDSA65_Ed25519, MLKEM768_X25519), algorithms);
                break;
            default:
                assertEquals(List.of(EDDSA_LEGACY, ECDH), algorithms);
        }

        // The high-level API checks every binding signature before it reports a usable component key.
        OpenPGPKey key = new OpenPGPKey(ring, new BcOpenPGPImplementation());
        assertEquals(1, key.getEncryptionKeys().size());
        assertEquals(kind == KeyKind.PQ_HIGH ? 2 : 1, key.getSigningKeys().size());
        OpenPGPCertificate.OpenPGPComponentKey primary = key.getPrimaryKey();
        assertTrue(primary.hasKeyFlags(new java.util.Date(), KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA));
    }
}
