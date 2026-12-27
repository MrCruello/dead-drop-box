package org.deaddrop.core;

import java.util.Date;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.Features;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPKeyRingGenerator;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPKeyGenerator;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider;

/** Generates the three OpenPGP keys. Slow for PQ_HIGH: SLH-DSA-256s signs with millions of hash calls. */
public final class KeyFactory {
    private KeyFactory() {
    }

    public static PGPSecretKeyRing generate(KeyKind kind, String userId) throws PGPException {
        switch (kind) {
            case PQ_HIGH:
                return v6(PGPKeyPairGenerator::generateMLDSA87Ed448KeyPair, userId)
                    .addSigningSubkey(PGPKeyPairGenerator::generateSLHDSAShake256sKeyPair)
                    .addEncryptionSubkey(PGPKeyPairGenerator::generateMLKEM1024X448KeyPair)
                    .build().getPGPSecretKeyRing();
            case PQ_HYBRID:
                return v6(PGPKeyPairGenerator::generateMLDSA65Ed25519KeyPair, userId)
                    .addEncryptionSubkey(PGPKeyPairGenerator::generateMLKEM768X25519KeyPair)
                    .build().getPGPSecretKeyRing();
            default:
                return v4Curve25519(userId);
        }
    }

    private static OpenPGPKeyGenerator.WithPrimaryKey v6(
        org.bouncycastle.openpgp.api.KeyPairGeneratorCallback primary, String userId) throws PGPException {
        OpenPGPKeyGenerator generator = new OpenPGPKeyGenerator(
            new BcOpenPGPImplementation(), PublicKeyPacket.VERSION_6, true, new Date());
        return generator.withPrimaryKey(primary,
            SignatureParameters.Callback.Util.modifyHashedSubpackets(subpackets -> {
                // The library defaults to a certify-only primary that expires after five years.
                subpackets.removePacketsOfType(SignatureSubpacketTags.KEY_FLAGS);
                subpackets.setKeyFlags(true, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA);
                subpackets.removePacketsOfType(SignatureSubpacketTags.KEY_EXPIRE_TIME);
                return subpackets;
            })).addUserId(userId);
    }

    /** Uses the original ("legacy") Curve25519 encodings because those are what GnuPG understands. */
    private static PGPSecretKeyRing v4Curve25519(String userId) throws PGPException {
        PGPKeyPairGenerator generator = new BcPGPKeyPairGeneratorProvider()
            .get(PublicKeyPacket.VERSION_4, new Date());
        PGPKeyPair primary = generator.generateLegacyEd25519KeyPair();
        PGPKeyPair encryption = generator.generateLegacyX25519KeyPair();

        PGPSignatureSubpacketGenerator certification = new PGPSignatureSubpacketGenerator();
        certification.setKeyFlags(true, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA);
        certification.setPreferredSymmetricAlgorithms(false,
            new int[] {SymmetricKeyAlgorithmTags.AES_256, SymmetricKeyAlgorithmTags.AES_128});
        certification.setPreferredHashAlgorithms(false,
            new int[] {HashAlgorithmTags.SHA512, HashAlgorithmTags.SHA256});
        // Announce SEIPD v1 only, so GnuPG does not pick its non-standard OCB packet.
        certification.setFeature(false, Features.FEATURE_MODIFICATION_DETECTION);
        certification.setIssuerFingerprint(false, primary.getPublicKey());
        PGPSignatureSubpacketGenerator binding = new PGPSignatureSubpacketGenerator();
        binding.setKeyFlags(true, KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE);
        binding.setIssuerFingerprint(false, primary.getPublicKey());

        PGPKeyRingGenerator ring = new PGPKeyRingGenerator(PGPSignature.POSITIVE_CERTIFICATION, primary, userId,
            new BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1), certification.generate(), null,
            new BcPGPContentSignerBuilder(primary.getPublicKey().getAlgorithm(), HashAlgorithmTags.SHA512), null);
        ring.addSubKey(encryption, binding.generate(), null);
        return ring.generateSecretKeyRing();
    }
}
