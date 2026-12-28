package org.deaddrop.core;

import java.util.Date;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;

/** An unlocked private key, ready to sign files. */
public final class Signer {
    /** The key this signs with. */
    public final SigningKey key;
    private final PGPPublicKey publicKey;
    private final PGPPrivateKey privateKey;

    Signer(SigningKey key, PGPPublicKey publicKey, PGPPrivateKey privateKey) {
        this.key = key;
        this.publicKey = publicKey;
        this.privateKey = privateKey;
    }

    /** Names the recipient inside the signature, so the recipient cannot pass the file on as if sent by this signer. */
    PGPSignatureGenerator start(PGPPublicKey recipient) throws PGPException {
        PGPSignatureGenerator signature = new PGPSignatureGenerator(
            new BcPGPContentSignerBuilder(publicKey.getAlgorithm(), HashAlgorithmTags.SHA512), publicKey);
        signature.init(PGPSignature.BINARY_DOCUMENT, privateKey);
        PGPSignatureSubpacketGenerator facts = new PGPSignatureSubpacketGenerator();
        facts.setSignatureCreationTime(true, new Date());
        facts.setIssuerFingerprint(false, publicKey);
        facts.addIntendedRecipientFingerprint(false, recipient);
        signature.setHashedSubpackets(facts.generate());
        return signature;
    }
}
