package org.deaddrop.core;

import java.io.IOException;

/** What was offered as a sender's public key cannot be used as one. The message is for the owner of the drop box. */
public final class PublicKeyException extends IOException {
    enum Reason { NOT_A_KEY, PRIVATE, SEVERAL, UNUSABLE, OUTDATED }

    private static final long serialVersionUID = 1L;

    final Reason reason;

    PublicKeyException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }
}
