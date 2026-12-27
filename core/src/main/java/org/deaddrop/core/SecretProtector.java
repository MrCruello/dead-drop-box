package org.deaddrop.core;

import java.security.GeneralSecurityException;

/** Protects secret keys at rest in a way that can be undone without a person present. */
public interface SecretProtector {
    byte[] protect(byte[] secret) throws GeneralSecurityException;

    byte[] unprotect(byte[] stored) throws GeneralSecurityException;
}
