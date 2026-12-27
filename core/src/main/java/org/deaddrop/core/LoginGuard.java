package org.deaddrop.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/** Checks HTTP Basic credentials and slows down guessing. */
final class LoginGuard {
    enum Outcome { OK, DENIED, TOO_MANY }

    static final int MAX_FAILURES = 10;
    static final long WINDOW_MS = 60_000;
    private static final int MAX_TRACKED = 10_000;

    private static final class Failures {
        long windowStart;
        int count;
    }

    private final String username;
    private final String passwordHash;
    private final byte[] cacheSalt = new byte[32];
    /** Salted digest of the last header that passed, so browsers do not pay for Argon2 on every request. */
    private volatile byte[] lastGood = new byte[0];
    private final Object hashing = new Object();
    private final Map<String, Failures> failures = new LinkedHashMap<String, Failures>() {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Failures> eldest) {
            return size() > MAX_TRACKED;
        }
    };

    LoginGuard(Settings settings) {
        username = settings.username;
        passwordHash = settings.passwordHash;
        new SecureRandom().nextBytes(cacheSalt);
    }

    Outcome check(String client, String authorization, long now) {
        if (passwordHash.isEmpty()) {
            return Outcome.OK;
        }
        if (authorization == null || !authorization.regionMatches(true, 0, "Basic ", 0, 6)) {
            return Outcome.DENIED;
        }
        byte[] digest = digest(authorization);
        // Checked before the limit: an attacker sharing the owner's gateway address must not lock the owner out.
        if (MessageDigest.isEqual(digest, lastGood)) {
            return Outcome.OK;
        }
        if (isBlocked(client, now)) {
            return Outcome.TOO_MANY;
        }
        // One at a time bounds memory, and re-checking inside bounds the attempts that slip in parallel.
        synchronized (hashing) {
            if (isBlocked(client, now)) {
                return Outcome.TOO_MANY;
            }
            if (matches(authorization.substring(6).trim())) {
                lastGood = digest;
                return Outcome.OK;
            }
            recordFailure(client, now);
            return Outcome.DENIED;
        }
    }

    private boolean matches(String encoded) {
        String decoded;
        try {
            decoded = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return false;
        }
        int colon = decoded.indexOf(':');
        if (colon < 0) {
            return false;
        }
        boolean user = MessageDigest.isEqual(decoded.substring(0, colon).getBytes(StandardCharsets.UTF_8),
            username.getBytes(StandardCharsets.UTF_8));
        // Always hash, so response time does not reveal whether the username exists.
        boolean password = PasswordHash.verify(passwordHash, decoded.substring(colon + 1).toCharArray());
        return user & password;
    }

    private boolean isBlocked(String client, long now) {
        synchronized (failures) {
            Failures f = failures.get(client);
            return f != null && now - f.windowStart < WINDOW_MS && f.count >= MAX_FAILURES;
        }
    }

    private void recordFailure(String client, long now) {
        synchronized (failures) {
            Failures f = failures.get(client);
            if (f == null || now - f.windowStart >= WINDOW_MS) {
                f = new Failures();
                f.windowStart = now;
                failures.put(client, f);
            }
            f.count++;
        }
    }

    private byte[] digest(String header) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(cacheSalt);
            return sha.digest(header.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
