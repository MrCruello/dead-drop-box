package org.deaddrop.core;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.util.encoders.Hex;

/** Argon2id with the OWASP minimum of 19 MiB and two passes, which a phone can still afford per login. */
final class PasswordHash {
    private static final int MEMORY_KIB = 19 * 1024;
    private static final int PASSES = 2;

    private PasswordHash() {
    }

    static String create(char[] password) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return "argon2id:" + MEMORY_KIB + ":" + PASSES + ":" + Hex.toHexString(salt) + ":"
            + Hex.toHexString(derive(password, salt, MEMORY_KIB, PASSES));
    }

    static boolean verify(String stored, char[] password) {
        String[] parts = stored.split(":");
        if (parts.length != 5 || !parts[0].equals("argon2id")) {
            return false;
        }
        byte[] actual = derive(password, Hex.decode(parts[3]), Integer.parseInt(parts[1]), Integer.parseInt(parts[2]));
        return MessageDigest.isEqual(actual, Hex.decode(parts[4]));
    }

    private static byte[] derive(char[] password, byte[] salt, int memory, int passes) {
        ByteBuffer utf8 = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] secret = new byte[utf8.remaining()];
        utf8.get(secret);
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withSalt(salt)
            .withMemoryAsKB(memory).withIterations(passes).withParallelism(1).build());
        byte[] out = new byte[32];
        generator.generateBytes(secret, out);
        Arrays.fill(secret, (byte) 0);
        return out;
    }
}
