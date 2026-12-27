package org.deaddrop.core;

import java.util.Locale;
import org.bouncycastle.util.encoders.Hex;

/** Shows a fingerprint in groups of four digits, so people can compare it. */
final class Fingerprint {
    private Fingerprint() {
    }

    static String group(byte[] fingerprint) {
        String hex = Hex.toHexString(fingerprint).toUpperCase(Locale.ROOT);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < hex.length(); i += 4) {
            if (i > 0) {
                out.append(' ');
            }
            out.append(hex, i, Math.min(hex.length(), i + 4));
        }
        return out.toString();
    }
}
