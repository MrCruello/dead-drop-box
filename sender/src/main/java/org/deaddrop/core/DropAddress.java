package org.deaddrop.core;

import java.net.URI;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** The web address that a drop box with a public URL puts into the name of its keys. */
public final class DropAddress {
    /** Exactly what the drop box writes, so no other text in a key can become an address. Same as in keys.js. */
    private static final Pattern NAME = Pattern.compile("Dead drop box \\((https?://"
        + "(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\\[[0-9a-f:.]+\\])(?::([0-9]{1,5}))?(?:/[A-Za-z0-9._~!$&'()*+,;=:@%-]*)*)\\)");

    private DropAddress() {
    }

    /** @return the address without a final slash, or null when the name has none */
    public static String fromKeyName(String name) {
        Matcher m = NAME.matcher(name);
        if (!m.matches()) {
            return null;
        }
        int port = m.group(2) == null ? 1 : Integer.parseInt(m.group(2));
        if (port < 1 || port > 65535) {
            return null;
        }
        try {
            return URI.create(m.group(1)).getHost() == null ? null : m.group(1).replaceAll("/+$", "");
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static boolean isOnion(String address) {
        return URI.create(address).getHost().endsWith(".onion");
    }

    /** True when others on the way can read and change what is sent. */
    public static boolean isExposed(String address) {
        String host = URI.create(address).getHost();
        return address.startsWith("http://") && !isOnion(address) && !host.equals("localhost")
            && !host.equals("127.0.0.1") && !host.equals("[::1]");
    }
}
