package org.deaddrop.core;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** An address or CIDR block. Only accepts numeric addresses, so parsing never causes a DNS lookup. */
public final class IpRange {
    private final byte[] network;
    private final int bits;

    private IpRange(byte[] network, int bits) {
        this.network = network;
        this.bits = bits;
    }

    public static IpRange parse(String text) {
        String[] parts = text.trim().split("/", -1);
        InetAddress address = parts.length <= 2 ? numeric(parts[0]) : null;
        if (address == null) {
            throw new IllegalArgumentException("Not an IP address or range: " + text);
        }
        int max = address.getAddress().length * 8;
        int bits = max;
        if (parts.length == 2) {
            try {
                bits = Integer.parseInt(parts[1]);
            } catch (NumberFormatException e) {
                bits = -1;
            }
            if (bits < 0 || bits > max) {
                throw new IllegalArgumentException("Not an IP address or range: " + text);
            }
        }
        return new IpRange(address.getAddress(), bits);
    }

    /** Returns null unless the text is a literal IPv4 or IPv6 address. */
    public static InetAddress numeric(String text) {
        boolean v4 = text.matches("\\d{1,3}(\\.\\d{1,3}){3}");
        boolean v6 = text.indexOf(':') >= 0 && text.matches("[0-9a-fA-F:.]{2,45}");
        if (!v4 && !v6) {
            return null;
        }
        try {
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    public boolean contains(InetAddress address) {
        byte[] candidate = address.getAddress();
        if (candidate.length != network.length) {
            return false;
        }
        for (int i = 0; i < bits; i++) {
            int mask = 0x80 >> (i % 8);
            if ((candidate[i / 8] & mask) != (network[i / 8] & mask)) {
                return false;
            }
        }
        return true;
    }
}
