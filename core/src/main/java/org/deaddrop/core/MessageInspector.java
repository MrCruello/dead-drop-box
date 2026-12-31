package org.deaddrop.core;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.PacketTags;

/**
 * Decides from the first bytes of an upload whether it is an integrity-protected OpenPGP message addressed to one of
 * our keys. Runs before any cryptography, on fully untrusted input, so every length is bounded here.
 */
public final class MessageInspector {
    public enum Verdict { ACCEPT, REJECT, NEED_MORE }

    /** Enough for many recipients; the largest session key packet we use is about 1.7 KB. */
    public static final int PREFIX_LIMIT = 64 * 1024;
    private static final int MAX_LEADING_PACKET = 16 * 1024;
    private static final String ARMOR_HEADER = "-----BEGIN PGP MESSAGE-----";

    private final List<DropKey> keys;

    private final boolean allowHidden;

    public MessageInspector(List<DropKey> keys) {
        this(keys, true);
    }

    /** @param allowHidden whether a message that does not name its key counts, because it could be for one of these */
    MessageInspector(List<DropKey> keys, boolean allowHidden) {
        this.keys = keys;
        this.allowHidden = allowHidden;
    }

    /** @param complete true when the prefix is the entire upload */
    public Verdict inspect(byte[] prefix, boolean complete) {
        boolean noMoreComing = complete || prefix.length >= PREFIX_LIMIT;
        try {
            if (prefix.length == 0) {
                throw new EOFException();
            }
            return scan(open(new ByteArrayInputStream(prefix), prefix)) ? Verdict.ACCEPT : Verdict.REJECT;
        } catch (EOFException e) {
            return noMoreComing ? Verdict.REJECT : Verdict.NEED_MORE;
        } catch (IOException | RuntimeException e) {
            // Armor cut in the middle of a line also surfaces here, so only a full prefix is conclusive.
            return noMoreComing || !isArmored(prefix) ? Verdict.REJECT : Verdict.NEED_MORE;
        }
    }

    /** Returns the binary packet stream, removing ASCII armor when present. */
    static InputStream open(InputStream in, byte[] prefix) throws IOException {
        if ((prefix[0] & 0x80) != 0) {
            return in;
        }
        String text = new String(prefix, 0, Math.min(prefix.length, 256), StandardCharsets.ISO_8859_1).trim();
        if (!text.startsWith(ARMOR_HEADER)) {
            if (ARMOR_HEADER.startsWith(text)) {
                throw new EOFException();
            }
            throw new IOException("not OpenPGP");
        }
        return new ArmoredInputStream(in);
    }

    private static boolean isArmored(byte[] prefix) {
        return (prefix[0] & 0x80) == 0
            && new String(prefix, 0, Math.min(prefix.length, 256), StandardCharsets.ISO_8859_1).trim()
                .startsWith(ARMOR_HEADER);
    }

    private boolean scan(InputStream in) throws IOException {
        boolean forUs = false;
        while (true) {
            int header = read(in);
            if ((header & 0x80) == 0) {
                return false;
            }
            boolean newFormat = (header & 0x40) != 0;
            int tag = newFormat ? header & 0x3f : (header & 0x3c) >> 2;
            if (tag == PacketTags.SYM_ENC_INTEGRITY_PRO) {
                if (!forUs) {
                    return false;
                }
                skipLength(in, newFormat, header);
                int version = read(in);
                return version == 1 || version == 2;
            }
            if (tag != PacketTags.PUBLIC_KEY_ENC_SESSION && tag != PacketTags.SYMMETRIC_KEY_ENC_SESSION
                && tag != PacketTags.MARKER && tag != PacketTags.PADDING) {
                // Includes tag 9, encryption without integrity protection, and GnuPG's non-standard tag 20.
                return false;
            }
            long length = packetLength(in, newFormat, header);
            if (length < 0 || length > MAX_LEADING_PACKET) {
                return false;
            }
            byte[] body = new byte[(int) length];
            for (int i = 0; i < body.length; i++) {
                body[i] = (byte) read(in);
            }
            forUs |= tag == PacketTags.PUBLIC_KEY_ENC_SESSION && isForUs(body);
        }
    }

    private boolean isForUs(byte[] pkesk) {
        if (pkesk.length < 3) {
            return false;
        }
        byte[] id;
        int algorithmAt;
        if (pkesk[0] == 3 && pkesk.length > 9) {
            id = Arrays.copyOfRange(pkesk, 1, 9);
            algorithmAt = 9;
        } else if (pkesk[0] == 6) {
            int idLength = pkesk[1] & 0xff;
            algorithmAt = 2 + idLength;
            if (algorithmAt >= pkesk.length) {
                return false;
            }
            // Skips the key version octet that precedes the fingerprint.
            id = idLength == 0 ? new byte[0] : Arrays.copyOfRange(pkesk, 3, algorithmAt);
        } else {
            return false;
        }
        int algorithm = pkesk[algorithmAt] & 0xff;
        boolean hidden = isZero(id);
        for (DropKey key : keys) {
            for (DropKey.Recipient recipient : key.recipients) {
                if (recipient.publicKey.getAlgorithm() != algorithm) {
                    continue;
                }
                byte[] ours = pkesk[0] == 3 ? longToBytes(recipient.publicKey.getKeyID())
                    : recipient.publicKey.getFingerprint();
                if (hidden && allowHidden || Arrays.equals(ours, id)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isZero(byte[] id) {
        for (byte b : id) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static byte[] longToBytes(long value) {
        return java.nio.ByteBuffer.allocate(8).putLong(value).array();
    }

    private static int read(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) {
            throw new EOFException();
        }
        return b;
    }

    private static long number(InputStream in, int octets) throws IOException {
        long value = 0;
        for (int i = 0; i < octets; i++) {
            value = value << 8 | read(in);
        }
        return value;
    }

    /** Partial and indeterminate lengths return -1: they are not allowed for the packets we look into. */
    private static long packetLength(InputStream in, boolean newFormat, int header) throws IOException {
        if (!newFormat) {
            int type = header & 3;
            return type == 3 ? -1 : number(in, 1 << type);
        }
        int first = read(in);
        if (first < 192) {
            return first;
        }
        if (first < 224) {
            return ((first - 192) << 8) + read(in) + 192;
        }
        return first == 255 ? number(in, 4) : -1;
    }

    private static void skipLength(InputStream in, boolean newFormat, int header) throws IOException {
        packetLength(in, newFormat, header);
    }
}
