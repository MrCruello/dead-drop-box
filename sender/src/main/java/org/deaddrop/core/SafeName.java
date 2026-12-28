package org.deaddrop.core;

import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Turns a file name chosen by an anonymous sender into one that is safe on every platform. */
public final class SafeName {
    private static final int MAX_BYTES = 150;

    private SafeName() {
    }

    public static String choose(String insideMessage, String uploadName) {
        String name = clean(insideMessage);
        if (name.isEmpty()) {
            name = clean(uploadName).replaceFirst("(?i)\\.(pgp|gpg|asc)$", "");
        }
        return name.isEmpty()
            ? "drop-" + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(new Date()) : name;
    }

    static String clean(String name) {
        if (name == null) {
            return "";
        }
        String base = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
        StringBuilder out = new StringBuilder();
        base.codePoints().forEach(c -> {
            int type = Character.getType(c);
            boolean invisible = type == Character.CONTROL || type == Character.FORMAT || type == Character.SURROGATE
                || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR
                || type == Character.UNASSIGNED || type == Character.PRIVATE_USE;
            if (invisible) {
                return;
            }
            out.appendCodePoint("<>:\"|?*".indexOf(c) >= 0 ? '_' : c);
        });
        // Leading dots hide files; Windows silently drops trailing dots and spaces.
        String clean = out.toString().replaceFirst("^[.\\s]+", "").replaceFirst("[.\\s]+$", "");
        if (clean.equals("_CONSOLE")) {
            // The OpenPGP marker for "for your eyes only", not a name.
            return "";
        }
        if (clean.matches("(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\..*)?")) {
            clean = "_" + clean;
        }
        return shorten(clean, MAX_BYTES);
    }

    /** Shortens to a byte limit while keeping the extension. */
    static String shorten(String name, int maxBytes) {
        int dot = name.lastIndexOf('.');
        String extension = dot > 0 && name.length() - dot <= 12 ? name.substring(dot) : "";
        String stem = name.substring(0, name.length() - extension.length());
        while (utf8(stem + extension) > maxBytes && !stem.isEmpty()) {
            stem = stem.substring(0, stem.offsetByCodePoints(stem.length(), -1));
        }
        return stem + extension;
    }

    private static int utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8).length;
    }

    /** "report.pdf", 2 becomes "report (2).pdf". */
    public static String numbered(String name, int n) {
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(0, dot) + " (" + n + ")" + name.substring(dot) : name + " (" + n + ")";
    }
}
