package org.deaddrop.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Properties;

/** Everything the user can configure. Stored as a properties file. */
public final class Settings {
    private static final String DEFAULT_KEY_NAME = "Dead drop box";

    public String title = "Dead drop";
    public String bindAddress = "127.0.0.1";
    public int port = 8080;
    /** Address visitors use, for display only. May be empty. */
    public String publicUrl = "";
    /** Path under which the gateway exposes the drop box: empty, or "/like/this". */
    public String pathPrefix = "";
    /** Comma separated addresses or ranges whose X-Forwarded-For header is believed. */
    public String trustedProxies = "127.0.0.1, ::1";
    public String username = "";
    /** Empty means unrestricted access. */
    public String passwordHash = "";
    /** Lets visitors download the encryption apps from the page. */
    public boolean offerApps = true;
    /** Offers and accepts key 4, for senders with GnuPG. It is not post-quantum. */
    public boolean offerP521 = true;
    /** Accepts only files signed by one of the {@link ApprovedSenders}. */
    public boolean requireSignature;
    /** Lets visitors submit their public key for approval. */
    public boolean acceptKeys;
    public int maxUploadMb = 512;
    public int maxDecryptedMb = 2048;
    /** Desktop: a path. Android: a document tree URI. */
    public String outputFolder = "";
    public StartMode startMode = StartMode.OFF;

    public boolean isRestricted() {
        return !passwordHash.isEmpty();
    }

    /** Pass an empty username and password to make the server unrestricted. */
    public void setLogin(String user, char[] password) {
        if (user.isEmpty() && password.length == 0) {
            username = "";
            passwordHash = "";
            return;
        }
        if (user.isEmpty() || user.indexOf(':') >= 0) {
            throw new IllegalArgumentException("The username must not be empty or contain ':'");
        }
        if (password.length < 8) {
            throw new IllegalArgumentException("The password needs at least 8 characters");
        }
        username = user;
        passwordHash = PasswordHash.create(password);
    }

    /** Normalises values and throws IllegalArgumentException with a message for the user. */
    public Settings validate() {
        title = title.trim().isEmpty() ? "Dead drop" : title.trim();
        bindAddress = bindAddress.trim();
        if (IpRange.numeric(bindAddress) == null) {
            throw new IllegalArgumentException("Listen address must be an IP address such as 127.0.0.1 or 0.0.0.0");
        }
        if (port < 1024 || port > 65535) {
            throw new IllegalArgumentException("Port must be between 1024 and 65535");
        }
        if (maxUploadMb < 1 || maxUploadMb > 1024 * 1024 || maxDecryptedMb < 1 || maxDecryptedMb > 1024 * 1024) {
            throw new IllegalArgumentException("Size limits must be between 1 and 1048576 MB");
        }
        String prefix = pathPrefix.trim().replaceAll("/+$", "");
        if (!prefix.isEmpty() && !prefix.startsWith("/")) {
            prefix = "/" + prefix;
        }
        if (!prefix.matches("(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*")) {
            throw new IllegalArgumentException("Path prefix may only contain letters, digits and . _ ~ - /");
        }
        pathPrefix = prefix;
        publicUrl = publicUrl.trim();
        if (!publicUrl.isEmpty()) {
            try {
                URI uri = new URI(publicUrl);
                if (uri.getHost() == null || !uri.getScheme().matches("(?i)https?")) {
                    throw new IllegalArgumentException("Public URL must look like https://drop.example.org/");
                }
            } catch (URISyntaxException e) {
                throw new IllegalArgumentException("Public URL must look like https://drop.example.org/");
            }
        }
        proxies();
        return this;
    }

    /** The name for new keys. It ends up in the public keys, so nothing private from the URL may get into it. */
    public String keyName() {
        if (publicUrl.isEmpty()) {
            return DEFAULT_KEY_NAME;
        }
        URI uri = URI.create(publicUrl);
        String path = uri.getRawPath() == null ? "" : uri.getRawPath().replaceAll("/+$", "");
        return DEFAULT_KEY_NAME + " (" + uri.getScheme().toLowerCase(Locale.ROOT) + "://"
            + uri.getHost().toLowerCase(Locale.ROOT) + (uri.getPort() < 0 ? "" : ":" + uri.getPort()) + path + ")";
    }

    List<IpRange> proxies() {
        List<IpRange> ranges = new ArrayList<>();
        for (String part : trustedProxies.split(",")) {
            if (!part.trim().isEmpty()) {
                ranges.add(IpRange.parse(part));
            }
        }
        return ranges;
    }

    public static Settings load(File file) throws IOException {
        Settings s = new Settings();
        if (!file.exists()) {
            return s;
        }
        Properties p = new Properties();
        try (InputStream in = new FileInputStream(file)) {
            p.load(in);
        }
        s.title = p.getProperty("title", s.title);
        s.bindAddress = p.getProperty("bindAddress", s.bindAddress);
        s.publicUrl = p.getProperty("publicUrl", s.publicUrl);
        s.pathPrefix = p.getProperty("pathPrefix", s.pathPrefix);
        s.trustedProxies = p.getProperty("trustedProxies", s.trustedProxies);
        s.username = p.getProperty("username", s.username);
        s.passwordHash = p.getProperty("passwordHash", s.passwordHash);
        s.outputFolder = p.getProperty("outputFolder", s.outputFolder);
        s.offerApps = Boolean.parseBoolean(p.getProperty("offerApps", "" + s.offerApps));
        try {
            s.offerP521 = isTrue(p, "offerP521", "true");
            s.requireSignature = isTrue(p, "requireSignature", "false");
            s.acceptKeys = isTrue(p, "acceptKeys", "false");
            s.startMode = StartMode.valueOf(p.getProperty("startMode", s.startMode.name()));
            s.port = Integer.parseInt(p.getProperty("port", "" + s.port));
            s.maxUploadMb = Integer.parseInt(p.getProperty("maxUploadMb", "" + s.maxUploadMb));
            s.maxDecryptedMb = Integer.parseInt(p.getProperty("maxDecryptedMb", "" + s.maxDecryptedMb));
            s.validate();
        } catch (IllegalArgumentException e) {
            throw new IOException("Settings file is damaged: " + e.getMessage(), e);
        }
        return s;
    }

    /** Strict, because taking a typing mistake for "false" could open the drop box to everyone. */
    private static boolean isTrue(Properties p, String name, String missing) {
        String value = p.getProperty(name, missing);
        if (!value.equals("true") && !value.equals("false")) {
            throw new IllegalArgumentException(name + " must be true or false");
        }
        return value.equals("true");
    }

    public void save(File file) throws IOException {
        validate();
        Properties p = new Properties();
        p.setProperty("title", title);
        p.setProperty("bindAddress", bindAddress);
        p.setProperty("port", "" + port);
        p.setProperty("publicUrl", publicUrl);
        p.setProperty("pathPrefix", pathPrefix);
        p.setProperty("trustedProxies", trustedProxies);
        p.setProperty("username", username);
        p.setProperty("passwordHash", passwordHash);
        p.setProperty("offerApps", "" + offerApps);
        p.setProperty("offerP521", "" + offerP521);
        p.setProperty("requireSignature", "" + requireSignature);
        p.setProperty("acceptKeys", "" + acceptKeys);
        p.setProperty("maxUploadMb", "" + maxUploadMb);
        p.setProperty("maxDecryptedMb", "" + maxDecryptedMb);
        p.setProperty("outputFolder", outputFolder);
        p.setProperty("startMode", startMode.name());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        p.store(out, "Dead drop box");
        Files2.writeAtomically(file, out.toByteArray());
    }
}
