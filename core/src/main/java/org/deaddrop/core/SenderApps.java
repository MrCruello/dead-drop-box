package org.deaddrop.core;

import java.io.BufferedReader;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** The encryption apps for senders, which the release build packs into this program. Other builds have none. */
final class SenderApps {
    static final String RELEASES = "https://github.com/MrCruello/dead-drop-box/releases";
    private static final String FOLDER = "/sender-apps/";

    static final class App {
        final String name;
        final long size;
        final String sha256;

        App(String name, long size, String sha256) {
            this.name = name;
            this.size = size;
            this.sha256 = sha256;
        }

        InputStream open() throws IOException {
            InputStream in = SenderApps.class.getResourceAsStream(FOLDER + name);
            if (in == null) {
                throw new FileNotFoundException(name);
            }
            return in;
        }

        String title() {
            return name.endsWith(".html") ? "Any browser: save this page, then open it"
                : name.endsWith(".apk") ? "Android 8 or later"
                : name.endsWith(".zip") ? "Windows 10 or 11: unpack, then start DeadDropEncrypt"
                : "Linux and macOS with Java 17 or later";
        }

        /** The browser page has a neutral type too, so that no browser runs it from this server's address. */
        String type() {
            return name.endsWith(".apk") ? "application/vnd.android.package-archive"
                : name.endsWith(".zip") ? "application/zip" : "application/octet-stream";
        }
    }

    private SenderApps() {
    }

    /** Reads the index, which has one "NAME SIZE SHA256" per line. */
    static List<App> builtIn() throws IOException {
        InputStream index = SenderApps.class.getResourceAsStream(FOLDER + "index.txt");
        if (index == null) {
            return Collections.emptyList();
        }
        List<App> apps = new ArrayList<>();
        try (BufferedReader lines = new BufferedReader(new InputStreamReader(index, StandardCharsets.UTF_8))) {
            for (String line = lines.readLine(); line != null; line = lines.readLine()) {
                String[] parts = line.split(" ");
                apps.add(new App(parts[0], Long.parseLong(parts[1]), parts[2]));
            }
        }
        return apps;
    }
}
