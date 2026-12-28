package org.deaddrop.desktop;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import org.deaddrop.core.ApprovedSenders;
import org.deaddrop.core.DropKey;
import org.deaddrop.core.KeyVault;
import org.deaddrop.core.OwnerOnly;
import org.deaddrop.core.PendingKeys;
import org.deaddrop.core.Runner;
import org.deaddrop.core.SecretProtector;
import org.deaddrop.core.Settings;

/** Where the desktop version keeps its data, and how it creates a runner for it. */
final class App {
    /** Keys must open without anyone present, so file permissions are the protection. */
    private static final SecretProtector FILE_PERMISSIONS = new SecretProtector() {
        @Override
        public byte[] protect(byte[] secret) {
            return secret.clone();
        }

        @Override
        public byte[] unprotect(byte[] stored) {
            return stored.clone();
        }
    };
    private static final long LOG_LIMIT = 512 * 1024;

    final File dataDir;

    App() throws IOException {
        dataDir = locate();
        if (!dataDir.isDirectory() && !dataDir.mkdirs()) {
            throw new IOException("Cannot create " + dataDir);
        }
        OwnerOnly.apply(dataDir);
    }

    static boolean isWindows() {
        return System.getProperty("os.name").startsWith("Windows");
    }

    static boolean isMac() {
        return System.getProperty("os.name").startsWith("Mac");
    }

    private static File locate() {
        String override = System.getenv("DEADDROP_HOME");
        if (override != null && !override.isEmpty()) {
            return new File(override).getAbsoluteFile();
        }
        String home = System.getProperty("user.home");
        if (isWindows()) {
            String local = System.getenv("LOCALAPPDATA");
            return new File(local != null ? local : home + "\\AppData\\Local", "DeadDrop");
        }
        if (isMac()) {
            return new File(home, "Library/Application Support/DeadDrop");
        }
        String data = System.getenv("XDG_DATA_HOME");
        return new File(data != null && !data.isEmpty() ? data : home + "/.local/share", "deaddrop");
    }

    Settings settings() throws IOException {
        return Settings.load(Runner.settingsFile(dataDir));
    }

    void save(Settings settings) throws IOException {
        settings.save(Runner.settingsFile(dataDir));
    }

    ApprovedSenders senders() {
        return new ApprovedSenders(dataDir);
    }

    PendingKeys pending() throws IOException {
        return new PendingKeys(new DiskFolder(outputFolder(settings())));
    }

    /** Public keys that visitors submitted. Looking does not create the folder for received files. */
    List<PendingKeys.Waiting> waiting() throws IOException {
        return Files.isDirectory(outputFolder(settings())) ? pending().list() : List.of();
    }

    static Path outputFolder(Settings settings) {
        return settings.outputFolder.isEmpty() ? Path.of(System.getProperty("user.home"), "DeadDrop")
            : Path.of(settings.outputFolder);
    }

    Runner runner(boolean echo) {
        return new Runner(dataDir, FILE_PERMISSIONS, s -> new DiskFolder(outputFolder(s)), message -> {
            String line = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")) + "  " + message;
            if (echo) {
                System.out.println(line);
            }
            log(line);
        });
    }

    List<DropKey> keys() throws IOException {
        return new KeyVault(new File(dataDir, "keys"), FILE_PERMISSIONS).loadOrCreate(settings().keyName(),
            System.err::println);
    }

    File logFile() {
        return new File(dataDir, "activity.log");
    }

    private synchronized void log(String line) {
        Path file = logFile().toPath();
        try {
            if (Files.exists(file) && Files.size(file) > LOG_LIMIT) {
                Files.move(file, new File(dataDir, "activity.old.log").toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
            Files.write(file, (line + "\n").getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE,
                StandardOpenOption.APPEND);
        } catch (IOException e) {
            System.err.println("Cannot write the activity log: " + e.getMessage());
        }
    }
}
