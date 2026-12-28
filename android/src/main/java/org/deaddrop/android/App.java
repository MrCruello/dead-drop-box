package org.deaddrop.android;

import android.app.Application;
import android.text.format.DateFormat;
import java.io.File;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Deque;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.deaddrop.core.ApprovedSenders;
import org.deaddrop.core.PendingKeys;
import org.deaddrop.core.Runner;
import org.deaddrop.core.SecretProtector;
import org.deaddrop.core.Settings;

/** Holds the one server instance, so screens and the service see the same state. */
public class App extends Application {
    private static final int MAX_EVENTS = 200;

    /** Replaced in tests, where no Keystore exists. */
    static SecretProtector protector = new KeystoreProtector();

    private final Deque<String> events = new ArrayDeque<>();
    /** Starting and stopping wait for each other here instead of blocking the screen. */
    private final ExecutorService control = Executors.newSingleThreadExecutor();
    private Runner runner;
    private File dataDir;

    @Override
    public void onCreate() {
        super.onCreate();
        dataDir = new File(getNoBackupFilesDir(), "box");
        if (!dataDir.isDirectory() && !dataDir.mkdirs()) {
            log("Cannot create " + dataDir);
        }
        runner = new Runner(dataDir, protector, s -> new TreeFolder(this, s.outputFolder), this::log);
    }

    static App of(android.content.Context context) {
        return (App) context.getApplicationContext();
    }

    File dataDir() {
        return dataDir;
    }

    Runner runner() {
        return runner;
    }

    Settings settings() throws IOException {
        return Settings.load(Runner.settingsFile(dataDir));
    }

    ApprovedSenders senders() {
        return new ApprovedSenders(dataDir);
    }

    PendingKeys pending() throws IOException {
        return new PendingKeys(new TreeFolder(this, settings().outputFolder));
    }

    void save(Settings settings) throws IOException {
        settings.save(Runner.settingsFile(dataDir));
        runner.refresh();
    }

    void startServer() {
        control.execute(runner::start);
    }

    void stopServer(Runnable then) {
        control.execute(() -> {
            try {
                runner.stop();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            then.run();
        });
    }

    void log(String message) {
        synchronized (events) {
            events.addFirst(DateFormat.format("yyyy-MM-dd HH:mm:ss", new Date()) + "  " + message);
            if (events.size() > MAX_EVENTS) {
                events.removeLast();
            }
        }
    }

    String events() {
        synchronized (events) {
            return String.join("\n", events);
        }
    }
}
