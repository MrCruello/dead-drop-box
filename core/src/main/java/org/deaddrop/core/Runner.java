package org.deaddrop.core;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

/**
 * Keeps a drop box running and in step with its settings file. Other processes control it through request files in
 * the data directory, which works the same on every platform and lets it clean up before it stops.
 */
public final class Runner {
    /** Opens the output folder named in the settings. */
    public interface FolderFactory {
        OutputFolder open(Settings settings) throws IOException;
    }

    private static final long POLL_MS = 1000;
    private static final long RETRY_MS = 10_000;

    private final File dataDir;
    private final SecretProtector protector;
    private final FolderFactory folders;
    private final DropListener listener;
    private final Object signal = new Object();
    private Thread thread;
    private boolean stopping;
    private boolean checkNow;
    private volatile boolean listening;
    private volatile String problem = "";

    public Runner(File dataDir, SecretProtector protector, FolderFactory folders, DropListener listener) {
        this.dataDir = dataDir;
        this.protector = protector;
        this.folders = folders;
        this.listener = listener;
    }

    public static File settingsFile(File dataDir) {
        return new File(dataDir, "settings.properties");
    }

    private static File stopRequest(File dataDir) {
        return new File(dataDir, "stop.request");
    }

    /** True when the keys are about to be replaced. */
    public static boolean isNewKeysRequested(File dataDir) {
        return newKeysRequest(dataDir).exists();
    }

    private static File newKeysRequest(File dataDir) {
        return new File(dataDir, "newkeys.request");
    }

    /** Asks whichever process is running this data directory to stop, and waits for it. */
    public static boolean requestStop(File dataDir, long timeoutMs) throws IOException, InterruptedException {
        if (!DropBox.isRunningElsewhere(dataDir)) {
            return true;
        }
        Files.write(stopRequest(dataDir).toPath(), new byte[0]);
        long end = System.nanoTime() + timeoutMs * 1_000_000;
        while (System.nanoTime() < end) {
            if (!DropBox.isRunningElsewhere(dataDir)) {
                return true;
            }
            Thread.sleep(200);
        }
        return false;
    }

    /** Asks the running process, or the next one to start, to replace all keys. */
    public static void requestNewKeys(File dataDir) throws IOException {
        Files.write(newKeysRequest(dataDir).toPath(), new byte[0]);
    }

    public synchronized void start() {
        if (thread != null && thread.isAlive()) {
            return;
        }
        stopping = false;
        thread = new Thread(this::run, "drop-runner");
        thread.start();
    }

    /** Stops and waits until everything is cleaned up. */
    public void stop() throws InterruptedException {
        Thread running;
        synchronized (this) {
            running = thread;
        }
        synchronized (signal) {
            stopping = true;
            signal.notifyAll();
        }
        if (running != null) {
            running.join();
        }
    }

    /** Applies changed settings without waiting for the next poll. */
    public void refresh() {
        synchronized (signal) {
            checkNow = true;
            signal.notifyAll();
        }
    }

    public void join() throws InterruptedException {
        Thread running;
        synchronized (this) {
            running = thread;
        }
        if (running != null) {
            running.join();
        }
    }

    public synchronized boolean isActive() {
        return thread != null && thread.isAlive();
    }

    public boolean isListening() {
        return listening;
    }

    /** Why it is not listening, or empty. */
    public String problem() {
        return problem;
    }

    private void run() {
        try {
            // A request left over from before must not stop a deliberate start.
            Files.deleteIfExists(stopRequest(dataDir).toPath());
            while (!isStopping()) {
                String stamp = stamp();
                try {
                    serveUntilChanged(stamp);
                } catch (IOException | RuntimeException e) {
                    problem = String.valueOf(e.getMessage());
                    listener.onEvent("Not running: " + problem);
                    if (DropBox.isRunningElsewhere(dataDir)) {
                        return;
                    }
                    // For example a LAN address that is not up yet right after boot. A settings change retries at once.
                    waitForChange(stamp, RETRY_MS);
                }
            }
        } catch (IOException e) {
            problem = String.valueOf(e.getMessage());
            listener.onEvent("Stopped: " + problem);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void serveUntilChanged(String stamp) throws IOException, InterruptedException {
        File request = newKeysRequest(dataDir);
        if (request.exists()) {
            if (DropBox.isRunningElsewhere(dataDir)) {
                throw new IOException("The drop box is already running");
            }
            listener.onEvent("Replacing all keys");
            KeyVault.eraseAll(new File(dataDir, "keys"));
            Files.deleteIfExists(request.toPath());
        }
        Settings settings = Settings.load(settingsFile(dataDir));
        try (DropBox box = DropBox.start(dataDir, protector, settings, folders.open(settings), listener)) {
            problem = "";
            listening = true;
            waitForChange(stamp, Long.MAX_VALUE);
        } finally {
            listening = false;
        }
    }

    private void waitForChange(String stamp, long timeoutMs) throws IOException, InterruptedException {
        long waited = 0;
        while (waited < timeoutMs && !isStopping() && stamp.equals(stamp()) && !newKeysRequest(dataDir).exists()) {
            synchronized (signal) {
                if (!stopping && !checkNow) {
                    signal.wait(POLL_MS);
                }
                checkNow = false;
            }
            waited += POLL_MS;
        }
    }

    private boolean isStopping() throws IOException {
        if (Files.deleteIfExists(stopRequest(dataDir).toPath())) {
            synchronized (signal) {
                stopping = true;
            }
        }
        synchronized (signal) {
            return stopping;
        }
    }

    private String stamp() {
        File file = settingsFile(dataDir);
        return file.lastModified() + "/" + file.length();
    }
}
