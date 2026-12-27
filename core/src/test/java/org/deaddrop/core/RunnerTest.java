package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class RunnerTest {
    private Fixture f;
    private Runner runner;

    @BeforeEach
    void create() throws Exception {
        f = new Fixture();
        f.settings.save(Runner.settingsFile(f.data()));
        runner = new Runner(f.data(), Fixture.PLAIN, s -> (file, name) -> name, f.events::add);
        runner.start();
        await(runner::isListening);
    }

    @AfterEach
    void stop() throws Exception {
        runner.stop();
    }

    private static void await(Callable<Boolean> condition) throws Exception {
        for (int i = 0; i < 300; i++) {
            try {
                if (condition.call()) {
                    return;
                }
            } catch (java.io.IOException e) {
                // Refused for a moment while the server restarts.
            }
            Thread.sleep(50);
        }
        fail("timed out");
    }

    private String page() throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(f.url("/"))).build(),
            HttpResponse.BodyHandlers.ofString()).body();
    }

    @Test
    void appliesChangedSettingsWhileRunning() throws Exception {
        f.settings.title = "Renamed box";
        f.settings.save(Runner.settingsFile(f.data()));
        await(() -> runner.isListening() && page().contains("Renamed box"));
    }

    @Test
    void stopsOnRequestFromAnotherProcess() throws Exception {
        assertTrue(DropBox.isRunningElsewhere(f.data()));
        assertTrue(Runner.requestStop(f.data(), 15_000));
        assertFalse(DropBox.isRunningElsewhere(f.data()));
        await(() -> !runner.isActive());
    }

    @Test
    void replacesKeysOnRequest() throws Exception {
        String old = Fixture.key(KeyKind.CURVE25519).fingerprint;
        assertTrue(page().contains(old));
        Runner.requestNewKeys(f.data());
        await(() -> f.events.contains("Replacing all keys"));
        await(runner::isListening);
        assertFalse(page().contains(old));
    }

    @Test
    void recoversFromDamagedSettings() throws Exception {
        Files.write(Runner.settingsFile(f.data()).toPath(), "port=1".getBytes());
        await(() -> !runner.isListening() && !runner.problem().isEmpty());
        f.settings.save(Runner.settingsFile(f.data()));
        await(runner::isListening);
    }
}
