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
        runner = new Runner(f.data(), Fixture.PLAIN, s -> Fixture.folder(f.output), f.events::add);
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

    private String keyText(KeyKind kind) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(f.url("/keys/" + kind.id + ".asc")))
            .build(), HttpResponse.BodyHandlers.ofString()).body();
    }

    private static String name(String armored) throws Exception {
        return new org.bouncycastle.openpgp.PGPPublicKeyRing(new org.bouncycastle.bcpg.ArmoredInputStream(
            new java.io.ByteArrayInputStream(armored.getBytes())),
            new org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator()).getPublicKey().getUserIDs().next();
    }

    @Test
    void newKeysAreNamedAfterThePublicUrlAndOldOnesStay() throws Exception {
        String before = keyText(KeyKind.PQ_HIGH);
        String old = Fixture.key(KeyKind.CURVE25519).fingerprint;
        assertEquals("Dead drop box", name(before));
        f.settings.publicUrl = "https://drop.example.org/box";
        f.settings.save(Runner.settingsFile(f.data()));
        await(() -> runner.isListening() && page().contains("https://drop.example.org/box/"));
        assertEquals(before, keyText(KeyKind.PQ_HIGH));

        Runner.requestNewKeys(f.data());
        await(() -> f.events.contains("Replacing all keys"));
        await(() -> runner.isListening() && !page().contains(old));
        for (KeyKind kind : KeyKind.values()) {
            String text = keyText(kind);
            assertEquals("Dead drop box (https://drop.example.org/box)", name(text));
            java.io.ByteArrayOutputStream message = new java.io.ByteArrayOutputStream();
            Encryptor.encrypt(new java.io.ByteArrayInputStream(new byte[10]), "a" + kind, Encryptor.readKeys(text).get(0), message);
            HttpResponse<String> answer = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(f.url("/upload/a.pgp")))
                    .PUT(HttpRequest.BodyPublishers.ofByteArray(message.toByteArray())).build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(200, answer.statusCode(), answer.body());
        }
    }

    @Test
    void recoversFromDamagedSettings() throws Exception {
        Files.write(Runner.settingsFile(f.data()).toPath(), "port=1".getBytes());
        await(() -> !runner.isListening() && !runner.problem().isEmpty());
        f.settings.save(Runner.settingsFile(f.data()));
        await(runner::isListening);
    }
}
