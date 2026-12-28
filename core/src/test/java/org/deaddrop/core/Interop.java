package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.io.TempDir;

/** Runs independent OpenPGP implementations. Set RSOP to the path of rsop 0.14 or later. */
abstract class Interop {
    static final String RSOP = System.getProperty("deaddrop.rsop", "");

    /** The encrypt-web folder after "npm ci", to include the JavaScript encryptor. */
    static final String WEB = System.getProperty("deaddrop.web", "");

    @TempDir
    Path dir;

    void run(File in, File out, String... command) throws Exception {
        File err = dir.resolve("err").toFile();
        ProcessBuilder b = new ProcessBuilder(command).redirectError(err);
        b.environment().put("GNUPGHOME", dir.toString());
        b.redirectInput(in == null ? new File("/dev/null") : in).redirectOutput(out);
        Process p = b.start();
        assertTrue(p.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, p.exitValue(), () -> {
            try {
                return Arrays.toString(command) + new String(Files.readAllBytes(err.toPath()));
            } catch (java.io.IOException e) {
                return e.toString();
            }
        });
    }

    File file(String name, byte[] data) throws Exception {
        return Files.write(dir.resolve(name), data).toFile();
    }
}
