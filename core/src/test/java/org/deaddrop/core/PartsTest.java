package org.deaddrop.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PartsTest {
    @TempDir
    Path dir;

    @Test
    void fileNamesCannotEscapeOrSurprise() {
        assertEquals("passwd", SafeName.choose("../../etc/passwd", null));
        assertEquals("evil.exe", SafeName.choose("C:\\Windows\\evil.exe", null));
        assertEquals("bashrc", SafeName.choose(".bashrc", null));
        assertEquals("a_b.txt", SafeName.choose("a:b.txt. ", null));
        assertEquals("_CON.txt", SafeName.choose("CON.txt", null));
        assertEquals("gpj.exe", SafeName.choose("\u202Egpj.exe\u0000\n", null));
        assertEquals("report.pdf", SafeName.choose("", "report.pdf.gpg"));
        assertEquals("report.pdf", SafeName.choose("_CONSOLE", "report.pdf.pgp"));
        assertTrue(SafeName.choose("..", "/").startsWith("drop-"));
        String longName = SafeName.choose("\u00e9".repeat(300) + ".pdf", null);
        assertTrue(longName.getBytes(java.nio.charset.StandardCharsets.UTF_8).length <= 150);
        assertTrue(longName.endsWith(".pdf"));
        assertEquals("a (2).txt", SafeName.numbered("a.txt", 2));
    }

    @Test
    void settingsSurviveARoundTrip() throws Exception {
        Settings s = new Settings();
        s.pathPrefix = "drop/box/";
        s.port = 9000;
        s.outputFolder = "C:\\Users\\Zo\u00eb\\In";
        s.setLogin("alice", "correct horse".toCharArray());
        File file = dir.resolve("s.properties").toFile();
        s.offerApps = false;
        s.save(file);
        Settings back = Settings.load(file);
        assertFalse(back.offerApps);
        assertEquals("/drop/box", back.pathPrefix);
        assertEquals(9000, back.port);
        assertEquals(s.outputFolder, back.outputFolder);
        assertTrue(back.isRestricted());
        assertFalse(new String(Files.readAllBytes(file.toPath())).contains("correct horse"));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.toPath())));
    }

    @Test
    void keyNameShowsOnlyTheAddress() {
        String[][] cases = {
            {"", "Dead drop box"},
            {"https://drop.example.org", "Dead drop box (https://drop.example.org)"},
            {" HTTPS://Drop.Example.org/ ", "Dead drop box (https://drop.example.org)"},
            {"http://example.onion:8080/a/b/", "Dead drop box (http://example.onion:8080/a/b)"},
            {"https://[2001:db8::1]/", "Dead drop box (https://[2001:db8::1])"},
            {"https://alice:secret@example.org/box?token=1#x", "Dead drop box (https://example.org/box)"},
        };
        for (String[] c : cases) {
            Settings s = new Settings();
            s.publicUrl = c[0];
            assertEquals(c[1], s.validate().keyName());
        }
    }

    @Test
    void settingsFromBeforeTheAppsOfferThem() throws Exception {
        java.io.File file = java.io.File.createTempFile("settings", ".properties");
        Files.write(file.toPath(), "port=9000".getBytes());
        assertTrue(Settings.load(file).offerApps);
    }

    @Test
    void badSettingsAreExplained() {
        for (java.util.function.Consumer<Settings> change : java.util.List.<java.util.function.Consumer<Settings>>of(
            s -> s.port = 80, s -> s.bindAddress = "localhost", s -> s.pathPrefix = "/a\"b", s -> s.pathPrefix = "/../x",
            s -> s.publicUrl = "javascript:alert(1)", s -> s.publicUrl = "example.org", s -> s.trustedProxies = "10.0.0.0/99",
            s -> s.maxUploadMb = 0)) {
            Settings s = new Settings();
            change.accept(s);
            assertThrows(IllegalArgumentException.class, s::validate);
        }
        assertThrows(IllegalArgumentException.class, () -> new Settings().setLogin("a:b", "longenough".toCharArray()));
        assertThrows(IllegalArgumentException.class, () -> new Settings().setLogin("ab", "short".toCharArray()));
    }

    @Test
    void ranges() throws Exception {
        assertTrue(IpRange.parse("10.1.0.0/16").contains(InetAddress.getByName("10.1.200.3")));
        assertFalse(IpRange.parse("10.1.0.0/16").contains(InetAddress.getByName("10.2.0.1")));
        assertTrue(IpRange.parse("fd00::/8").contains(InetAddress.getByName("fd12::1")));
        assertFalse(IpRange.parse("::1").contains(InetAddress.getByName("127.0.0.1")));
    }

    @Test
    void loginIsThrottledPerClientButNeverLocksOutAKnownSession() {
        Settings s = new Settings();
        s.setLogin("alice", "correct horse".toCharArray());
        LoginGuard guard = new LoginGuard(s);
        String good = basic("alice:correct horse");
        assertEquals(LoginGuard.Outcome.OK, guard.check("a", good, 0));
        assertEquals(LoginGuard.Outcome.DENIED, guard.check("a", null, 0));
        for (int i = 0; i < LoginGuard.MAX_FAILURES; i++) {
            assertEquals(LoginGuard.Outcome.DENIED, guard.check("a", basic("alice:wrong" + i), 1));
        }
        assertEquals(LoginGuard.Outcome.TOO_MANY, guard.check("a", basic("alice:again"), 2));
        assertEquals(LoginGuard.Outcome.OK, guard.check("a", good, 2));
        assertEquals(LoginGuard.Outcome.DENIED, guard.check("b", basic("alice:again"), 2));
        assertEquals(LoginGuard.Outcome.DENIED, guard.check("a", basic("alice:again"), LoginGuard.WINDOW_MS + 5));
    }

    private static String basic(String login) {
        return "Basic " + Base64.getEncoder().encodeToString(login.getBytes());
    }

    @Test
    void damagedKeyIsReportedNotReplaced() throws Exception {
        File keys = dir.resolve("keys").toFile();
        try (Fixture f = new Fixture()) {
            Files.createDirectories(keys.toPath());
            for (String name : Fixture.names(f.root.resolve("data/keys"))) {
                Files.copy(f.root.resolve("data/keys").resolve(name), keys.toPath().resolve(name));
            }
        }
        File first = new File(keys, "key-1.secret");
        Files.write(first.toPath(), new byte[] {1, 2, 3});
        assertThrows(IOException.class, () -> new KeyVault(keys, Fixture.PLAIN).loadOrCreate("Dead drop box", m -> { }));
        assertEquals(3, first.length());
    }
}
