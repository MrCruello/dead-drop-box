package org.deaddrop.desktop;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.w3c.dom.Document;

class DesktopTest {
    private static final List<String> COMMAND =
        List.of("C:\\Users\\Zo\u00eb & Co\\Dead Drop\\javaw.exe", "-jar", "C:\\Users\\Zo\u00eb & Co\\d.jar", "serve");

    @TempDir
    Path dir;

    @Test
    void savedFilesNeverOverwrite() throws Exception {
        Path in = Files.writeString(dir.resolve("in"), "new");
        Path out = dir.resolve("out");
        DiskFolder folder = new DiskFolder(out);
        assertEquals("a.txt", folder.save(in.toFile(), null, "a.txt"));
        Files.writeString(out.resolve("a.txt"), "original");
        assertEquals("a (2).txt", folder.save(in.toFile(), null, "a.txt"));
        assertEquals("a (3).txt", folder.save(in.toFile(), null, "a.txt"));
        assertEquals("original", Files.readString(out.resolve("a.txt")));
        assertEquals("new", Files.readString(out.resolve("a (2).txt")));
        try (var files = Files.list(out)) {
            assertEquals(3, files.collect(Collectors.toList()).size());
        }
    }

    @Test
    void everySenderGetsTheirOwnFolder() throws Exception {
        Path in = Files.writeString(dir.resolve("in"), "new");
        Path out = dir.resolve("out");
        DiskFolder folder = new DiskFolder(out);
        assertEquals("a.txt", folder.save(in.toFile(), "Zo\u00eb", "a.txt"));
        assertEquals("a.txt", folder.save(in.toFile(), "Bob", "a.txt"));
        assertEquals("a (2).txt", folder.save(in.toFile(), "Bob", "a.txt"));
        assertEquals("a.txt", folder.save(in.toFile(), null, "a.txt"));
        assertEquals("new", Files.readString(out.resolve("Zo\u00eb/a.txt")));
        assertEquals("new", Files.readString(out.resolve("Bob/a (2).txt")));
        assertThrows(java.io.IOException.class, () -> folder.save(in.toFile(), "a.txt", "b"), "a file is in the way");

        Files.writeString(out.resolve("Bob/.incoming-1.part"), "half");
        Files.createDirectory(out.resolve("Bob/folder"));
        assertEquals(java.util.Set.of("a.txt", "a (2).txt"), java.util.Set.copyOf(folder.list("Bob")));
        assertEquals(java.util.List.of(), folder.list("Nobody"));
        assertEquals("new", new String(folder.read("Bob", "a.txt", 3)));
        assertThrows(java.io.IOException.class, () -> folder.read("Bob", "a.txt", 2));
        folder.delete("Bob", "a.txt");
        folder.delete("Bob", "a.txt");
        assertEquals(java.util.List.of("a (2).txt"), folder.list("Bob"));
    }

    private static Document parse(String xml, java.nio.charset.Charset charset) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        return factory.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(charset)));
    }

    @Test
    void windowsBootTask() throws Exception {
        Document task = parse("\uFEFF" + Autostart.windowsTask("PC\\Zo\u00eb", COMMAND), StandardCharsets.UTF_16LE);
        assertEquals(1, task.getElementsByTagName("BootTrigger").getLength());
        assertEquals("S4U", task.getElementsByTagName("LogonType").item(0).getTextContent());
        assertEquals("LeastPrivilege", task.getElementsByTagName("RunLevel").item(0).getTextContent());
        assertEquals("PC\\Zo\u00eb", task.getElementsByTagName("UserId").item(0).getTextContent());
        assertEquals(COMMAND.get(0), task.getElementsByTagName("Command").item(0).getTextContent());
        assertEquals("-jar \"C:\\Users\\Zo\u00eb & Co\\d.jar\" serve",
            task.getElementsByTagName("Arguments").item(0).getTextContent());
    }

    @Test
    void macLaunchAgent() throws Exception {
        Document plist = parse(Autostart.launchAgent(COMMAND), StandardCharsets.UTF_8);
        assertEquals(COMMAND.get(0), plist.getElementsByTagName("string").item(1).getTextContent());
    }

    @Test
    void linuxUnitEscapesSpecialCharacters() {
        String unit = Autostart.systemdUnit(List.of("/opt/a b/100%/java", "-jar", "/x/$y.jar", "serve"));
        assertTrue(unit.contains("ExecStart=\"/opt/a b/100%%/java\" \"-jar\" \"/x/$$y.jar\" \"serve\""), unit);
    }

    @Test
    void powershellQuoting() {
        assertEquals("'C:\\O''Brien'", Autostart.psQuote("C:\\O'Brien"));
    }
}
