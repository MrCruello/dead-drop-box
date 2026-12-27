package org.deaddrop.encrypt;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.Component;
import java.awt.Container;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import org.deaddrop.core.Decryptor;
import org.deaddrop.core.DropKey;
import org.deaddrop.core.KeyVault;
import org.deaddrop.core.SecretProtector;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EncryptTest {
    @TempDir
    static Path keyDir;
    static List<DropKey> keys;

    @TempDir
    Path dir;

    @BeforeAll
    static void createKeys() throws Exception {
        keys = new KeyVault(keyDir.toFile(), new SecretProtector() {
            public byte[] protect(byte[] secret) {
                return secret.clone();
            }

            public byte[] unprotect(byte[] stored) {
                return stored.clone();
            }
        }).loadOrCreate("Dead drop box", m -> { });
    }

    private Decryptor.Result decrypt(File message, byte[] expected) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Decryptor.Result result = new Decryptor(keys).decrypt(message, out, 1_000_000);
        assertArrayEquals(expected, out.toByteArray());
        return result;
    }

    @Test
    void commandUsesTheStrongestKeyWhateverTheOrder() throws Exception {
        // Weakest first in the file.
        StringBuilder all = new StringBuilder();
        for (int i = keys.size() - 1; i >= 0; i--) {
            all.append(keys.get(i).armoredPublicKey);
        }
        Path key = Files.writeString(dir.resolve("all.asc"), all);
        Path file = Files.writeString(dir.resolve("Zo\u00eb.txt"), "hello");
        assertEquals(0, Main.run(new String[] {key.toString(), file.toString()}));
        Decryptor.Result result = decrypt(dir.resolve("Zo\u00eb.txt.pgp").toFile(), "hello".getBytes());
        assertEquals("1", result.kind.id);
        assertEquals("Zo\u00eb.txt", result.fileName);
    }

    @Test
    void neverOverwritesAndLeavesNothingBehind() throws Exception {
        Path key = Files.writeString(dir.resolve("3.asc"), keys.get(2).armoredPublicKey);
        Path file = Files.writeString(dir.resolve("a"), "hello");
        Path out = Files.writeString(dir.resolve("a.pgp"), "mine");
        assertEquals(1, Main.run(new String[] {key.toString(), file.toString()}));
        assertEquals("mine", Files.readString(out));
        assertEquals(1, Main.run(new String[] {key.toString(), dir.resolve("missing").toString()}));
        assertEquals(1, Main.run(new String[] {file.toString(), file.toString(), dir.resolve("b").toString()}));
        assertFalse(Files.exists(dir.resolve("missing.pgp")));
        assertFalse(Files.exists(dir.resolve("b")));
        assertEquals(2, Main.run(new String[] {"one"}));
    }

    @SuppressWarnings("unchecked")
    private static <T extends Component> T find(Container in, String name) {
        for (Component c : in.getComponents()) {
            if (name.equals(c.getName())) {
                return (T) c;
            }
            if (c instanceof Container inner) {
                T found = find(inner, name);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    @Test
    void panelListsKeysAndRefusesOtherText() throws Exception {
        EncryptPanel[] panel = new EncryptPanel[1];
        SwingUtilities.invokeAndWait(() -> panel[0] = new EncryptPanel());
        JTextArea text = find(panel[0], "key");
        JComboBox<String> choice = find(panel[0], "choice");
        JButton encrypt = find(panel[0], "encrypt");
        assertFalse(encrypt.isEnabled());
        SwingUtilities.invokeAndWait(() -> text.setText(keys.get(2).armoredPublicKey + keys.get(0).armoredPublicKey));
        for (int i = 0; i < 200 && !encrypt.isEnabled(); i++) {
            Thread.sleep(50);
        }
        assertEquals(2, choice.getItemCount());
        assertEquals("ML-KEM-1024+X448", choice.getItemAt(0));
        assertEquals(keys.get(0).fingerprint, EncryptTest.<JTextArea>find(panel[0], "fingerprint").getText());
        SwingUtilities.invokeAndWait(() -> text.setText("nonsense"));
        assertFalse(encrypt.isEnabled());
        Thread.sleep(1000);
        assertFalse(encrypt.isEnabled());
        assertTrue(choice.getItemAt(0).contains("No usable"));
    }
}
