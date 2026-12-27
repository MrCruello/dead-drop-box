package org.deaddrop.encrypt;

import java.awt.Dimension;
import java.awt.GraphicsEnvironment;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import org.deaddrop.core.Encryptor;

/** Encrypts files for a drop box. Has no server and never uses the network. */
public final class Main {
    private static final String HELP = """
        Dead Drop Encrypt: encrypts a file for a drop box. Nothing is uploaded.

          (nothing)              open the window
          KEYFILE FILE [OUT]     encrypt FILE to the strongest public key in KEYFILE; writes FILE.pgp unless OUT is given
        """;

    private Main() {
    }

    public static void main(String[] args) {
        if (args.length == 0 && !GraphicsEnvironment.isHeadless()) {
            openWindow();
        } else {
            System.exit(run(args));
        }
    }

    static int run(String[] args) {
        if (args.length == 1 && List.of("help", "-h", "--help").contains(args[0])) {
            System.out.println(HELP);
            return 0;
        }
        if (args.length < 2 || args.length > 3) {
            System.err.println(HELP);
            return 2;
        }
        try {
            encrypt(Arrays.asList(args));
            return 0;
        } catch (NoSuchFileException e) {
            System.err.println("Error: there is no file " + e.getMessage());
        } catch (IOException | RuntimeException e) {
            System.err.println("Error: " + e.getMessage());
        }
        return 1;
    }

    /** @param args key file, file to encrypt and, optionally, the file to write */
    public static void encrypt(List<String> args) throws IOException {
        Path file = Path.of(args.get(1));
        Path out = args.size() == 3 ? Path.of(args.get(2)) : Path.of(file + ".pgp");
        Encryptor.Recipient recipient = Encryptor.readKeys(Files.readString(Path.of(args.get(0)))).get(0);
        FileEncryptor.encrypt(file, out, recipient);
        System.err.println("Encrypted with " + recipient.description + ", key " + recipient.fingerprint + "\n" + out);
    }

    private static void openWindow() {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (ReflectiveOperationException | javax.swing.UnsupportedLookAndFeelException e) {
                System.err.println("Using the default look: " + e.getMessage());
            }
            JFrame frame = new JFrame("Dead Drop Encrypt");
            frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            frame.setContentPane(new EncryptPanel());
            frame.setMinimumSize(new Dimension(700, 520));
            frame.pack();
            frame.setLocationRelativeTo(null);
            frame.setVisible(true);
        });
    }
}
