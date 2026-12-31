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
import org.deaddrop.core.Signer;
import org.deaddrop.core.SigningKey;

/** Encrypts files for a drop box. Has no server, and uses the network only when told to send. */
public final class Main {
    private static final String HELP = """
        Dead Drop Encrypt: encrypts a file for a drop box.

          (nothing)              open the window
          KEYFILE FILE [OUT]     encrypt FILE to the strongest public key in KEYFILE; writes FILE.pgp unless OUT is given
          --sign PRIVATEKEY KEYFILE FILE [OUT]
                                 also sign FILE, for drop boxes that only accept approved senders
          --new-key NAME [FOLDER]
                                 create your signing key; give the public key file to the owner of the drop box
%s

        The passphrase of the signing key is asked for, or read from input.
        """.formatted(Sending.isPossible() ? """
          --send [--sign PRIVATEKEY] KEYFILE FILE [OUT]
                                 also send the encrypted file to the drop box whose address is in KEYFILE
          --send-key PRIVATEKEY KEYFILE
                                 send the public part of your signing key to that drop box
                                 Nothing else uses the network. If the drop box asks for a login, type it, or set
                                 DEADDROP_LOGIN=USERNAME:PASSWORD. Success means that the drop box confirmed it.
        """ : """

        This is the offline copy: it cannot send anything.
        """);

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
        try {
            List<String> all = Arrays.asList(args);
            if (!all.isEmpty() && all.get(0).equals("--new-key")) {
                newKey(all.subList(1, all.size()));
            } else if (!all.isEmpty() && all.get(0).equals("--send-key")) {
                sendKey(all.subList(1, all.size()));
            } else {
                encrypt(all);
            }
            return 0;
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage() + "\n\n" + HELP);
            return 2;
        } catch (NoSuchFileException e) {
            System.err.println("Error: there is no file " + e.getMessage());
        } catch (IOException | RuntimeException e) {
            System.err.println("Error: " + e.getMessage());
        }
        return 1;
    }

    private static void newKey(List<String> args) throws IOException {
        if (args.isEmpty() || args.size() > 2) {
            throw new IllegalArgumentException("--new-key needs a name");
        }
        Path folder = Path.of(args.size() == 2 ? args.get(1) : "").toAbsolutePath();
        KeyFiles.Saved key = KeyFiles.create(args.get(0), KeyFiles.askPassphrase(true), folder);
        System.err.println("Keep this file and its passphrase to yourself:\n   " + key.privateKey()
            + "\nGive this file to the owner of the drop box:\n   " + key.publicKey()
            + "\nFingerprint, for comparing: " + key.fingerprint());
    }

    private static void sendKey(List<String> args) throws IOException {
        if (args.size() != 2) {
            throw new IllegalArgumentException("--send-key needs a private key file and the key file of a drop box");
        }
        Encryptor.Recipient recipient = readRecipient(args.get(1));
        SigningKey key = KeyFiles.read(Path.of(args.get(0)));
        warn(key.warning);
        Sending.fromCommandLine(recipient, courier -> login -> courier.sendPublicKey(recipient.address, key, login));
    }

    private static Encryptor.Recipient readRecipient(String keyFile) throws IOException {
        return Encryptor.readKeys(Files.readString(Path.of(keyFile))).get(0);
    }

    /**
     * @param all optionally --send; optionally --sign and a private key; then key file, file to encrypt and,
     *     optionally, the file to write
     */
    public static void encrypt(List<String> all) throws IOException {
        boolean send = !all.isEmpty() && all.get(0).equals("--send");
        List<String> arguments = send ? all.subList(1, all.size()) : all;
        boolean sign = !arguments.isEmpty() && arguments.get(0).equals("--sign");
        List<String> args = sign ? arguments.subList(Math.min(2, arguments.size()), arguments.size()) : arguments;
        if (args.size() < 2 || args.size() > 3) {
            throw new IllegalArgumentException("Encrypting needs a key file and a file");
        }
        Path file = Path.of(args.get(1));
        Path out = args.size() == 3 ? Path.of(args.get(2)) : Path.of(file + ".pgp");
        Encryptor.Recipient recipient = readRecipient(args.get(0));
        if (send) {
            Sending.check(recipient);
        }
        Signer signer = sign ? KeyFiles.unlock(Path.of(arguments.get(1))) : null;
        FileEncryptor.encrypt(file, out, recipient, signer);
        warn(recipient.warning);
        warn(signer == null ? "" : signer.key.warning);
        System.err.println("Encrypted with " + recipient.description + ", key " + recipient.fingerprint
            + (signer == null ? "\nNot signed" : "\nSigned by " + signer.key.name + ", key " + signer.key.fingerprint)
            + "\n" + out);
        if (send) {
            Sending.fromCommandLine(recipient, courier -> login ->
                courier.sendFile(recipient.address, () -> Files.newInputStream(out), Files.size(out), login, (done, total) -> { }));
        }
    }

    private static void warn(String warning) {
        if (!warning.isEmpty()) {
            System.err.println("Warning: " + warning);
        }
    }

    private static void openWindow() {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (ReflectiveOperationException | javax.swing.UnsupportedLookAndFeelException e) {
                System.err.println("Using the default look: " + e.getMessage());
            }
            JFrame frame = new JFrame(Sending.isPossible() ? "Dead Drop Encrypt" : "Dead Drop Encrypt (offline copy)");
            frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            frame.setContentPane(new EncryptPanel());
            frame.setMinimumSize(new Dimension(700, 640));
            frame.pack();
            frame.setLocationRelativeTo(null);
            frame.setVisible(true);
        });
    }
}
