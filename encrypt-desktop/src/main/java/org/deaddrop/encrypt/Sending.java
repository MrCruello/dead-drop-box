package org.deaddrop.encrypt;

import java.awt.Component;
import java.io.Console;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.ExecutionException;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPasswordField;
import javax.swing.JProgressBar;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import org.deaddrop.core.Courier;
import org.deaddrop.core.DropAddress;
import org.deaddrop.core.Encryptor;
import org.deaddrop.core.SigningKey;

/** Asks before sending, asks for a login when needed, and shows what the drop box answered. */
final class Sending {
    static final String EXPOSED = "This address uses plain HTTP. Others on the way can see that you send something, read the"
        + " password if there is one, and replace a public key.";

    interface Job {
        Courier.Answer run(Courier.Login login) throws IOException;
    }

    interface Order {
        Job with(Courier courier);
    }

    private static final Courier COURIER = Courier.find();

    private Sending() {
    }

    static boolean isPossible() {
        return COURIER != null;
    }

    static boolean isPossible(Encryptor.Recipient recipient) {
        return COURIER != null && recipient.address != null;
    }

    // ---- Command line

    static void check(Encryptor.Recipient recipient) throws IOException {
        if (COURIER == null) {
            throw new IOException("This is the offline copy of Dead Drop Encrypt. It cannot send anything");
        }
        if (recipient.address == null) {
            throw new IOException("The key of this drop box contains no address. Upload the file on its page");
        }
    }

    /** @throws IOException unless the drop box confirms */
    static void fromCommandLine(Encryptor.Recipient recipient, Order order) throws IOException {
        check(recipient);
        System.err.println("Sending to " + recipient.address);
        if (DropAddress.isExposed(recipient.address)) {
            System.err.println(EXPOSED);
        }
        Job job = order.with(COURIER);
        String given = System.getenv("DEADDROP_LOGIN");
        int colon = given == null ? -1 : given.indexOf(':');
        Courier.Answer answer = job.run(colon < 0 ? null
            : new Courier.Login(given.substring(0, colon), given.substring(colon + 1).toCharArray()));
        Console console = System.console();
        if (answer.status == Courier.Status.LOGIN_NEEDED && colon < 0 && console != null && KeyFiles.isTerminal(console)) {
            System.err.println(answer.message);
            String username = console.readLine("Username: ");
            char[] password = username == null ? null : console.readPassword("Password: ");
            if (password != null) {
                answer = job.run(new Courier.Login(username, password));
            }
        }
        if (answer.status != Courier.Status.ACCEPTED) {
            throw new IOException(answer.message);
        }
        System.err.println(answer.message);
    }

    // ---- Window

    static void file(Component parent, String address, Path file) {
        JProgressBar bar = new JProgressBar();
        bar.setStringPainted(true);
        start(parent, address, "File", bar, login -> COURIER.sendFile(address, () -> Files.newInputStream(file), Files.size(file),
            login, (done, total) -> show(bar, (int) (done * 100 / total))), null, null);
    }

    /** Called for every piece sent, but only a new percentage is worth showing. */
    private static void show(JProgressBar bar, int percent) {
        if (bar.getValue() != percent) {
            SwingUtilities.invokeLater(() -> {
                bar.setValue(percent);
                bar.setString(percent < 100 ? percent + " %" : "Waiting for the answer...");
            });
        }
    }

    static void publicKey(Component parent, String address, SigningKey key) {
        JProgressBar bar = new JProgressBar();
        bar.setIndeterminate(true);
        start(parent, address, "Public key", bar, login -> COURIER.sendPublicKey(address, key, login), null, null);
    }

    /** Runs one attempt, showing a dialog with a Stop button meanwhile. */
    private static void start(Component parent, String address, String what, JProgressBar bar, Job job, Courier.Login login,
                              String username) {
        JOptionPane pane = new JOptionPane(new Object[] {"Sending to " + address, bar}, JOptionPane.PLAIN_MESSAGE,
            JOptionPane.DEFAULT_OPTION, null, new Object[] {"Stop"});
        javax.swing.JDialog dialog = pane.createDialog(parent, "Sending");
        SwingWorker<Courier.Answer, Void> worker = new SwingWorker<>() {
            @Override
            protected Courier.Answer doInBackground() throws Exception {
                return job.run(login);
            }

            @Override
            protected void done() {
                dialog.dispose();
            }
        };
        worker.execute();
        // Returns when the worker is done, or when the user stops it.
        dialog.setVisible(true);
        if (!worker.isDone()) {
            COURIER.stop();
        }
        Courier.Answer answer;
        try {
            answer = worker.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        } catch (ExecutionException e) {
            answer = new Courier.Answer(Courier.Status.NOT_ACCEPTED, "Not sent. " + e.getCause().getMessage());
        }
        show(parent, address, what, bar, job, answer, username);
    }

    private static void show(Component parent, String address, String what, JProgressBar bar, Job job,
                             Courier.Answer answer, String username) {
        if (answer.status == Courier.Status.LOGIN_NEEDED) {
            JTextField name = new JTextField(username, 24);
            JPasswordField password = new JPasswordField(24);
            Object[] form = {answer.message, new JLabel(address), "Username", name, "Password", password,
                DropAddress.isExposed(address) ? wrapped("Others on the way can read this password: the address uses plain HTTP.") : ""};
            if (JOptionPane.showConfirmDialog(parent, form, "Login", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
                start(parent, address, what, bar, job, new Courier.Login(name.getText(), password.getPassword()), name.getText());
            }
            return;
        }
        boolean accepted = answer.status == Courier.Status.ACCEPTED;
        Object[] options = accepted ? new Object[] {"OK"} : new Object[] {"Close", "Try again"};
        int choice = JOptionPane.showOptionDialog(parent, wrapped(answer.message),
            accepted ? what + " accepted" : answer.status == Courier.Status.UNKNOWN ? what + " not confirmed" : what + " not accepted",
            JOptionPane.DEFAULT_OPTION, accepted ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE, null,
            options, options[0]);
        if (choice == 1) {
            start(parent, address, what, bar, job, null, username);
        }
    }

    /** Plain text: a label would interpret HTML that a server sends. */
    static javax.swing.JTextArea wrapped(String text) {
        javax.swing.JTextArea area = new javax.swing.JTextArea(text);
        area.setEditable(false);
        area.setOpaque(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setColumns(48);
        area.setFont(new JLabel().getFont());
        // Only a set width makes it calculate its height.
        area.setSize(area.getPreferredSize().width, 1);
        return area;
    }
}
