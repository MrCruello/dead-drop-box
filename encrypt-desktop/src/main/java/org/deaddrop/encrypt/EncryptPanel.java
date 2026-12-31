package org.deaddrop.encrypt;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import org.deaddrop.core.DropAddress;
import org.deaddrop.core.Encryptor;
import org.deaddrop.core.Signer;
import org.deaddrop.core.SigningKey;

/** Encrypts one file to a public key. Used by this app and by the Dead drop window. */
public final class EncryptPanel extends JPanel {
    private static final long serialVersionUID = 1L;
    private static final long MAX_KEY_BYTES = 1024 * 1024;

    private final JTextArea keyText = new JTextArea(8, 40);
    private final JComboBox<String> choice = new JComboBox<>();
    private final JTextArea fingerprint = new JTextArea(2, 40);
    private final JTextArea warning = new JTextArea(2, 40);
    private final JTextField file = new JTextField(30);
    private final JTextField signKey = new JTextField(30);
    private final JPasswordField passphrase = new JPasswordField(20);
    private final JButton newKey = new JButton("New key...");
    private final JButton sendKey = new JButton();
    private final JButton encrypt = new JButton("Encrypt");
    private final Timer typing = new Timer(300, e -> readKeys());
    private transient List<Encryptor.Recipient> recipients = List.of();
    /** Counts changes of the key text, so a slow reading of an older text is ignored. */
    private int version;
    private boolean busy;

    public EncryptPanel() {
        super(new GridBagLayout());
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        keyText.setName("key");
        keyText.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        choice.setName("choice");
        fingerprint.setName("fingerprint");
        fingerprint.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        fingerprint.setEditable(false);
        fingerprint.setOpaque(false);
        fingerprint.setLineWrap(true);
        fingerprint.setWrapStyleWord(true);
        warning.setName("warning");
        warning.setFont(new JLabel().getFont().deriveFont(Font.BOLD));
        warning.setEditable(false);
        warning.setOpaque(false);
        warning.setLineWrap(true);
        warning.setWrapStyleWord(true);
        file.setName("file");
        signKey.setName("signKey");
        passphrase.setName("passphrase");
        encrypt.setName("encrypt");
        typing.setRepeats(false);

        JButton load = new JButton("Load key file...");
        load.addActionListener(e -> loadKey());
        JButton browse = new JButton("Choose...");
        browse.addActionListener(e -> chooseInto(file));
        JButton chooseKey = new JButton("Choose...");
        chooseKey.addActionListener(e -> chooseInto(signKey));
        newKey.addActionListener(e -> createKey());
        sendKey.setName("sendKey");
        sendKey.addActionListener(e -> sendKey());
        signKey.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                showAddress();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                showAddress();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                showAddress();
            }
        });
        keyText.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                keyChanged();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                keyChanged();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                keyChanged();
            }
        });
        choice.addActionListener(e -> {
            showFingerprint();
            showAddress();
        });
        encrypt.addActionListener(e -> encrypt());

        JPanel fileRow = new JPanel(new BorderLayout(6, 0));
        fileRow.add(file);
        fileRow.add(browse, BorderLayout.EAST);
        JPanel loadRow = new JPanel(new BorderLayout());
        loadRow.add(load, BorderLayout.WEST);
        JPanel signButtons = new JPanel(new GridLayout(1, 2, 6, 0));
        signButtons.add(chooseKey);
        signButtons.add(newKey);
        JPanel signRow = new JPanel(new BorderLayout(6, 0));
        signRow.add(signKey);
        signRow.add(signButtons, BorderLayout.EAST);
        JPanel encryptRow = new JPanel(new BorderLayout());
        encryptRow.add(encrypt, BorderLayout.WEST);
        JPanel sendKeyRow = new JPanel(new BorderLayout());
        sendKeyRow.add(sendKey, BorderLayout.WEST);

        JScrollPane keyScroll = new JScrollPane(keyText);
        keyScroll.setMinimumSize(new Dimension(200, 100));
        row(0, "Public key", keyText, keyScroll, 1);
        row(1, "", null, loadRow, 0);
        row(2, "Encrypt to", choice, choice, 0);
        row(3, "Fingerprint", fingerprint, fingerprint, 0);
        JPanel advice = new JPanel(new BorderLayout(0, 6));
        advice.add(new JLabel("Compare the fingerprint with the owner of the drop box."), BorderLayout.NORTH);
        advice.add(warning, BorderLayout.CENTER);
        row(4, "", null, advice, 0);
        row(5, "File", file, fileRow, 0);
        row(6, "Sign with", signKey, signRow, 0);
        row(7, "", null, new JLabel("Your private signing key. Only for drop boxes that ask for signed files."), 0);
        row(8, "Passphrase", passphrase, passphrase, 0);
        row(9, "", null, sendKeyRow, 0);
        row(10, "", null, encryptRow, 0);
        showKeys("Paste a public key from the drop box page");
    }

    private void row(int y, String title, JComponent labelled, JComponent field, double weight) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridy = y;
        c.insets = new Insets(4, 4, 4, 8);
        c.anchor = GridBagConstraints.NORTHWEST;
        JLabel label = new JLabel(title);
        label.setLabelFor(labelled);
        add(label, c);
        c.gridx = 1;
        c.weightx = 1;
        c.weighty = weight;
        c.fill = GridBagConstraints.BOTH;
        add(field, c);
    }

    private File choose() {
        JFileChooser chooser = new JFileChooser(file.getText().isEmpty() ? null : file.getText());
        return chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION ? chooser.getSelectedFile() : null;
    }

    private void chooseInto(JTextField target) {
        File chosen = choose();
        if (chosen != null) {
            target.setText(chosen.getPath());
        }
    }

    private void createKey() {
        JTextField name = new JTextField(24);
        JPasswordField first = new JPasswordField(24);
        JPasswordField second = new JPasswordField(24);
        Object[] form = {"Your name, visible to everyone who gets your public key", name,
            "Passphrase, at least " + SigningKey.MIN_PASSPHRASE + " characters. Several random words are best.", first,
            "Repeat the passphrase", second, "Next, choose a folder for the two key files."};
        do {
            if (JOptionPane.showConfirmDialog(this, form, "Create a signing key", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) {
                return;
            }
        } while (!isComplete(name, first, second));
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Folder for the two key files");
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (chooser.showDialog(this, "Save here") != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path folder = chooser.getSelectedFile().toPath();
        newKey.setEnabled(false);
        background(() -> KeyFiles.create(name.getText(), first.getPassword(), folder), saved -> {
            newKey.setEnabled(true);
            signKey.setText(saved.privateKey().toString());
            JTextArea text = new JTextArea("Keep this file and its passphrase to yourself. Without them you need a new key:\n"
                + saved.privateKey() + "\n\nGive this file to the owner of the drop box, once"
                + (Sending.isPossible() ? ", or use \"Send my public key\" in this window" : "") + ":\n" + saved.publicKey()
                + "\n\nThe owner will compare this fingerprint with you:\n" + saved.fingerprint(), 11, 60);
            text.setEditable(false);
            text.setLineWrap(true);
            text.setWrapStyleWord(true);
            JOptionPane.showMessageDialog(this, new JScrollPane(text), "Signing key created",
                JOptionPane.INFORMATION_MESSAGE);
        }, e -> {
            newKey.setEnabled(true);
            JOptionPane.showMessageDialog(this, e.getMessage(), "No key created", JOptionPane.ERROR_MESSAGE);
        });
    }

    private boolean isComplete(JTextField name, JPasswordField first, JPasswordField second) {
        String problem = name.getText().isBlank() ? "Enter your name"
            : first.getPassword().length < SigningKey.MIN_PASSPHRASE
                ? "The passphrase needs at least " + SigningKey.MIN_PASSPHRASE + " characters"
            : !Arrays.equals(first.getPassword(), second.getPassword()) ? "The passphrases are different" : null;
        if (problem != null) {
            JOptionPane.showMessageDialog(this, problem, "Create a signing key", JOptionPane.WARNING_MESSAGE);
        }
        return problem == null;
    }

    private void loadKey() {
        File chosen = choose();
        if (chosen == null) {
            return;
        }
        try {
            if (chosen.length() > MAX_KEY_BYTES) {
                throw new IOException("This file is too large to be a public key");
            }
            keyText.setText(new String(Files.readAllBytes(chosen.toPath()), java.nio.charset.StandardCharsets.UTF_8));
            keyText.setCaretPosition(0);
        } catch (IOException e) {
            error(e);
        }
    }

    private void keyChanged() {
        version++;
        recipients = List.of();
        showKeys(keyText.getText().isBlank() ? "Paste a public key from the drop box page" : "Reading...");
        typing.restart();
    }

    private void readKeys() {
        String text = keyText.getText();
        int read = version;
        if (text.isBlank()) {
            return;
        }
        background(() -> Encryptor.readKeys(text), found -> {
            if (read == version) {
                recipients = found;
                showKeys(null);
            }
        }, e -> {
            if (read == version) {
                showKeys(e.getMessage());
            }
        });
    }

    /** @param message shown instead of the keys, when there are none */
    private void showKeys(String message) {
        choice.removeAllItems();
        if (recipients.isEmpty()) {
            choice.addItem(message);
        }
        for (Encryptor.Recipient recipient : recipients) {
            choice.addItem(recipient.description);
        }
        choice.setEnabled(recipients.size() > 1);
        encrypt.setEnabled(!busy && !recipients.isEmpty());
        showFingerprint();
        showAddress();
    }

    private void showFingerprint() {
        Encryptor.Recipient recipient = recipient();
        fingerprint.setText(recipient == null ? "" : recipient.fingerprint);
        warning.setText(recipient == null ? "" : recipient.warning);
        warning.setVisible(!warning.getText().isEmpty());
        revalidate();
    }

    private Encryptor.Recipient recipient() {
        int i = choice.getSelectedIndex();
        return i >= 0 && i < recipients.size() ? recipients.get(i) : null;
    }

    private void showAddress() {
        Encryptor.Recipient recipient = recipient();
        boolean possible = recipient != null && Sending.isPossible(recipient);
        sendKey.setVisible(Sending.isPossible());
        sendKey.setText(possible ? "Send my public key to " + recipient.address : "Send my public key");
        sendKey.setEnabled(possible && !signKey.getText().isBlank());
        sendKey.setToolTipText(possible || recipient == null ? null : "The key of this drop box contains no address");
    }

    private void sendKey() {
        Encryptor.Recipient recipient = recipient();
        Path file = Path.of(signKey.getText().trim());
        background(() -> KeyFiles.read(file), key -> {
            String text = "Only the public part of your signing key is sent. The owner will compare this fingerprint with you:\n"
                + key.fingerprint + (key.warning.isEmpty() ? "" : "\n\n" + key.warning) + (DropAddress.isExposed(recipient.address) ? "\n\n" + Sending.EXPOSED : "");
            Object[] options = {"Send to " + recipient.address, "Cancel"};
            if (JOptionPane.showOptionDialog(this, Sending.wrapped(text), "Send your public key", JOptionPane.DEFAULT_OPTION,
                JOptionPane.QUESTION_MESSAGE, null, options, options[0]) == 0) {
                Sending.publicKey(this, recipient.address, key);
            }
        }, e -> JOptionPane.showMessageDialog(this, e.getMessage(), "Not sent", JOptionPane.ERROR_MESSAGE));
    }

    private void encrypt() {
        File chosen = new File(file.getText().trim());
        if (!chosen.isFile()) {
            error(new IOException("Choose a file to encrypt"));
            return;
        }
        Path in = chosen.toPath();
        Path out = Path.of(in + ".pgp");
        Encryptor.Recipient recipient = recipients.get(choice.getSelectedIndex());
        String privateKey = signKey.getText().trim();
        char[] typed = passphrase.getPassword();
        busy(true);
        boolean canSend = Sending.isPossible(recipient);
        background(() -> {
            Signer signer = privateKey.isEmpty() ? null : KeyFiles.read(Path.of(privateKey)).unlock(typed);
            FileEncryptor.encrypt(in, out, recipient, signer);
            return signer == null ? "Not signed." : "Signed by " + signer.key.name + "."
                + (signer.key.warning.isEmpty() ? "" : "\n\n" + signer.key.warning);
        }, signed -> {
            busy(false);
            String text = "Encrypted with " + recipient.description + ".\n" + signed + "\n\nSaved as " + out + "\n\n"
                + (!canSend ? "Now upload this file on the drop box page."
                    : "Now send this file, or upload it yourself on the drop box page."
                        + (DropAddress.isExposed(recipient.address) ? "\n\n" + Sending.EXPOSED : ""));
            Object[] options = canSend ? new Object[] {"Send to " + recipient.address, "Close"} : new Object[] {"OK"};
            int pressed = JOptionPane.showOptionDialog(this, Sending.wrapped(text), "File encrypted",
                JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE, null, options, options[0]);
            if (canSend && pressed == 0) {
                Sending.file(this, recipient.address, out);
            }
        }, e -> {
            busy(false);
            error(e);
        });
    }

    private void busy(boolean now) {
        busy = now;
        encrypt.setText(now ? "Encrypting..." : "Encrypt");
        encrypt.setEnabled(!now && !recipients.isEmpty());
    }

    private void error(Exception e) {
        JOptionPane.showMessageDialog(this, String.valueOf(e.getMessage()), "Not encrypted", JOptionPane.ERROR_MESSAGE);
    }

    private static <T> void background(Callable<T> work, Consumer<T> done, Consumer<Exception> failed) {
        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws Exception {
                return work.call();
            }

            @Override
            protected void done() {
                T result;
                try {
                    result = get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                } catch (ExecutionException e) {
                    failed.accept(e.getCause() instanceof Exception cause ? cause : e);
                    return;
                }
                done.accept(result);
            }
        }.execute();
    }
}
