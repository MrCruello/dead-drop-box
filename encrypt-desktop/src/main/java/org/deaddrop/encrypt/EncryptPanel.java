package org.deaddrop.encrypt;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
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
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import org.deaddrop.core.Encryptor;

/** Encrypts one file to a public key. Used by this app and by the Dead drop window. */
public final class EncryptPanel extends JPanel {
    private static final long serialVersionUID = 1L;
    private static final long MAX_KEY_BYTES = 1024 * 1024;

    private final JTextArea keyText = new JTextArea(8, 40);
    private final JComboBox<String> choice = new JComboBox<>();
    private final JTextArea fingerprint = new JTextArea(2, 40);
    private final JTextField file = new JTextField(30);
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
        file.setName("file");
        encrypt.setName("encrypt");
        typing.setRepeats(false);

        JButton load = new JButton("Load key file...");
        load.addActionListener(e -> loadKey());
        JButton browse = new JButton("Choose...");
        browse.addActionListener(e -> {
            File chosen = choose();
            if (chosen != null) {
                file.setText(chosen.getPath());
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
        choice.addActionListener(e -> showFingerprint());
        encrypt.addActionListener(e -> encrypt());

        JPanel fileRow = new JPanel(new BorderLayout(6, 0));
        fileRow.add(file);
        fileRow.add(browse, BorderLayout.EAST);
        JPanel loadRow = new JPanel(new BorderLayout());
        loadRow.add(load, BorderLayout.WEST);
        JPanel encryptRow = new JPanel(new BorderLayout());
        encryptRow.add(encrypt, BorderLayout.WEST);

        JScrollPane keyScroll = new JScrollPane(keyText);
        keyScroll.setMinimumSize(new Dimension(200, 100));
        row(0, "Public key", keyText, keyScroll, 1);
        row(1, "", null, loadRow, 0);
        row(2, "Encrypt to", choice, choice, 0);
        row(3, "Fingerprint", fingerprint, fingerprint, 0);
        row(4, "", null, new JLabel("Compare the fingerprint with the owner of the drop box."), 0);
        row(5, "File", file, fileRow, 0);
        row(6, "", null, encryptRow, 0);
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
    }

    private void showFingerprint() {
        int i = choice.getSelectedIndex();
        fingerprint.setText(i >= 0 && i < recipients.size() ? recipients.get(i).fingerprint : "");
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
        busy(true);
        background(() -> {
            FileEncryptor.encrypt(in, out, recipient);
            return out;
        }, done -> {
            busy(false);
            JOptionPane.showMessageDialog(this, "Encrypted with " + recipient.description + ".\n\nSaved as " + done
                + "\n\nNow upload this file on the drop box page.", "File encrypted", JOptionPane.INFORMATION_MESSAGE);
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
