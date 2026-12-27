package org.deaddrop.desktop;

import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Image;
import java.awt.Insets;
import java.awt.MenuItem;
import java.awt.PopupMenu;
import java.awt.RenderingHints;
import java.awt.SystemTray;
import java.awt.TrayIcon;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.UIManager;
import org.deaddrop.core.DropBox;
import org.deaddrop.core.Encryptor;
import org.deaddrop.core.Runner;
import org.deaddrop.core.Settings;
import org.deaddrop.core.StartMode;

/** The desktop window. It can run the server itself, or control the one started by the operating system. */
final class MainWindow {
    private final App app;
    private final Runner runner;
    private final JFrame frame = new JFrame("Dead drop");
    private final JLabel status = new JLabel("...");
    private final JButton startStop = new JButton("Start");
    private final JTextArea activity = new JTextArea();
    private long shownLogSize = -1;
    private boolean busy;

    private MainWindow(App app) {
        this.app = app;
        this.runner = app.runner(false);
    }

    static void open(App app) {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (ReflectiveOperationException | javax.swing.UnsupportedLookAndFeelException e) {
                System.err.println("Using the default look: " + e.getMessage());
            }
            new MainWindow(app).show();
        });
    }

    private void show() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Status", statusTab());
        try {
            tabs.addTab("Settings", new JScrollPane(settingsTab(app.settings())));
        } catch (IOException e) {
            error(e);
            tabs.addTab("Settings", new JScrollPane(settingsTab(new Settings())));
        }
        tabs.addTab("Encrypt a file", encryptTab());
        frame.setContentPane(tabs);
        frame.setIconImage(icon(64));
        frame.setMinimumSize(new Dimension(700, 560));
        frame.pack();
        frame.setLocationRelativeTo(null);
        boolean tray = addTrayIcon();
        frame.setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                if (tray && runner.isActive()) {
                    frame.setVisible(false);
                } else {
                    quit();
                }
            }
        });
        frame.setVisible(true);
        new Timer(1000, e -> refresh()).start();
        refresh();
    }

    private void quit() {
        if (runner.isActive() && JOptionPane.showConfirmDialog(frame,
            "The drop box stops when you quit. To keep it running, set \"Start automatically\" in Settings.",
            "Quit Dead drop?", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        background(() -> {
            runner.stop();
            return null;
        }, done -> System.exit(0));
    }

    private boolean addTrayIcon() {
        if (!SystemTray.isSupported()) {
            return false;
        }
        PopupMenu menu = new PopupMenu();
        MenuItem open = new MenuItem("Open");
        open.addActionListener(e -> frame.setVisible(true));
        MenuItem quit = new MenuItem("Quit");
        quit.addActionListener(e -> quit());
        menu.add(open);
        menu.add(quit);
        TrayIcon icon = new TrayIcon(icon(32), "Dead drop", menu);
        icon.setImageAutoSize(true);
        icon.addActionListener(e -> frame.setVisible(true));
        try {
            SystemTray.getSystemTray().add(icon);
            return true;
        } catch (java.awt.AWTException e) {
            return false;
        }
    }

    /** A box with an arrow going in. */
    static Image icon(int size) {
        BufferedImage image = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = image.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.scale(size / 32.0, size / 32.0);
        g.setColor(new Color(0x1F, 0x4E, 0x5F));
        g.fillRoundRect(0, 0, 32, 32, 8, 8);
        g.setColor(Color.WHITE);
        g.setStroke(new BasicStroke(3, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g.drawPolyline(new int[] {7, 7, 25, 25}, new int[] {17, 25, 25, 17}, 4);
        g.drawLine(16, 6, 16, 18);
        g.drawPolyline(new int[] {11, 16, 21}, new int[] {14, 19, 14}, 3);
        g.dispose();
        return image;
    }

    // ---- Status

    private JComponent statusTab() {
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        status.setFont(status.getFont().deriveFont(Font.BOLD, status.getFont().getSize2D() + 3));
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        startStop.addActionListener(e -> startOrStop());
        JButton page = new JButton("Open page");
        page.addActionListener(e -> openPage());
        JButton folder = new JButton("Open folder");
        folder.addActionListener(e -> openFolder());
        JButton newKeys = new JButton("Replace keys...");
        newKeys.addActionListener(e -> replaceKeys());
        for (JButton b : List.of(startStop, page, folder, newKeys)) {
            buttons.add(b);
        }
        status.setAlignmentX(Component.LEFT_ALIGNMENT);
        buttons.setAlignmentX(Component.LEFT_ALIGNMENT);
        top.add(status);
        top.add(buttons);
        activity.setEditable(false);
        activity.setLineWrap(true);
        activity.setWrapStyleWord(true);
        panel.add(top, BorderLayout.NORTH);
        JScrollPane scroll = new JScrollPane(activity);
        scroll.setBorder(BorderFactory.createTitledBorder("Activity"));
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private boolean runningElsewhere() {
        try {
            return !runner.isActive() && DropBox.isRunningElsewhere(app.dataDir);
        } catch (IOException e) {
            return false;
        }
    }

    private void refresh() {
        boolean elsewhere = runningElsewhere();
        if (elsewhere) {
            status.setText("Running in the background");
        } else if (runner.isListening()) {
            status.setText("Running");
        } else if (runner.isActive()) {
            status.setText(runner.problem().isEmpty() ? "Starting..." : "Not running: " + runner.problem());
        } else {
            status.setText("Stopped");
        }
        startStop.setText(elsewhere || runner.isActive() ? "Stop" : "Start");
        startStop.setEnabled(!busy);
        File log = app.logFile();
        if (log.length() != shownLogSize) {
            shownLogSize = log.length();
            activity.setText(tail(log));
            activity.setCaretPosition(activity.getDocument().getLength());
        }
    }

    private static String tail(File log) {
        try (RandomAccessFile file = new RandomAccessFile(log, "r")) {
            file.seek(Math.max(0, file.length() - 16 * 1024));
            byte[] end = new byte[(int) (file.length() - file.getFilePointer())];
            file.readFully(end);
            String text = new String(end, StandardCharsets.UTF_8);
            return file.length() > end.length ? text.substring(text.indexOf('\n') + 1) : text;
        } catch (IOException e) {
            return "";
        }
    }

    private void startOrStop() {
        if (runner.isActive()) {
            background(() -> {
                runner.stop();
                return null;
            }, done -> { });
        } else if (runningElsewhere()) {
            background(() -> {
                if (!Runner.requestStop(app.dataDir, 20_000)) {
                    throw new IOException("The background server did not stop in time");
                }
                return null;
            }, done -> { });
        } else {
            runner.start();
            refresh();
        }
    }

    private void openPage() {
        try {
            Settings s = app.settings();
            String host = s.bindAddress.equals("0.0.0.0") || s.bindAddress.equals("::") ? "127.0.0.1"
                : s.bindAddress.contains(":") ? "[" + s.bindAddress + "]" : s.bindAddress;
            Desktop.getDesktop().browse(java.net.URI.create("http://" + host + ":" + s.port + s.pathPrefix + "/"));
        } catch (IOException | UnsupportedOperationException e) {
            error(e);
        }
    }

    private void openFolder() {
        try {
            Desktop.getDesktop().open(Files.createDirectories(App.outputFolder(app.settings())).toFile());
        } catch (IOException | UnsupportedOperationException e) {
            error(e);
        }
    }

    private void replaceKeys() {
        if (JOptionPane.showConfirmDialog(frame, "All three keys are deleted and new ones created.\n"
            + "Files encrypted to the old keys can no longer be received. This cannot be undone.", "Replace all keys?",
            JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            Runner.requestNewKeys(app.dataDir);
            if (!runner.isActive() && !runningElsewhere()) {
                JOptionPane.showMessageDialog(frame, "The new keys are created at the next start.");
            }
        } catch (IOException e) {
            error(e);
        }
    }

    // ---- Settings

    private JComponent settingsTab(Settings s) {
        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        JTextField title = new JTextField(s.title, 30);
        JTextField folder = new JTextField(App.outputFolder(s).toString(), 30);
        JButton browse = new JButton("Choose...");
        browse.addActionListener(e -> choose(folder, JFileChooser.DIRECTORIES_ONLY));
        JCheckBox restricted = new JCheckBox("Require a username and password", s.isRestricted());
        JTextField user = new JTextField(s.username, 20);
        JPasswordField password = new JPasswordField(20);
        Runnable enable = () -> {
            user.setEnabled(restricted.isSelected());
            password.setEnabled(restricted.isSelected());
        };
        restricted.addActionListener(e -> enable.run());
        enable.run();
        JTextField bind = new JTextField(s.bindAddress, 20);
        JSpinner port = new JSpinner(new SpinnerNumberModel(s.port, 1024, 65535, 1));
        port.setEditor(new JSpinner.NumberEditor(port, "#"));
        JTextField url = new JTextField(s.publicUrl, 30);
        JTextField prefix = new JTextField(s.pathPrefix, 20);
        JTextField proxies = new JTextField(s.trustedProxies, 30);
        JSpinner upload = new JSpinner(new SpinnerNumberModel(s.maxUploadMb, 1, 1024 * 1024, 64));
        JSpinner decrypted = new JSpinner(new SpinnerNumberModel(s.maxDecryptedMb, 1, 1024 * 1024, 64));
        JComboBox<String> start = new JComboBox<>();
        for (StartMode mode : Autostart.supported()) {
            start.addItem(switch (mode) {
                case OFF -> "No";
                case LOGIN -> "When I log in";
                case BOOT -> "When the computer starts, before login";
            });
        }
        start.setSelectedIndex(Math.max(0, Autostart.supported().indexOf(s.startMode)));

        JPanel folderRow = new JPanel(new BorderLayout(6, 0));
        folderRow.add(folder);
        folderRow.add(browse, BorderLayout.EAST);
        row(form, "Page title", title, null);
        row(form, "Save decrypted files in", folderRow, null);
        row(form, "Access", restricted, null);
        row(form, "Username", user, null);
        row(form, "Password", password, s.isRestricted() ? "Leave empty to keep the current password." : "At least 8 characters.");
        row(form, "Listen address", bind, "127.0.0.1 if the gateway is on this computer, 0.0.0.0 if it is another one.");
        row(form, "Port", port, null);
        row(form, "Public URL", url, "The address of your gateway, shown on the page. Optional.");
        row(form, "Path prefix", prefix, "Only if the gateway publishes the drop box under a path such as /drop.");
        row(form, "Trusted gateways", proxies, "Addresses whose X-Forwarded-For header is believed.");
        row(form, "Largest upload (MB)", upload, null);
        row(form, "Largest decrypted file (MB)", decrypted, null);
        row(form, "Start automatically", start, App.isWindows()
            ? "Starting before login asks for administrator approval once and cannot save to network drives." : null);
        row(form, "", new JLabel("<html><b>This server speaks plain HTTP.</b> Without HTTPS or Tor on the gateway, "
            + "others<br>can read the password and replace the published keys.</html>"), null);

        JButton save = new JButton("Save");
        save.addActionListener(e -> {
            try {
                Settings next = app.settings();
                next.title = title.getText();
                next.outputFolder = folder.getText().trim();
                next.bindAddress = bind.getText();
                next.port = (Integer) port.getValue();
                next.publicUrl = url.getText();
                next.pathPrefix = prefix.getText();
                next.trustedProxies = proxies.getText();
                next.maxUploadMb = (Integer) upload.getValue();
                next.maxDecryptedMb = (Integer) decrypted.getValue();
                char[] typed = password.getPassword();
                if (!restricted.isSelected()) {
                    next.setLogin("", new char[0]);
                } else if (typed.length > 0 || !next.isRestricted()) {
                    next.setLogin(user.getText().trim(), typed);
                } else if (!user.getText().trim().equals(next.username)) {
                    throw new IllegalArgumentException("Enter the password again to change the username");
                }
                Arrays.fill(typed, '\0');
                StartMode mode = Autostart.supported().get(start.getSelectedIndex());
                if (mode == StartMode.BOOT && isNetworkFolder(next.outputFolder)) {
                    throw new IllegalArgumentException(
                        "A server started before login cannot save to a network drive. Choose a local folder.");
                }
                app.save(next);
                runner.refresh();
                password.setText("");
                prefix.setText(next.pathPrefix);
                if (mode == next.startMode) {
                    JOptionPane.showMessageDialog(frame, "Saved.");
                    return;
                }
                background(() -> {
                    runner.stop();
                    Main.autostart(app, mode);
                    return null;
                }, done -> JOptionPane.showMessageDialog(frame, "Saved."));
            } catch (IllegalArgumentException | IOException ex) {
                error(ex);
            }
        });
        row(form, "", save, null);
        GridBagConstraints filler = new GridBagConstraints();
        filler.gridy = 100;
        filler.weighty = 1;
        form.add(Box.createGlue(), filler);
        return form;
    }

    static boolean isNetworkFolder(String folder) {
        if (!App.isWindows() || folder.isEmpty()) {
            return false;
        }
        if (folder.startsWith("\\\\")) {
            return true;
        }
        return "Network Drive".equals(javax.swing.filechooser.FileSystemView.getFileSystemView()
            .getSystemTypeDescription(new File(folder.substring(0, Math.min(3, folder.length())))));
    }

    private static void row(JPanel form, String label, JComponent field, String hint) {
        int y = form.getComponentCount();
        GridBagConstraints left = new GridBagConstraints();
        left.gridy = y;
        left.anchor = GridBagConstraints.NORTHWEST;
        left.insets = new Insets(7, 0, 3, 12);
        JLabel name = new JLabel(label);
        name.setLabelFor(field);
        form.add(name, left);
        GridBagConstraints right = new GridBagConstraints();
        right.gridx = 1;
        right.gridy = y;
        right.weightx = 1;
        right.anchor = GridBagConstraints.NORTHWEST;
        right.insets = new Insets(3, 0, 3, 0);
        if (!(field instanceof JButton) && !(field instanceof JSpinner) && !(field instanceof JComboBox)) {
            right.fill = GridBagConstraints.HORIZONTAL;
        }
        if (hint == null) {
            form.add(field, right);
            return;
        }
        JPanel both = new JPanel(new BorderLayout(0, 2));
        both.add(field);
        JLabel small = new JLabel(hint);
        small.setFont(small.getFont().deriveFont(small.getFont().getSize2D() - 1));
        both.add(small, BorderLayout.SOUTH);
        form.add(both, right);
    }

    // ---- Encrypt

    private JComponent encryptTab() {
        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        JTextArea keyText = new JTextArea(9, 40);
        keyText.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        JButton load = new JButton("Load key file...");
        JTextField file = new JTextField(30);
        JButton browse = new JButton("Choose...");
        browse.addActionListener(e -> choose(file, JFileChooser.FILES_ONLY));
        load.addActionListener(e -> {
            JTextField chosen = new JTextField();
            choose(chosen, JFileChooser.FILES_ONLY);
            if (!chosen.getText().isEmpty()) {
                try {
                    keyText.setText(Files.readString(Path.of(chosen.getText())));
                    keyText.setCaretPosition(0);
                } catch (IOException ex) {
                    error(ex);
                }
            }
        });
        JPanel fileRow = new JPanel(new BorderLayout(6, 0));
        fileRow.add(file);
        fileRow.add(browse, BorderLayout.EAST);
        row(form, "Public key", new JScrollPane(keyText), "Paste it from the drop box page. The first usable key is used.");
        row(form, "", load, null);
        row(form, "File", fileRow, null);
        JButton encrypt = new JButton("Encrypt");
        encrypt.addActionListener(e -> {
            Path in = Path.of(file.getText().trim());
            Path out = Path.of(in + ".pgp");
            String text = keyText.getText();
            background(() -> {
                if (!Files.isRegularFile(in)) {
                    throw new IOException("Choose a file to encrypt");
                }
                Encryptor.Recipient recipient = Encryptor.readKeys(text).get(0);
                Main.encrypt(in, out, recipient);
                return recipient;
            }, r -> JOptionPane.showMessageDialog(frame, "Encrypted with " + r.description + "\n\nKey fingerprint:\n"
                + r.fingerprint.replaceAll("(.{40})", "$1\n") + "\n\nSaved as " + out
                + "\n\nCompare the fingerprint with the owner before you upload."));
        });
        row(form, "", encrypt, null);
        GridBagConstraints filler = new GridBagConstraints();
        filler.gridy = 100;
        filler.weighty = 1;
        form.add(Box.createGlue(), filler);
        return form;
    }

    // ---- Helpers

    private void choose(JTextField target, int mode) {
        JFileChooser chooser = new JFileChooser(target.getText().isEmpty() ? null : target.getText());
        chooser.setFileSelectionMode(mode);
        if (chooser.showOpenDialog(frame) == JFileChooser.APPROVE_OPTION) {
            target.setText(chooser.getSelectedFile().getPath());
        }
    }

    private void error(Exception e) {
        JOptionPane.showMessageDialog(frame, String.valueOf(e.getMessage()), "Dead drop", JOptionPane.ERROR_MESSAGE);
    }

    private <T> void background(Callable<T> work, Consumer<T> done) {
        busy = true;
        refresh();
        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws Exception {
                return work.call();
            }

            @Override
            protected void done() {
                busy = false;
                refresh();
                try {
                    done.accept(get());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (java.util.concurrent.ExecutionException e) {
                    error(e.getCause() instanceof Exception cause ? cause : e);
                }
            }
        }.execute();
    }
}
