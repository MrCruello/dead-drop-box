package org.deaddrop.desktop;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingWorker;
import javax.swing.table.DefaultTableModel;
import org.deaddrop.core.ApprovedSenders;
import org.deaddrop.core.PendingKeys;

/** The list of people whose signed files are accepted. */
final class SendersPanel extends JPanel {
    private static final long serialVersionUID = 1L;

    private final transient App app;
    private final JTextArea state = note();
    private final DefaultTableModel rows = new DefaultTableModel(new Object[] {"Name", "Signature", "Fingerprint"}, 0) {
        private static final long serialVersionUID = 1L;

        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JTable table = new JTable(rows);
    /** The table has no room for a whole fingerprint. */
    private final JTextField fingerprint = new JTextField();
    /** Nor for warnings about old kinds of keys. */
    private final JTextArea about = note();
    private final JTextArea waitingAbout = note();
    private final JButton rename = new JButton("Rename...");
    private final JButton remove = new JButton("Remove...");
    private transient List<ApprovedSenders.Sender> senders = List.of();
    private final DefaultTableModel waitingRows = new DefaultTableModel(
        new Object[] {"Submitted file", "Calls itself", "Signature"}, 0) {
        private static final long serialVersionUID = 1L;

        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JTable waitingTable = new JTable(waitingRows);
    private final JLabel waitingState = new JLabel();
    private final JButton approve = new JButton("Approve...");
    private final JButton delete = new JButton("Delete...");
    private transient List<PendingKeys.Waiting> waiting = List.of();

    SendersPanel(App app) {
        super(new BorderLayout(8, 8));
        this.app = app;
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        add(state, BorderLayout.NORTH);
        table.setName("senders");
        table.setPreferredScrollableViewportSize(new Dimension(600, 120));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getColumnModel().getColumn(0).setPreferredWidth(140);
        table.getColumnModel().getColumn(1).setPreferredWidth(220);
        table.getColumnModel().getColumn(2).setPreferredWidth(360);
        table.getSelectionModel().addListSelectionListener(e -> updateButtons());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JButton add = new JButton("Add...");
        add.addActionListener(e -> add());
        rename.addActionListener(e -> rename());
        remove.addActionListener(e -> remove());
        buttons.add(add);
        buttons.add(rename);
        buttons.add(remove);
        fingerprint.setEditable(false);
        fingerprint.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        fingerprint.getAccessibleContext().setAccessibleName("Fingerprint of the selected sender");
        JPanel below = new JPanel(new BorderLayout(6, 8));
        below.add(fingerprint, BorderLayout.NORTH);
        about.setRows(2);
        below.add(about, BorderLayout.CENTER);
        below.add(buttons, BorderLayout.SOUTH);
        JPanel approved = new JPanel(new BorderLayout(6, 8));
        approved.add(new JScrollPane(table), BorderLayout.CENTER);
        approved.add(below, BorderLayout.SOUTH);
        JPanel both = new JPanel(new GridLayout(2, 1, 0, 14));
        both.add(approved);
        both.add(waitingPart());
        add(both, BorderLayout.CENTER);
        // Settings and the command line can change what is shown here.
        addComponentListener(new java.awt.event.ComponentAdapter() {
            @Override
            public void componentShown(java.awt.event.ComponentEvent e) {
                refresh();
            }
        });
        refresh();
    }

    private static JTextArea note() {
        JTextArea note = new JTextArea();
        note.setEditable(false);
        note.setOpaque(false);
        note.setLineWrap(true);
        note.setWrapStyleWord(true);
        note.setFont(new JLabel().getFont());
        return note;
    }

    private JPanel waitingPart() {
        waitingTable.setName("waiting");
        waitingTable.setPreferredScrollableViewportSize(new Dimension(600, 120));
        waitingTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        waitingTable.getSelectionModel().addListSelectionListener(e -> updateButtons());
        approve.addActionListener(e -> approveWaiting());
        delete.addActionListener(e -> deleteWaiting());
        JButton reload = new JButton("Refresh");
        reload.addActionListener(e -> refresh());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        buttons.add(approve);
        buttons.add(delete);
        buttons.add(reload);
        JPanel part = new JPanel(new BorderLayout(6, 8));
        part.add(waitingState, BorderLayout.NORTH);
        part.add(new JScrollPane(waitingTable), BorderLayout.CENTER);
        waitingAbout.setRows(2);
        JPanel below = new JPanel(new BorderLayout(6, 8));
        below.add(waitingAbout, BorderLayout.CENTER);
        below.add(buttons, BorderLayout.SOUTH);
        part.add(below, BorderLayout.SOUTH);
        return part;
    }

    /** In the background, because it reads every submitted file. */
    private void loadWaiting() {
        new SwingWorker<List<PendingKeys.Waiting>, Void>() {
            @Override
            protected List<PendingKeys.Waiting> doInBackground() throws IOException {
                return app.waiting();
            }

            @Override
            protected void done() {
                try {
                    waiting = get();
                    waitingState.setText("Submitted by visitors, waiting for approval: " + waiting.size()
                        + (app.settings().acceptKeys ? "" : " (new ones are not accepted, see Settings)"));
                } catch (Exception e) {
                    waiting = List.of();
                    waitingState.setText(String.valueOf((e.getCause() == null ? e : e.getCause()).getMessage()));
                }
                waitingRows.setRowCount(0);
                for (PendingKeys.Waiting one : waiting) {
                    waitingRows.addRow(one.key == null ? new Object[] {one.fileName, "", one.problem}
                        : new Object[] {one.fileName, one.key.name, !one.problem.isEmpty() ? one.problem : one.key.description()
                            + (approvedName(one.key) == null ? "" : ", already approved as " + approvedName(one.key))});
                }
                updateButtons();
            }
        }.execute();
    }

    private String approvedName(ApprovedSenders.Sender key) {
        for (ApprovedSenders.Sender sender : senders) {
            if (sender.fingerprint.equals(key.fingerprint)) {
                return sender.name;
            }
        }
        return null;
    }

    private void approveWaiting() {
        ApprovedSenders.Sender key = waiting.get(waitingTable.getSelectedRow()).key;
        String known = approvedName(key);
        if (approve(key, known == null ? key.name : known, "Approve this sender?")) {
            try {
                app.pending().delete(key.fingerprint);
            } catch (IOException e) {
                error(e);
            }
            refresh();
        }
    }

    private void deleteWaiting() {
        PendingKeys.Waiting one = waiting.get(waitingTable.getSelectedRow());
        if (JOptionPane.showConfirmDialog(this, "Delete this submitted key without approving it?\n\n" + one.fileName,
            "Delete this key?", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            app.pending().delete(one);
        } catch (IOException e) {
            error(e);
        }
        refresh();
    }

    private void refresh() {
        try {
            senders = app.senders().list();
            state.setText(!app.settings().requireSignature
                ? "Files are accepted from everyone, signed or not. To accept only signed files from the people below, "
                    + "switch that on in Settings."
                : senders.isEmpty() ? "Nobody is approved, so every file is rejected."
                : "Only files signed by one of these people are accepted.");
        } catch (IOException e) {
            senders = List.of();
            state.setText(e.getMessage());
        }
        rows.setRowCount(0);
        for (ApprovedSenders.Sender sender : senders) {
            rows.addRow(new Object[] {sender.name, sender.description(), sender.fingerprint});
        }
        updateButtons();
        loadWaiting();
    }

    private void updateButtons() {
        int row = waitingTable.getSelectedRow();
        delete.setEnabled(row >= 0 && row < waiting.size());
        approve.setEnabled(delete.isEnabled() && waiting.get(row).problem.isEmpty());
        waitingAbout.setText(delete.isEnabled() ? String.valueOf(waitingRows.getValueAt(row, 2)) : "");
        about.setText(table.getSelectedRow() < 0 ? "" : senders.get(table.getSelectedRow()).description());
        rename.setEnabled(table.getSelectedRow() >= 0);
        remove.setEnabled(table.getSelectedRow() >= 0);
        fingerprint.setText(table.getSelectedRow() < 0 ? "Select a sender to see the whole fingerprint"
            : senders.get(table.getSelectedRow()).fingerprint);
    }

    private void add() {
        JTextArea text = new JTextArea(12, 50);
        text.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        JButton load = new JButton("Load key file...");
        load.addActionListener(e -> load(text));
        JPanel form = new JPanel(new BorderLayout(6, 6));
        form.add(new JLabel("Paste the sender's public key"), BorderLayout.NORTH);
        form.add(new JScrollPane(text), BorderLayout.CENTER);
        form.add(load, BorderLayout.SOUTH);
        while (JOptionPane.showConfirmDialog(this, form, "Add a sender", JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
            try {
                ApprovedSenders.Sender key = ApprovedSenders.read(text.getText());
                app.senders().checkKind(key);
                approve(key, key.name, "Approve this sender?");
                return;
            } catch (IOException e) {
                error(e);
            }
        }
    }

    private void load(JTextArea target) {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        try {
            if (file.length() > ApprovedSenders.MAX_KEY_BYTES) {
                throw new IOException("This file is too large to be a public key");
            }
            target.setText(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
            target.setCaretPosition(0);
        } catch (IOException e) {
            error(e);
        }
    }

    /**
     * Asks for the name until it can be used.
     *
     * @return false when the user cancelled
     */
    private boolean approve(ApprovedSenders.Sender key, String suggested, String title) {
        JTextField name = new JTextField(suggested, 30);
        JTextArea fingerprint = new JTextArea(key.fingerprint, 2, 42);
        fingerprint.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        fingerprint.setEditable(false);
        fingerprint.setLineWrap(true);
        fingerprint.setWrapStyleWord(true);
        Object[] form = {"Name, also used for the sender's folder", name, "Signature: " + key.description(),
            "Fingerprint", fingerprint, "Compare the fingerprint with the sender through another channel."};
        while (JOptionPane.showConfirmDialog(this, form, title, JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
            try {
                app.senders().approve(key, name.getText());
                refresh();
                return true;
            } catch (IOException e) {
                error(e);
            }
        }
        return false;
    }

    private void rename() {
        ApprovedSenders.Sender sender = senders.get(table.getSelectedRow());
        approve(sender, sender.name, "Rename this sender");
    }

    private void remove() {
        ApprovedSenders.Sender sender = senders.get(table.getSelectedRow());
        if (JOptionPane.showConfirmDialog(this, "Remove " + sender.name + "?\n\nNew files signed by " + sender.name
            + " are then rejected while only approved senders are accepted.\nReceived files stay where they are.",
            "Remove this sender?", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            app.senders().remove(sender.fingerprint);
        } catch (IOException e) {
            error(e);
        }
        refresh();
    }

    private void error(Exception e) {
        JOptionPane.showMessageDialog(this, String.valueOf(e.getMessage()), "Approved senders", JOptionPane.ERROR_MESSAGE);
    }
}
