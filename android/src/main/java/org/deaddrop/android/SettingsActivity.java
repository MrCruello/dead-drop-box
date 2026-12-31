package org.deaddrop.android;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.widget.EditText;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.deaddrop.android.sender.Documents;
import org.deaddrop.core.Settings;
import org.deaddrop.core.StartMode;

public class SettingsActivity extends Activity {
    private static final int PICK_FOLDER = 1;
    private static final String FOLDER = "folder";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private String folder = "";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.settings);
        Settings s;
        try {
            s = App.of(this).settings();
        } catch (IOException e) {
            Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
            s = new Settings();
        }
        folder = state != null ? state.getString(FOLDER, "") : s.outputFolder;
        if (state == null) {
            set(R.id.title, s.title);
            set(R.id.username, s.username);
            set(R.id.bind, s.bindAddress);
            set(R.id.port, "" + s.port);
            set(R.id.public_url, s.publicUrl);
            set(R.id.prefix, s.pathPrefix);
            set(R.id.proxies, s.trustedProxies);
            set(R.id.max_upload, "" + s.maxUploadMb);
            set(R.id.max_decrypted, "" + s.maxDecryptedMb);
            ((Switch) findViewById(R.id.restricted)).setChecked(s.isRestricted());
            ((Switch) findViewById(R.id.offer_apps)).setChecked(s.offerApps);
            ((Switch) findViewById(R.id.offer_p521)).setChecked(s.offerP521);
            ((Switch) findViewById(R.id.require_signature)).setChecked(s.requireSignature);
            ((Switch) findViewById(R.id.accept_keys)).setChecked(s.acceptKeys);
            ((Switch) findViewById(R.id.start_boot)).setChecked(s.startMode == StartMode.BOOT);
        }
        showFolder();
        findViewById(R.id.choose).setOnClickListener(v ->
            startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), PICK_FOLDER));
        findViewById(R.id.save).setOnClickListener(v -> save());
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString(FOLDER, folder);
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request == PICK_FOLDER && result == RESULT_OK && data != null && data.getData() != null) {
            Uri tree = data.getData();
            getContentResolver().takePersistableUriPermission(tree,
                Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            folder = tree.toString();
            showFolder();
        }
    }

    private void showFolder() {
        String name = getString(R.string.folder_none);
        if (!folder.isEmpty()) {
            Uri tree = Uri.parse(folder);
            String id = DocumentsContract.getTreeDocumentId(tree);
            name = Documents.name(getContentResolver(), DocumentsContract.buildDocumentUriUsingTree(tree, id), id);
        }
        ((TextView) findViewById(R.id.folder)).setText(name);
    }

    private void set(int id, String value) {
        ((EditText) findViewById(id)).setText(value);
    }

    private String get(int id) {
        return ((EditText) findViewById(id)).getText().toString();
    }

    private void save() {
        boolean restricted = ((Switch) findViewById(R.id.restricted)).isChecked();
        boolean signed = ((Switch) findViewById(R.id.require_signature)).isChecked();
        boolean boot = ((Switch) findViewById(R.id.start_boot)).isChecked();
        String username = get(R.id.username).trim();
        String password = get(R.id.password);
        Settings next;
        try {
            next = App.of(this).settings();
        } catch (IOException e) {
            // Saving is how a damaged settings file gets repaired.
            next = new Settings();
        }
        next.title = get(R.id.title);
        next.outputFolder = folder;
        next.bindAddress = get(R.id.bind);
        next.publicUrl = get(R.id.public_url);
        next.pathPrefix = get(R.id.prefix);
        next.trustedProxies = get(R.id.proxies);
        next.offerApps = ((Switch) findViewById(R.id.offer_apps)).isChecked();
        next.offerP521 = ((Switch) findViewById(R.id.offer_p521)).isChecked();
        next.acceptKeys =((Switch) findViewById(R.id.accept_keys)).isChecked();
        next.startMode = boot ? StartMode.BOOT : StartMode.OFF;
        try {
            next.port = Integer.parseInt(get(R.id.port));
            next.maxUploadMb = Integer.parseInt(get(R.id.max_upload));
            next.maxDecryptedMb = Integer.parseInt(get(R.id.max_decrypted));
        } catch (NumberFormatException e) {
            Toast.makeText(this, R.string.number_wrong, Toast.LENGTH_LONG).show();
            return;
        }
        if (restricted && password.isEmpty() && next.isRestricted() && !username.equals(next.username)) {
            Toast.makeText(this, R.string.username_change, Toast.LENGTH_LONG).show();
            return;
        }
        Settings settings = next;
        // Password hashing is deliberately slow, so it stays off the screen's thread.
        worker.execute(() -> {
            String message = null;
            try {
                if (!restricted) {
                    settings.setLogin("", new char[0]);
                } else if (!password.isEmpty() || !settings.isRestricted()) {
                    settings.setLogin(username, password.toCharArray());
                }
                if (signed && !settings.requireSignature) {
                    App.of(this).senders().checkNotEmpty();
                }
                settings.requireSignature = signed;
                App.of(this).save(settings);
            } catch (IOException | IllegalArgumentException e) {
                message = e.getMessage();
            }
            String problem = message;
            runOnUiThread(() -> {
                Toast.makeText(this, problem == null ? getString(R.string.saved) : problem, Toast.LENGTH_LONG).show();
                if (problem == null) {
                    finish();
                }
            });
        });
    }
}
