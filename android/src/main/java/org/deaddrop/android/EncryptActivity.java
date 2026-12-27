package org.deaddrop.android;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.deaddrop.core.Encryptor;
import org.deaddrop.core.Files2;

public class EncryptActivity extends Activity {
    private static final int PICK_KEY = 1;
    private static final int PICK_FILE = 2;
    private static final int CREATE_OUTPUT = 3;
    private static final int MAX_KEY_BYTES = 1024 * 1024;
    private static final String SOURCE = "source";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Uri source;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.encrypt);
        if (state != null && state.getString(SOURCE) != null) {
            source = Uri.parse(state.getString(SOURCE));
        }
        findViewById(R.id.load_key).setOnClickListener(v -> pick(PICK_KEY));
        findViewById(R.id.choose_encrypt).setOnClickListener(v -> pick(PICK_FILE));
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString(SOURCE, source == null ? null : source.toString());
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }

    private void pick(int request) {
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*"), request);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (result != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri uri = data.getData();
        if (request == PICK_KEY) {
            loadKey(uri);
        } else if (request == PICK_FILE) {
            source = uri;
            startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/octet-stream")
                .putExtra(Intent.EXTRA_TITLE, TreeFolder.name(getContentResolver(), uri, "file") + ".pgp"),
                CREATE_OUTPUT);
        } else if (request == CREATE_OUTPUT && source != null) {
            encrypt(source, uri);
        }
    }

    private void loadKey(Uri uri) {
        worker.execute(() -> {
            try (InputStream in = open(uri)) {
                String text = new String(Files2.readUpTo(in, MAX_KEY_BYTES), StandardCharsets.UTF_8);
                runOnUiThread(() -> ((EditText) findViewById(R.id.key_text)).setText(text));
            } catch (IOException | SecurityException e) {
                show(getString(R.string.failed, e.getMessage()));
            }
        });
    }

    private InputStream open(Uri uri) throws IOException {
        InputStream in = getContentResolver().openInputStream(uri);
        if (in == null) {
            throw new FileNotFoundException(uri.toString());
        }
        return in;
    }

    private void encrypt(Uri from, Uri to) {
        String key = ((EditText) findViewById(R.id.key_text)).getText().toString();
        View button = findViewById(R.id.choose_encrypt);
        button.setEnabled(false);
        show(getString(R.string.encrypting));
        worker.execute(() -> {
            String message;
            try {
                Encryptor.Recipient recipient = Encryptor.readKeys(key).get(0);
                try (InputStream in = open(from); OutputStream out = getContentResolver().openOutputStream(to, "w")) {
                    if (out == null) {
                        throw new FileNotFoundException(to.toString());
                    }
                    Encryptor.encrypt(in, TreeFolder.name(getContentResolver(), from, "file"), recipient, out);
                }
                message = getString(R.string.encrypted, recipient.description, recipient.fingerprint);
            } catch (IOException | RuntimeException e) {
                TreeFolder.delete(getContentResolver(), to);
                message = getString(R.string.failed, e.getMessage());
            }
            show(message);
            runOnUiThread(() -> button.setEnabled(true));
        });
    }

    private void show(String text) {
        runOnUiThread(() -> ((TextView) findViewById(R.id.result)).setText(text));
    }
}
