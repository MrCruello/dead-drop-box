package org.deaddrop.android.sender;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.Spinner;
import android.widget.TextView;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.deaddrop.core.Encryptor;
import org.deaddrop.core.Files2;

/** Encrypts one file to a drop box's public key. Needs no permission: files come from the system's file chooser. */
public class EncryptActivity extends Activity {
    private static final int PICK_KEY = 1;
    private static final int PICK_FILE = 2;
    private static final int CREATE_OUTPUT = 3;
    private static final int MAX_KEY_BYTES = 256 * 1024;
    private static final int TYPING_PAUSE_MS = 300;
    private static final String SOURCE = "source";
    private static final String CHOSEN = "chosen";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable readKeys = this::readKeys;
    private List<Encryptor.Recipient> recipients = Collections.emptyList();
    /** Fingerprint of the key the user chose, so a restart of this screen cannot silently switch to another one. */
    private String chosen;
    private Uri source;
    private boolean busy;
    private EditText keyText;
    private Spinner choice;
    private Button encrypt;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.encrypt);
        keyText = findViewById(R.id.key_text);
        choice = findViewById(R.id.choice);
        encrypt = findViewById(R.id.choose_encrypt);
        if (state != null) {
            chosen = state.getString(CHOSEN);
            source = state.getString(SOURCE) == null ? null : Uri.parse(state.getString(SOURCE));
        }
        findViewById(R.id.load_key).setOnClickListener(v -> pick(PICK_KEY));
        encrypt.setOnClickListener(v -> pick(PICK_FILE));
        keyText.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                showKeys(Collections.emptyList());
                show("");
                handler.removeCallbacks(readKeys);
                handler.postDelayed(readKeys, TYPING_PAUSE_MS);
            }
        });
        choice.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                select(position);
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
        showKeys(Collections.emptyList());
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString(SOURCE, source == null ? null : source.toString());
        state.putString(CHOSEN, chosen);
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacks(readKeys);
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
                .putExtra(Intent.EXTRA_TITLE, Documents.name(getContentResolver(), uri, "file") + ".pgp"),
                CREATE_OUTPUT);
        } else if (request == CREATE_OUTPUT && source != null) {
            encrypt(source, uri);
        }
    }

    private void loadKey(Uri uri) {
        worker.execute(() -> {
            try (InputStream in = open(uri)) {
                byte[] bytes = Files2.readUpTo(in, MAX_KEY_BYTES + 1);
                if (bytes.length > MAX_KEY_BYTES) {
                    throw new IOException(getString(R.string.key_too_large));
                }
                String text = new String(bytes, StandardCharsets.UTF_8);
                runOnUiThread(() -> keyText.setText(text));
            } catch (IOException | SecurityException e) {
                show(getString(R.string.failed, e.getMessage()));
            }
        });
    }

    private void readKeys() {
        String text = keyText.getText().toString();
        if (text.trim().isEmpty() || worker.isShutdown()) {
            return;
        }
        worker.execute(() -> {
            List<Encryptor.Recipient> found = Collections.emptyList();
            String problem = "";
            try {
                found = Encryptor.readKeys(text);
            } catch (IOException | RuntimeException e) {
                problem = String.valueOf(e.getMessage());
            }
            List<Encryptor.Recipient> keys = found;
            String message = problem;
            runOnUiThread(() -> {
                // Ignores the result for a text that has been changed since.
                if (text.contentEquals(keyText.getText())) {
                    showKeys(keys);
                    // After a restart of this screen, the result of an encryption may already be showing.
                    if (!message.isEmpty()) {
                        show(message);
                    }
                }
            });
        });
    }

    private void showKeys(List<Encryptor.Recipient> keys) {
        recipients = keys;
        List<String> names = new ArrayList<>();
        int selected = 0;
        for (Encryptor.Recipient key : keys) {
            if (key.fingerprint.equals(chosen)) {
                selected = names.size();
            }
            names.add(key.description);
        }
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, names);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        choice.setAdapter(adapter);
        choice.setSelection(selected);
        findViewById(R.id.key_details).setVisibility(keys.isEmpty() ? View.GONE : View.VISIBLE);
        encrypt.setEnabled(!busy && !keys.isEmpty());
        if (!keys.isEmpty()) {
            select(selected);
        }
    }

    private void select(int position) {
        if (position < recipients.size()) {
            chosen = recipients.get(position).fingerprint;
            ((TextView) findViewById(R.id.fingerprint)).setText(chosen);
        }
    }

    private InputStream open(Uri uri) throws IOException {
        InputStream in = getContentResolver().openInputStream(uri);
        if (in == null) {
            throw new FileNotFoundException(uri.toString());
        }
        return in;
    }

    private void encrypt(Uri from, Uri to) {
        String text = keyText.getText().toString();
        String wanted = chosen;
        busy = true;
        encrypt.setEnabled(false);
        show(getString(R.string.encrypting));
        worker.execute(() -> {
            String message;
            try {
                Encryptor.Recipient recipient = find(text, wanted);
                try (InputStream in = open(from); OutputStream out = getContentResolver().openOutputStream(to, "w")) {
                    if (out == null) {
                        throw new FileNotFoundException(to.toString());
                    }
                    Encryptor.encrypt(in, Documents.name(getContentResolver(), from, "file"), recipient, out);
                }
                message = getString(R.string.encrypted, recipient.description, recipient.fingerprint);
            } catch (IOException | RuntimeException e) {
                Documents.delete(getContentResolver(), to);
                message = getString(R.string.failed, e.getMessage());
            }
            String result = message;
            runOnUiThread(() -> {
                busy = false;
                encrypt.setEnabled(!recipients.isEmpty());
                show(result);
            });
        });
    }

    private Encryptor.Recipient find(String text, String fingerprint) throws IOException {
        for (Encryptor.Recipient recipient : Encryptor.readKeys(text)) {
            if (recipient.fingerprint.equals(fingerprint)) {
                return recipient;
            }
        }
        throw new IOException(getString(R.string.choose_key_again));
    }

    private void show(String text) {
        runOnUiThread(() -> ((TextView) findViewById(R.id.result)).setText(text));
    }
}
