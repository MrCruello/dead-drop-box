package org.deaddrop.android.sender;

import android.app.Activity;
import android.app.AlertDialog;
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
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.deaddrop.core.Encryptor;
import org.deaddrop.core.Files2;
import org.deaddrop.core.SafeName;
import org.deaddrop.core.Signer;
import org.deaddrop.core.SigningKey;

/** Encrypts one file to a drop box's public key. Needs no permission: files come from the system's file chooser. */
public class EncryptActivity extends Activity {
    private static final int PICK_KEY = 1;
    private static final int PICK_FILE = 2;
    private static final int CREATE_OUTPUT = 3;
    private static final int PICK_SIGN_KEY = 4;
    private static final int CREATE_PRIVATE = 5;
    private static final int CREATE_PUBLIC = 6;
    private static final int MAX_KEY_BYTES = 256 * 1024;
    private static final int TYPING_PAUSE_MS = 300;
    private static final String SOURCE = "source";
    private static final String CHOSEN = "chosen";
    private static final String SIGN_KEY = "signKey";
    private static final String NEW_KEY = "newKey";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable readKeys = this::readKeys;
    private List<Encryptor.Recipient> recipients = Collections.emptyList();
    /** Fingerprint of the key the user chose, so a restart of this screen cannot silently switch to another one. */
    private String chosen;
    private Uri source;
    /** File with the private key, when the file is to be signed. Read again for every use, never kept in memory. */
    private Uri signKey;
    /** A new key that is not completely saved yet: file name, locked private key, public key, fingerprint. */
    private String[] newKey;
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
            newKey = state.getStringArray(NEW_KEY);
            if (state.getString(SIGN_KEY) != null) {
                loadSignKey(Uri.parse(state.getString(SIGN_KEY)), true);
            }
        }
        findViewById(R.id.load_sign_key).setOnClickListener(v -> pick(PICK_SIGN_KEY));
        findViewById(R.id.sign_off).setOnClickListener(v -> showSigner(null, null));
        findViewById(R.id.new_sign_key).setOnClickListener(v -> askForNewKey());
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
        state.putString(SIGN_KEY, signKey == null ? null : signKey.toString());
        state.putStringArray(NEW_KEY, newKey);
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
            if (request == CREATE_PRIVATE || request == CREATE_PUBLIC) {
                newKey = null;
                show(getString(request == CREATE_PRIVATE ? R.string.key_not_saved : R.string.public_not_saved));
            }
            return;
        }
        Uri uri = data.getData();
        if (request == PICK_KEY) {
            loadKey(uri);
        } else if (request == PICK_FILE) {
            source = uri;
            createDocument(Documents.name(getContentResolver(), uri, "file") + ".pgp", CREATE_OUTPUT);
        } else if (request == CREATE_OUTPUT && source != null) {
            encrypt(source, uri);
        } else if (request == PICK_SIGN_KEY) {
            loadSignKey(uri, false);
        } else if ((request == CREATE_PRIVATE || request == CREATE_PUBLIC) && newKey != null) {
            saveNewKey(uri, request == CREATE_PRIVATE);
        }
    }

    private void createDocument(String name, int request) {
        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, name), request);
    }

    // ---- Signing

    private SigningKey readSignKey(Uri uri) throws IOException {
        return SigningKey.read(readText(uri, R.string.private_too_large));
    }

    /** @param restored after a restart of this screen the user may already be choosing where to save the result */
    private void loadSignKey(Uri uri, boolean restored) {
        signKey = uri;
        worker.execute(() -> {
            try {
                SigningKey key = readSignKey(uri);
                runOnUiThread(() -> showSigner(uri, key));
            } catch (IOException | RuntimeException e) {
                runOnUiThread(() -> {
                    // Forgetting the key after a restart would silently turn a signed file into an unsigned one.
                    showSigner(restored ? uri : null, null);
                    show(getString(R.string.failed, e.getMessage()));
                });
            }
        });
    }

    private void showSigner(Uri uri, SigningKey key) {
        signKey = uri;
        ((TextView) findViewById(R.id.sign_owner)).setText(uri == null ? getString(R.string.not_signing)
            : key == null ? getString(R.string.sign_key_again) : getString(R.string.signing_as, key.name, key.fingerprint));
        ((TextView) findViewById(R.id.passphrase)).setText("");
        findViewById(R.id.sign_details).setVisibility(uri == null ? View.GONE : View.VISIBLE);
    }

    private void askForNewKey() {
        View form = getLayoutInflater().inflate(R.layout.new_key, null);
        EditText name = form.findViewById(R.id.new_name);
        EditText first = form.findViewById(R.id.new_passphrase);
        EditText second = form.findViewById(R.id.new_repeat);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(R.string.new_sign_key).setView(form)
            .setNegativeButton(R.string.cancel, null).setPositiveButton(R.string.create, null).show();
        // Set here, because a listener given to the builder would close the dialog even when something is missing.
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            char[] passphrase = characters(first);
            if (name.getText().toString().trim().isEmpty()) {
                name.setError(getString(R.string.enter_name));
                name.requestFocus();
            } else if (passphrase.length < SigningKey.MIN_PASSPHRASE) {
                first.setError(getString(R.string.passphrase_short, SigningKey.MIN_PASSPHRASE));
                first.requestFocus();
            } else if (!Arrays.equals(passphrase, characters(second))) {
                second.setError(getString(R.string.passphrases_differ));
                second.requestFocus();
            } else {
                dialog.dismiss();
                createKey(name.getText().toString().trim(), passphrase);
            }
        });
    }

    private static char[] characters(EditText field) {
        char[] all = new char[field.length()];
        field.getText().getChars(0, all.length, all, 0);
        return all;
    }

    private void createKey(String name, char[] passphrase) {
        View button = findViewById(R.id.new_sign_key);
        button.setEnabled(false);
        show(getString(R.string.creating_key));
        worker.execute(() -> {
            String[] created = null;
            String message = "";
            try {
                SigningKey.Created key = SigningKey.create(name, passphrase);
                created = new String[] {SafeName.choose(name.replaceAll("[/\\\\]", "_"), "key"), key.privateKey,
                    key.publicKey, key.fingerprint};
            } catch (IOException | RuntimeException e) {
                message = getString(R.string.failed, e.getMessage());
            }
            String[] result = created;
            String problem = message;
            runOnUiThread(() -> {
                button.setEnabled(true);
                show(problem);
                if (result != null && !isDestroyed()) {
                    newKey = result;
                    createDocument(getString(R.string.private_file, newKey[0]), CREATE_PRIVATE);
                }
            });
        });
    }

    private void saveNewKey(Uri uri, boolean isPrivate) {
        String[] key = newKey;
        worker.execute(() -> {
            String problem = null;
            try (OutputStream out = getContentResolver().openOutputStream(uri, "w")) {
                if (out == null) {
                    throw new FileNotFoundException(uri.toString());
                }
                out.write(key[isPrivate ? 1 : 2].getBytes(StandardCharsets.US_ASCII));
            } catch (IOException | RuntimeException e) {
                Documents.delete(getContentResolver(), uri);
                problem = getString(R.string.failed, e.getMessage());
            }
            String message = problem;
            runOnUiThread(() -> {
                if (message != null) {
                    newKey = null;
                    show(message);
                } else if (isPrivate) {
                    loadSignKey(uri, false);
                    createDocument(getString(R.string.public_file, key[0]), CREATE_PUBLIC);
                } else {
                    newKey = null;
                    show(getString(R.string.key_saved, key[3]));
                }
            });
        });
    }

    // ---- The drop box's key

    private void loadKey(Uri uri) {
        worker.execute(() -> {
            try {
                String text = readText(uri, R.string.key_too_large);
                runOnUiThread(() -> keyText.setText(text));
            } catch (IOException | SecurityException e) {
                show(getString(R.string.failed, e.getMessage()));
            }
        });
    }

    private String readText(Uri uri, int tooLarge) throws IOException {
        try (InputStream in = open(uri)) {
            byte[] bytes = Files2.readUpTo(in, MAX_KEY_BYTES + 1);
            if (bytes.length > MAX_KEY_BYTES) {
                throw new IOException(getString(tooLarge));
            }
            return new String(bytes, StandardCharsets.UTF_8);
        }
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
        Uri signWith = signKey;
        char[] passphrase = characters(findViewById(R.id.passphrase));
        busy = true;
        encrypt.setEnabled(false);
        show(getString(R.string.encrypting));
        worker.execute(() -> {
            String message;
            try {
                Encryptor.Recipient recipient = find(text, wanted);
                Signer signer = signWith == null ? null : readSignKey(signWith).unlock(passphrase);
                try (InputStream in = open(from); OutputStream out = getContentResolver().openOutputStream(to, "w")) {
                    if (out == null) {
                        throw new FileNotFoundException(to.toString());
                    }
                    Encryptor.encrypt(in, Documents.name(getContentResolver(), from, "file"), recipient, signer, out);
                }
                message = getString(R.string.encrypted, recipient.description, recipient.fingerprint,
                    signer == null ? getString(R.string.not_signed) : getString(R.string.signed_by, signer.key.name));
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
