package org.deaddrop.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.TextView;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.deaddrop.core.ApprovedSenders;
import org.deaddrop.core.Files2;

/** The list of people whose signed files are accepted. */
public class SendersActivity extends Activity {
    private static final int PICK_KEY = 1;
    private EditText key;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.senders);
        key = findViewById(R.id.sender_key);
        findViewById(R.id.load_sender).setOnClickListener(v -> startActivityForResult(
            new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), PICK_KEY));
        findViewById(R.id.check_sender).setOnClickListener(v -> check());
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request != PICK_KEY || result != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        try {
            key.setText(read(data.getData()));
            check();
        } catch (IOException | SecurityException e) {
            problem(e.getMessage());
        }
    }

    private String read(Uri uri) throws IOException {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) {
                throw new FileNotFoundException(uri.toString());
            }
            byte[] bytes = Files2.readUpTo(in, ApprovedSenders.MAX_KEY_BYTES + 1);
            if (bytes.length > ApprovedSenders.MAX_KEY_BYTES) {
                throw new IOException(getString(org.deaddrop.android.sender.R.string.key_too_large));
            }
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private void refresh() {
        ViewGroup list = findViewById(R.id.senders_list);
        list.removeAllViews();
        TextView state = findViewById(R.id.senders_state);
        try {
            List<ApprovedSenders.Sender> senders = App.of(this).senders().list();
            state.setText(!App.of(this).settings().requireSignature ? R.string.everyone
                : senders.isEmpty() ? R.string.nobody : R.string.only_approved);
            for (ApprovedSenders.Sender sender : senders) {
                list.addView(row(list, sender));
            }
        } catch (IOException e) {
            state.setText(e.getMessage());
        }
    }

    private View row(ViewGroup list, ApprovedSenders.Sender sender) {
        View row = getLayoutInflater().inflate(R.layout.sender, list, false);
        ((TextView) row.findViewById(R.id.sender_name)).setText(sender.name);
        ((TextView) row.findViewById(R.id.sender_details)).setText(
            getString(R.string.sender_details, sender.description(), sender.fingerprint));
        View rename = row.findViewById(R.id.rename_sender);
        rename.setContentDescription(getString(R.string.rename_one, sender.name));
        rename.setOnClickListener(v -> askName(sender, getString(R.string.rename_one, sender.name), null,
            R.string.rename));
        View remove = row.findViewById(R.id.remove_sender);
        remove.setContentDescription(getString(R.string.remove_one, sender.name));
        remove.setOnClickListener(v -> new AlertDialog.Builder(this)
            .setTitle(getString(R.string.remove_one, sender.name))
            .setMessage(getString(R.string.remove_text, sender.name)).setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.remove, (d, w) -> {
                try {
                    App.of(this).senders().remove(sender.fingerprint);
                } catch (IOException e) {
                    problem(e.getMessage());
                }
                refresh();
            }).show());
        return row;
    }

    private void check() {
        problem("");
        try {
            ApprovedSenders.Sender sender = ApprovedSenders.read(key.getText().toString());
            askName(sender, getString(R.string.approve_title),
                getString(R.string.approve_text, sender.description(), sender.fingerprint), R.string.approve);
        } catch (IOException e) {
            problem(e.getMessage());
        }
    }

    private void askName(ApprovedSenders.Sender sender, String title, String text, int button) {
        EditText name = new EditText(this);
        name.setId(R.id.sender_name);
        name.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_WORDS);
        name.setHint(R.string.sender_name);
        name.setText(sender.name);
        FrameLayout frame = new FrameLayout(this);
        int side = Math.round(20 * getResources().getDisplayMetrics().density);
        frame.setPadding(side, 0, side, 0);
        frame.addView(name);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(title).setMessage(text).setView(frame)
            .setNegativeButton(R.string.cancel, null).setPositiveButton(button, null).show();
        // Set here, because a listener given to the builder would close the dialog even when the name is taken.
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            try {
                App.of(this).senders().approve(sender, name.getText().toString());
                dialog.dismiss();
                key.setText("");
                refresh();
            } catch (IOException e) {
                name.setError(e.getMessage());
            }
        });
    }

    private void problem(String text) {
        ((TextView) findViewById(R.id.sender_problem)).setText(text);
    }
}
