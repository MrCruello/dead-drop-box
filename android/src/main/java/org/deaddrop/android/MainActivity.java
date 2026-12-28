package org.deaddrop.android;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;
import java.io.IOException;
import org.deaddrop.android.sender.EncryptActivity;
import org.deaddrop.core.Runner;
import org.deaddrop.core.Settings;

public class MainActivity extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.main);
        findViewById(R.id.start_stop).setOnClickListener(v -> startOrStop());
        findViewById(R.id.open_page).setOnClickListener(v -> openPage());
        findViewById(R.id.settings).setOnClickListener(v -> startActivity(new Intent(this, SettingsActivity.class)));
        findViewById(R.id.senders).setOnClickListener(v -> startActivity(new Intent(this, SendersActivity.class)));
        findViewById(R.id.encrypt).setOnClickListener(v -> startActivity(new Intent(this, EncryptActivity.class)));
        findViewById(R.id.replace_keys).setOnClickListener(v -> replaceKeys());
        findViewById(R.id.battery).setOnClickListener(v -> allowBackground());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && state == null) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 0);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    @Override
    protected void onPause() {
        handler.removeCallbacksAndMessages(null);
        super.onPause();
    }

    private void refresh() {
        setIfChanged(findViewById(R.id.status), DropService.statusText(this));
        setIfChanged(findViewById(R.id.activity), App.of(this).events());
        boolean active = App.of(this).runner().isActive();
        ((Button) findViewById(R.id.start_stop)).setText(active ? R.string.stop : R.string.start);
        findViewById(R.id.battery).setVisibility(getSystemService(PowerManager.class)
            .isIgnoringBatteryOptimizations(getPackageName()) ? View.GONE : View.VISIBLE);
        handler.removeCallbacksAndMessages(null);
        handler.postDelayed(this::refresh, 1000);
    }

    private static void setIfChanged(TextView view, String text) {
        if (!text.contentEquals(view.getText())) {
            view.setText(text);
        }
    }

    private void startOrStop() {
        if (App.of(this).runner().isActive()) {
            DropService.stop(this);
            return;
        }
        try {
            if (App.of(this).settings().outputFolder.isEmpty()) {
                Toast.makeText(this, R.string.choose_folder_first, Toast.LENGTH_LONG).show();
                startActivity(new Intent(this, SettingsActivity.class));
                return;
            }
        } catch (IOException e) {
            // The server reports the same problem in its status.
            App.of(this).log(e.getMessage());
        }
        DropService.start(this);
    }

    private void openPage() {
        try {
            Settings s = App.of(this).settings();
            String host = s.bindAddress.equals("0.0.0.0") || s.bindAddress.equals("::") ? "127.0.0.1"
                : s.bindAddress.contains(":") ? "[" + s.bindAddress + "]" : s.bindAddress;
            startActivity(new Intent(Intent.ACTION_VIEW,
                Uri.parse("http://" + host + ":" + s.port + s.pathPrefix + "/")));
        } catch (IOException | ActivityNotFoundException e) {
            Toast.makeText(this, getString(org.deaddrop.android.sender.R.string.failed, e.getMessage()), Toast.LENGTH_LONG).show();
        }
    }

    private void replaceKeys() {
        String question;
        try {
            Settings settings = App.of(this).settings();
            question = getString(R.string.replace_text) + "\n\n" + getString(R.string.replace_name, settings.keyName())
                + (settings.publicUrl.isEmpty() ? "\n\n" + getString(R.string.replace_no_url) : "");
        } catch (IOException e) {
            Toast.makeText(this, getString(org.deaddrop.android.sender.R.string.failed, e.getMessage()), Toast.LENGTH_LONG).show();
            return;
        }
        new AlertDialog.Builder(this).setTitle(R.string.replace_title).setMessage(question)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.replace_keys, (d, w) -> {
                try {
                    Runner.requestNewKeys(App.of(this).dataDir());
                    Toast.makeText(this, R.string.replace_done, Toast.LENGTH_LONG).show();
                } catch (IOException e) {
                    Toast.makeText(this, getString(org.deaddrop.android.sender.R.string.failed, e.getMessage()), Toast.LENGTH_LONG).show();
                }
            }).show();
    }

    /** A server is the kind of app this exemption exists for: Doze would cut its network access. */
    @SuppressLint("BatteryLife")
    private void allowBackground() {
        try {
            startActivity(new Intent(android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                Uri.parse("package:" + getPackageName())));
        } catch (ActivityNotFoundException e) {
            startActivity(new Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
        }
    }
}
