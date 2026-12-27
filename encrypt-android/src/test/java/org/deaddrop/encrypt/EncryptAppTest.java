package org.deaddrop.encrypt;

import static org.junit.Assert.*;
import static org.robolectric.Shadows.shadowOf;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.Looper;
import android.view.View;
import android.widget.EditText;
import android.widget.Spinner;
import android.widget.TextView;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.file.Files;
import java.time.Duration;
import java.util.List;
import java.util.function.BooleanSupplier;
import org.deaddrop.android.sender.EncryptActivity;
import org.deaddrop.android.sender.R;
import org.deaddrop.core.Decryptor;
import org.deaddrop.core.DropKey;
import org.deaddrop.core.KeyVault;
import org.deaddrop.core.SecretProtector;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = {26, 36})
public class EncryptAppTest {
    private static final Uri IN = Uri.parse("content://test/in");
    private static final Uri OUT = Uri.parse("content://test/out");

    private static List<DropKey> keys() throws Exception {
        return new KeyVault(Files.createTempDirectory("keys").toFile(), new SecretProtector() {
            @Override
            public byte[] protect(byte[] secret) {
                return secret.clone();
            }

            @Override
            public byte[] unprotect(byte[] stored) {
                return stored.clone();
            }
        }).loadOrCreate("Dead drop box", m -> { });
    }

    private static void waitFor(BooleanSupplier done) throws InterruptedException {
        for (int i = 0; i < 400 && !done.getAsBoolean(); i++) {
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(100));
            Thread.sleep(25);
        }
        assertTrue(done.getAsBoolean());
    }

    @Test
    public void asksForNoPermission() throws Exception {
        PackageManager packages = RuntimeEnvironment.getApplication().getPackageManager();
        PackageInfo info = packages.getPackageInfo(RuntimeEnvironment.getApplication().getPackageName(),
            PackageManager.GET_PERMISSIONS);
        assertTrue(info.requestedPermissions == null || info.requestedPermissions.length == 0);
    }

    @Test
    public void encryptsToTheChosenKeyEvenAfterTheScreenRestarts() throws Exception {
        List<DropKey> keys = keys();
        ActivityController<EncryptActivity> controller = Robolectric.buildActivity(EncryptActivity.class).setup();
        EncryptActivity first = controller.get();
        View button = first.findViewById(R.id.choose_encrypt);
        assertFalse(button.isEnabled());
        ((EditText) first.findViewById(R.id.key_text)).setText(
            keys.get(2).armoredPublicKey + keys.get(1).armoredPublicKey + keys.get(0).armoredPublicKey);
        waitFor(button::isEnabled);
        TextView fingerprint = first.findViewById(R.id.fingerprint);
        assertEquals(keys.get(0).fingerprint, fingerprint.getText().toString());
        ((Spinner) first.findViewById(R.id.choice)).setSelection(1);
        waitFor(() -> keys.get(1).fingerprint.contentEquals(fingerprint.getText()));

        button.performClick();
        Intent pick = shadowOf(first).getNextStartedActivity();
        assertEquals(Intent.ACTION_OPEN_DOCUMENT, pick.getAction());
        shadowOf(first).receiveResult(pick, Activity.RESULT_OK, new Intent().setData(IN));
        Intent create = shadowOf(first).getNextStartedActivity();
        assertEquals(Intent.ACTION_CREATE_DOCUMENT, create.getAction());

        Bundle state = new Bundle();
        controller.saveInstanceState(state).pause().stop().destroy();
        controller = Robolectric.buildActivity(EncryptActivity.class).create(state).start().restoreInstanceState(state);
        EncryptActivity second = controller.get();
        ByteArrayOutputStream written = new ByteArrayOutputStream();
        shadowOf(second.getContentResolver()).registerInputStream(IN, new ByteArrayInputStream("hello".getBytes()));
        shadowOf(second.getContentResolver()).registerOutputStream(OUT, written);
        java.lang.reflect.Method result = EncryptActivity.class.getDeclaredMethod("onActivityResult", int.class,
            int.class, Intent.class);
        result.setAccessible(true);
        result.invoke(second, 3, Activity.RESULT_OK, new Intent().setData(OUT));
        TextView message = second.findViewById(R.id.result);
        waitFor(() -> message.getText().toString().contains(keys.get(1).fingerprint));
        // The restored key text is read again in the background, which must not wipe the result.
        waitFor(second.findViewById(R.id.choose_encrypt)::isEnabled);
        assertTrue(message.getText().toString().contains(keys.get(1).fingerprint));

        File file = File.createTempFile("message", ".pgp");
        Files.write(file.toPath(), written.toByteArray());
        ByteArrayOutputStream clear = new ByteArrayOutputStream();
        assertEquals("2", new Decryptor(keys).decrypt(file, clear, 1000).kind.id);
        assertEquals("hello", clear.toString());
    }

    @Test
    public void otherTextIsRefused() throws Exception {
        EncryptActivity activity = Robolectric.setupActivity(EncryptActivity.class);
        ((EditText) activity.findViewById(R.id.key_text)).setText("nonsense");
        waitFor(() -> ((TextView) activity.findViewById(R.id.result)).getText().toString().contains("No usable"));
        assertFalse(activity.findViewById(R.id.choose_encrypt).isEnabled());
    }
}
