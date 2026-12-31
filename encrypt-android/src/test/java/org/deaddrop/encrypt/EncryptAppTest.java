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
import org.deaddrop.core.ApprovedSenders;
import org.deaddrop.core.Decryptor;
import org.deaddrop.core.DropKey;
import org.deaddrop.core.KeyVault;
import org.deaddrop.core.SecretProtector;
import org.deaddrop.core.SigningKey;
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
        }).loadOrCreate(new org.deaddrop.core.Settings(), m -> { });
    }

    /** Key 3 of a drop box before version 1.6, created for tests and thrown away. */
    private static final String RETIRED = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        + "\n"
        + "mDMEazGkFhYJKwYBBAHaRw8BAQdAf3k5A15hAguixAtevcqB0QeOy8NG+JH5lv7Z\n"
        + "U+gYv3W0DURlYWQgZHJvcCBib3jCgwQTFgoAKwWCazGkFgKbAwMLCQcDFQoIAh4B\n"
        + "FiEEbqBHCuR9DAHw1jKN0CJ0gtps2X0ACgkQ0CJ0gtps2X3BWAD9G+mVB0kdF0kc\n"
        + "jxsYKkQxjEiy8Jw/j9gpvacP3CacG3UA/2utcBVuLycTvmNa1vquftr10m4ftpCn\n"
        + "jksPZ3dTKXsGuDgEazGkFhIKKwYBBAGXVQEFAQEHQCpXQTnwErkmuHwanY1DNEfO\n"
        + "h0GRpa0sBmjcB4pyqMNXAwEIB8J4BBgWCgAgBYJrMaQWApsMFiEEbqBHCuR9DAHw\n"
        + "1jKN0CJ0gtps2X0ACgkQ0CJ0gtps2X3HQwEAvBzc8LKuVAo60DqgLn0SRZWblr50\n"
        + "+svVh3yhC27DTqUA/2mfwy9LFxIQdVwDCoVepVmTt/J+FaFYlRH5YVLs1g4F\n"
        + "=QjA7\n"
        + "-----END PGP PUBLIC KEY BLOCK-----\n";

    private static void waitFor(BooleanSupplier done) throws InterruptedException {
        for (int i = 0; i < 400 && !done.getAsBoolean(); i++) {
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(100));
            Thread.sleep(25);
        }
        assertTrue(done.getAsBoolean());
    }

    @Test
    public void onlyTheSendingVersionMayUseTheInternet() throws Exception {
        PackageManager packages = RuntimeEnvironment.getApplication().getPackageManager();
        PackageInfo info = packages.getPackageInfo(RuntimeEnvironment.getApplication().getPackageName(),
            PackageManager.GET_PERMISSIONS);
        String[] asked = info.requestedPermissions == null ? new String[0] : info.requestedPermissions;
        assertArrayEquals(info.packageName.endsWith(".offline") ? new String[0]
            : new String[] {"android.permission.INTERNET"}, asked);
    }

    @Test
    public void encryptsToTheChosenKeyEvenAfterTheScreenRestarts() throws Exception {
        List<DropKey> keys = keys();
        ActivityController<EncryptActivity> controller = Robolectric.buildActivity(EncryptActivity.class).setup();
        EncryptActivity first = controller.get();
        View button = first.findViewById(R.id.choose_encrypt);
        assertFalse(button.isEnabled());
        TextView warning = first.findViewById(R.id.key_warning);
        ((EditText) first.findViewById(R.id.key_text)).setText(RETIRED);
        waitFor(() -> warning.getVisibility() == View.VISIBLE);
        assertTrue(warning.getText().toString().contains("old kind"));
        ((EditText) first.findViewById(R.id.key_text)).setText(
            keys.get(2).armoredPublicKey + keys.get(1).armoredPublicKey + keys.get(0).armoredPublicKey);
        waitFor(() -> warning.getVisibility() == View.GONE);
        assertTrue(button.isEnabled());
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

    // ---- Signing

    private static final Uri PRIVATE = Uri.parse("content://test/private");
    private static final Uri PUBLIC = Uri.parse("content://test/public");

    private static void answer(EncryptActivity activity, int request, Uri uri) throws Exception {
        java.lang.reflect.Method result = EncryptActivity.class.getDeclaredMethod("onActivityResult", int.class,
            int.class, Intent.class);
        result.setAccessible(true);
        result.invoke(activity, request, uri == null ? Activity.RESULT_CANCELED : Activity.RESULT_OK,
            uri == null ? null : new Intent().setData(uri));
    }

    private static String text(Activity activity, int id) {
        return ((TextView) activity.findViewById(id)).getText().toString();
    }

    private static void type(android.app.Dialog dialog, int id, String value) {
        ((EditText) dialog.findViewById(id)).setText(value);
    }

    @Test
    public void createsAKeyAndSignsWithIt() throws Exception {
        List<DropKey> keys = keys();
        EncryptActivity activity = Robolectric.setupActivity(EncryptActivity.class);
        ByteArrayOutputStream secret = new ByteArrayOutputStream();
        ByteArrayOutputStream shared = new ByteArrayOutputStream();
        shadowOf(activity.getContentResolver()).registerOutputStream(PRIVATE, secret);
        shadowOf(activity.getContentResolver()).registerOutputStream(PUBLIC, shared);
        shadowOf(activity.getContentResolver()).registerInputStreamSupplier(PRIVATE,
            () -> new ByteArrayInputStream(secret.toByteArray()));

        activity.findViewById(R.id.new_sign_key).performClick();
        shadowOf(Looper.getMainLooper()).idle();
        android.app.AlertDialog dialog = (android.app.AlertDialog) org.robolectric.shadows.ShadowDialog.getLatestDialog();
        View create = dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE);
        type(dialog, R.id.new_name, "Zo\u00eb");
        type(dialog, R.id.new_passphrase, "correct h\u00f6rse");
        type(dialog, R.id.new_repeat, "something else");
        create.performClick();
        assertTrue("different passphrases", dialog.isShowing());
        type(dialog, R.id.new_repeat, "correct h\u00f6rse");
        create.performClick();
        assertFalse(dialog.isShowing());
        waitFor(() -> shadowOf(activity).peekNextStartedActivity() != null);
        Intent save = shadowOf(activity).getNextStartedActivity();
        assertEquals("Zo\u00eb private signing key.asc", save.getStringExtra(Intent.EXTRA_TITLE));
        answer(activity, 5, PRIVATE);
        waitFor(() -> shadowOf(activity).peekNextStartedActivity() != null);
        assertEquals("Zo\u00eb public key.asc",
            shadowOf(activity).getNextStartedActivity().getStringExtra(Intent.EXTRA_TITLE));
        answer(activity, 6, PUBLIC);
        ApprovedSenders senders = new ApprovedSenders(Files.createTempDirectory("box").toFile());
        waitFor(() -> text(activity, R.id.result).contains("compare this fingerprint"));
        ApprovedSenders.Sender zoe = ApprovedSenders.read(shared.toString());
        assertTrue(text(activity, R.id.result).contains(zoe.fingerprint));
        senders.approve(zoe, zoe.name);
        waitFor(() -> text(activity, R.id.sign_owner).contains(zoe.fingerprint));

        ((EditText) activity.findViewById(R.id.key_text)).setText(keys.get(0).armoredPublicKey);
        waitFor(activity.findViewById(R.id.choose_encrypt)::isEnabled);
        for (String passphrase : new String[] {"wrong", "correct h\u00f6rse"}) {
            ByteArrayOutputStream written = new ByteArrayOutputStream();
            shadowOf(activity.getContentResolver()).registerInputStream(IN, new ByteArrayInputStream("hello".getBytes()));
            shadowOf(activity.getContentResolver()).registerOutputStream(OUT, written);
            ((EditText) activity.findViewById(R.id.passphrase)).setText(passphrase);
            answer(activity, 2, IN);
            answer(activity, 3, OUT);
            waitFor(activity.findViewById(R.id.choose_encrypt)::isEnabled);
            if (passphrase.equals("wrong")) {
                assertTrue(text(activity, R.id.result).contains("passphrase is wrong"));
                assertEquals("never falls back to an unsigned file", 0, written.size());
                continue;
            }
            assertTrue(text(activity, R.id.result).contains("Signed by Zo\u00eb"));
            File file = File.createTempFile("message", ".pgp");
            Files.write(file.toPath(), written.toByteArray());
            assertEquals("Zo\u00eb", new Decryptor(keys, senders.list())
                .decrypt(file, new ByteArrayOutputStream(), 1000).sender);
        }
        activity.findViewById(R.id.sign_off).performClick();
        assertEquals(activity.getString(R.string.not_signing), text(activity, R.id.sign_owner));
    }

    @Test
    public void aRestartNeverTurnsASignedFileIntoAnUnsignedOne() throws Exception {
        List<DropKey> keys = keys();
        String secret = SigningKey.create("Bob", "12345678".toCharArray()).privateKey;
        ActivityController<EncryptActivity> controller = Robolectric.buildActivity(EncryptActivity.class).setup();
        EncryptActivity first = controller.get();
        shadowOf(first.getContentResolver()).registerInputStream(PRIVATE, new ByteArrayInputStream(secret.getBytes()));
        ((EditText) first.findViewById(R.id.key_text)).setText(keys.get(0).armoredPublicKey);
        answer(first, 4, PRIVATE);
        waitFor(() -> text(first, R.id.sign_owner).contains("Bob"));
        ((EditText) first.findViewById(R.id.passphrase)).setText("12345678");
        answer(first, 2, IN);
        Bundle state = new Bundle();
        controller.saveInstanceState(state).pause().stop().destroy();
        assertFalse("the passphrase is not stored", state.toString().contains("12345678"));

        EncryptActivity second = Robolectric.buildActivity(EncryptActivity.class).create(state).start()
            .restoreInstanceState(state).get();
        ByteArrayOutputStream written = new ByteArrayOutputStream();
        // The private key can no longer be read.
        shadowOf(second.getContentResolver()).registerInputStream(PRIVATE, new ByteArrayInputStream(new byte[0]));
        shadowOf(second.getContentResolver()).registerInputStream(IN, new ByteArrayInputStream("hello".getBytes()));
        shadowOf(second.getContentResolver()).registerOutputStream(OUT, written);
        waitFor(() -> text(second, R.id.sign_owner).contains("Load it again"));
        answer(second, 3, OUT);
        waitFor(() -> text(second, R.id.result).startsWith("Failed"));
        waitFor(second.findViewById(R.id.choose_encrypt)::isEnabled);
        assertEquals(0, written.size());
    }
}
