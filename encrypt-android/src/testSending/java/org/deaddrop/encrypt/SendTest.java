package org.deaddrop.encrypt;

import static org.junit.Assert.*;
import static org.robolectric.Shadows.shadowOf;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Looper;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.BooleanSupplier;
import org.deaddrop.android.sender.EncryptActivity;
import org.deaddrop.android.sender.R;
import org.deaddrop.core.DropBox;
import org.deaddrop.core.OutputFolder;
import org.deaddrop.core.PendingKeys;
import org.deaddrop.core.SecretProtector;
import org.deaddrop.core.Settings;
import org.deaddrop.core.SigningKey;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowDialog;

/** Sends to a real drop box on this computer. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = {26, 36})
public class SendTest {
    private static final Uri IN = Uri.parse("content://test/in");
    private static final Uri OUT = Uri.parse("content://test/out");
    private static final Uri PRIVATE = Uri.parse("content://test/private");
    private static final SecretProtector PLAIN = new SecretProtector() {
        @Override
        public byte[] protect(byte[] secret) {
            return secret.clone();
        }

        @Override
        public byte[] unprotect(byte[] stored) {
            return stored.clone();
        }
    };

    private static OutputFolder folder(File output) {
        return new OutputFolder() {
            @Override
            public String save(File file, String sender, String name) throws IOException {
                File folder = sender == null ? output : new File(output, sender);
                folder.mkdirs();
                Files.copy(file.toPath(), new File(folder, name).toPath());
                return name;
            }

            @Override
            public List<String> list(String folder) {
                String[] names = new File(output, folder).list();
                return names == null ? Collections.emptyList() : Arrays.asList(names);
            }

            @Override
            public byte[] read(String folder, String name, int limit) throws IOException {
                return Files.readAllBytes(new File(new File(output, folder), name).toPath());
            }

            @Override
            public void delete(String folder, String name) throws IOException {
                Files.deleteIfExists(new File(new File(output, folder), name).toPath());
            }
        };
    }

    private static void waitFor(BooleanSupplier done) throws InterruptedException {
        for (int i = 0; i < 400 && !done.getAsBoolean(); i++) {
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(100));
            Thread.sleep(25);
        }
        assertTrue(done.getAsBoolean());
    }

    private static void answer(EncryptActivity activity, int request, Uri uri) throws Exception {
        java.lang.reflect.Method result = EncryptActivity.class.getDeclaredMethod("onActivityResult", int.class,
            int.class, Intent.class);
        result.setAccessible(true);
        result.invoke(activity, request, Activity.RESULT_OK, new Intent().setData(uri));
    }

    private static String text(Activity activity, int id) {
        return ((TextView) activity.findViewById(id)).getText().toString();
    }

    private static boolean isShown(Activity activity, int id) {
        return activity.findViewById(id).getVisibility() == View.VISIBLE;
    }

    @Test
    public void sendsTheKeyAndTheFileWithLoginEvenWhenTheScreenRestarts() throws Exception {
        File output = Files.createTempDirectory("out").toFile();
        Settings settings = new Settings();
        try (ServerSocket socket = new ServerSocket(0)) {
            settings.port = socket.getLocalPort();
        }
        settings.publicUrl = "http://127.0.0.1:" + settings.port + "/box";
        settings.pathPrefix = "/box";
        settings.acceptKeys = true;
        settings.setLogin("zo\u00eb", "p\u00e4ssword".toCharArray());
        try (DropBox box = DropBox.start(Files.createTempDirectory("data").toFile(), PLAIN, settings.validate(),
            folder(output), m -> { })) {
            ActivityController<EncryptActivity> controller = Robolectric.buildActivity(EncryptActivity.class).setup();
            EncryptActivity first = controller.get();
            assertFalse(isShown(first, R.id.send_key) || isShown(first, R.id.send_file) || isShown(first, R.id.exposed));
            ((EditText) first.findViewById(R.id.key_text)).setText(box.keys().get(0).armoredPublicKey);
            waitFor(first.findViewById(R.id.choose_encrypt)::isEnabled);

            String secret = SigningKey.create("Bob", "12345678".toCharArray()).privateKey;
            shadowOf(first.getContentResolver()).registerInputStreamSupplier(PRIVATE,
                () -> new ByteArrayInputStream(secret.getBytes()));
            answer(first, 4, PRIVATE);
            waitFor(() -> isShown(first, R.id.send_key));
            assertEquals("Send my public key to " + settings.publicUrl, text(first, R.id.send_key));
            first.findViewById(R.id.send_key).performClick();
            waitFor(() -> ShadowDialog.getLatestDialog() != null && ShadowDialog.getLatestDialog().isShowing());
            login("wrong password");
            waitFor(() -> text(first, R.id.result).contains("wrong"));
            waitFor(() -> ShadowDialog.getLatestDialog().isShowing());
            login("p\u00e4ssword");
            waitFor(() -> text(first, R.id.result).contains("received your public key"));
            String[] waiting = new File(output, PendingKeys.FOLDER).list();
            assertEquals(1, waiting.length);
            assertTrue(waiting[0].startsWith("Bob public key_"));

            first.findViewById(R.id.sign_off).performClick();
            ByteArrayOutputStream written = new ByteArrayOutputStream();
            shadowOf(first.getContentResolver()).registerInputStream(IN, new ByteArrayInputStream("hello".getBytes()));
            shadowOf(first.getContentResolver()).registerOutputStream(OUT, written);
            answer(first, 2, IN);
            answer(first, 3, OUT);
            waitFor(() -> isShown(first, R.id.send_file));
            assertTrue(text(first, R.id.result).contains("Now send the encrypted file"));
            assertFalse(isShown(first, R.id.send_key));

            Bundle state = new Bundle();
            controller.saveInstanceState(state).pause().stop().destroy();
            EncryptActivity second = Robolectric.buildActivity(EncryptActivity.class).setup(state).get();
            shadowOf(second.getContentResolver()).registerInputStreamSupplier(OUT,
                () -> new ByteArrayInputStream(written.toByteArray()));
            waitFor(() -> isShown(second, R.id.send_file));
            second.findViewById(R.id.send_file).performClick();
            waitFor(() -> ShadowDialog.getLatestDialog().isShowing());
            login("p\u00e4ssword");
            waitFor(() -> text(second, R.id.result).equals("The drop box accepted the file."));
            assertEquals("hello", new String(Files.readAllBytes(new File(output, "file").toPath())));
        } catch (AssertionError e) {
            throw new AssertionError(e.getMessage() + " " + Arrays.toString(output.list()), e);
        }
    }

    private static void login(String password) {
        AlertDialog dialog = (AlertDialog) ShadowDialog.getLatestDialog();
        ((EditText) dialog.findViewById(R.id.login_username)).setText("zo\u00eb");
        ((EditText) dialog.findViewById(R.id.login_password)).setText(password);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
        shadowOf(Looper.getMainLooper()).idle();
    }
}
