package org.deaddrop.android;

import static org.junit.Assert.*;
import static org.robolectric.Shadows.shadowOf;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Looper;
import android.widget.EditText;
import android.widget.Switch;
import android.widget.TextView;
import org.deaddrop.android.sender.EncryptActivity;
import org.deaddrop.core.SecretProtector;
import org.deaddrop.core.Settings;
import org.deaddrop.core.StartMode;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.android.controller.ServiceController;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = {26, 36})
public class AndroidAppTest {
    private App app;

    @Before
    public void setUp() {
        App.protector = new SecretProtector() {
            @Override
            public byte[] protect(byte[] secret) {
                return secret.clone();
            }

            @Override
            public byte[] unprotect(byte[] stored) {
                return stored.clone();
            }
        };
        app = (App) RuntimeEnvironment.getApplication();
    }

    private void boot(StartMode mode, String action) throws Exception {
        Settings s = app.settings();
        s.startMode = mode;
        app.save(s);
        new BootReceiver().onReceive(app, new Intent(action));
    }

    @Test
    public void startsAtBootOnlyWhenAsked() throws Exception {
        boot(StartMode.OFF, Intent.ACTION_BOOT_COMPLETED);
        assertNull(shadowOf(app).getNextStartedService());
        boot(StartMode.BOOT, "some.other.ACTION");
        assertNull(shadowOf(app).getNextStartedService());
        boot(StartMode.BOOT, Intent.ACTION_BOOT_COMPLETED);
        assertEquals(DropService.class.getName(),
            shadowOf(app).getNextStartedService().getComponent().getClassName());
    }

    @Test
    public void serviceRunsInForegroundAndExplainsAMissingFolder() throws Exception {
        ServiceController<DropService> service = Robolectric.buildService(DropService.class).create().startCommand(0, 1);
        assertNotNull(shadowOf(service.get()).getLastForegroundNotification());
        for (int i = 0; i < 200 && app.runner().problem().isEmpty(); i++) {
            Thread.sleep(50);
        }
        assertEquals(app.getString(R.string.choose_folder_first), app.runner().problem());
        service.destroy();
        for (int i = 0; i < 200 && app.runner().isActive(); i++) {
            Thread.sleep(50);
        }
        assertFalse(app.runner().isActive());
    }

    @Test
    public void startWithoutFolderOpensSettings() {
        MainActivity activity = Robolectric.setupActivity(MainActivity.class);
        assertEquals(app.getString(R.string.status_stopped), text(activity, R.id.status));
        activity.findViewById(R.id.start_stop).performClick();
        Intent next = shadowOf(activity).getNextStartedActivity();
        while (next.getComponent() == null) {
            next = shadowOf(activity).getNextStartedActivity();
        }
        assertEquals(SettingsActivity.class.getName(), next.getComponent().getClassName());
        assertNull(shadowOf(activity).getNextStartedService());
    }

    private static String text(Activity activity, int id) {
        return ((TextView) activity.findViewById(id)).getText().toString();
    }

    private static void type(Activity activity, int id, String value) {
        ((EditText) activity.findViewById(id)).setText(value);
    }

    @Test
    public void settingsAreSaved() throws Exception {
        SettingsActivity activity = Robolectric.setupActivity(SettingsActivity.class);
        type(activity, R.id.port, "9090");
        type(activity, R.id.prefix, "drop");
        type(activity, R.id.username, "alice");
        type(activity, R.id.password, "correct horse");
        ((Switch) activity.findViewById(R.id.restricted)).setChecked(true);
        ((Switch) activity.findViewById(R.id.start_boot)).setChecked(true);
        assertTrue(((Switch) activity.findViewById(R.id.offer_apps)).isChecked());
        ((Switch) activity.findViewById(R.id.offer_apps)).setChecked(false);
        activity.findViewById(R.id.save).performClick();
        for (int i = 0; i < 200 && !activity.isFinishing(); i++) {
            Thread.sleep(50);
            shadowOf(Looper.getMainLooper()).idle();
        }
        Settings s = app.settings();
        assertEquals(9090, s.port);
        assertFalse(s.offerApps);
        assertEquals("/drop", s.pathPrefix);
        assertEquals("alice", s.username);
        assertTrue(s.isRestricted());
        assertEquals(StartMode.BOOT, s.startMode);
    }

    @Test
    public void replacingKeysShowsTheirNewName() throws Exception {
        MainActivity activity = Robolectric.setupActivity(MainActivity.class);
        for (String url : new String[] {"", "https://drop.example.org/box"}) {
            Settings s = app.settings();
            s.publicUrl = url;
            app.save(s);
            activity.findViewById(R.id.replace_keys).performClick();
            shadowOf(Looper.getMainLooper()).idle();
            String question = shadowOf(org.robolectric.shadows.ShadowAlertDialog.getLatestAlertDialog()).getMessage().toString();
            assertTrue(question, question.contains(s.keyName()));
            assertEquals(url.isEmpty(), question.contains(app.getString(R.string.replace_no_url)));
        }
    }

    @Test
    public void encryptScreenOpens() {
        EncryptActivity activity = Robolectric.setupActivity(EncryptActivity.class);
        activity.findViewById(org.deaddrop.android.sender.R.id.load_key).performClick();
        assertEquals(Intent.ACTION_OPEN_DOCUMENT, shadowOf(activity).getNextStartedActivity().getAction());
    }

    @Test
    public void withdrawnFolderPermissionIsNoticed() {
        String tree = "content://com.android.externalstorage.documents/tree/primary%3ADrop";
        assertFalse(TreeFolder.canWrite(app.getContentResolver(), Uri.parse(tree)));
        assertThrows(java.io.IOException.class, () -> new TreeFolder(app, tree));
    }
}
