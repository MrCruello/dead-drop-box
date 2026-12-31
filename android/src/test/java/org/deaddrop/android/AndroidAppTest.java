package org.deaddrop.android;

import static org.junit.Assert.*;
import static org.robolectric.Shadows.shadowOf;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import android.widget.EditText;
import android.widget.Switch;
import android.widget.TextView;
import java.io.File;
import org.deaddrop.android.sender.EncryptActivity;
import org.deaddrop.core.SecretProtector;
import org.deaddrop.core.Settings;
import org.deaddrop.core.SigningKey;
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
        assertTrue(((Switch) activity.findViewById(R.id.offer_p521)).isChecked());
        ((Switch) activity.findViewById(R.id.offer_p521)).setChecked(false);
        assertFalse(((Switch) activity.findViewById(R.id.accept_keys)).isChecked());
        ((Switch) activity.findViewById(R.id.accept_keys)).setChecked(true);
        activity.findViewById(R.id.save).performClick();
        for (int i = 0; i < 200 && !activity.isFinishing(); i++) {
            Thread.sleep(50);
            shadowOf(Looper.getMainLooper()).idle();
        }
        Settings s = app.settings();
        assertEquals(9090, s.port);
        assertFalse(s.offerApps);
        assertFalse(s.offerP521);
        assertTrue(s.acceptKeys);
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

    // ---- Approved senders

    private static android.app.AlertDialog dialog() {
        shadowOf(Looper.getMainLooper()).idle();
        return (android.app.AlertDialog) org.robolectric.shadows.ShadowDialog.getLatestDialog();
    }

    private static void confirm(android.app.AlertDialog dialog, String name) {
        ((EditText) dialog.findViewById(R.id.sender_name)).setText(name);
        dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
    }

    private void saveRequireSignature(boolean on) throws Exception {
        SettingsActivity activity = Robolectric.setupActivity(SettingsActivity.class);
        ((Switch) activity.findViewById(R.id.require_signature)).setChecked(on);
        activity.findViewById(R.id.save).performClick();
        for (int i = 0; i < 200 && org.robolectric.shadows.ShadowToast.getTextOfLatestToast() == null; i++) {
            Thread.sleep(25);
            shadowOf(Looper.getMainLooper()).idle();
        }
    }

    @Test
    public void sendersAreApprovedRenamedAndRemoved() throws Exception {
        saveRequireSignature(true);
        assertFalse("nobody is approved yet", app.settings().requireSignature);
        assertTrue(org.robolectric.shadows.ShadowToast.getTextOfLatestToast().contains("Approve at least one"));
        org.robolectric.shadows.ShadowToast.reset();

        SigningKey.Created alice = SigningKey.create("Alice <a@example.org>", "12345678".toCharArray());
        SigningKey.Created bob = SigningKey.create("Bob", "12345678".toCharArray());
        SendersActivity activity = Robolectric.setupActivity(SendersActivity.class);
        type(activity, R.id.sender_key, alice.privateKey);
        activity.findViewById(R.id.check_sender).performClick();
        assertTrue(text(activity, R.id.sender_problem).contains("private key"));
        assertTrue(app.senders().list().isEmpty());

        type(activity, R.id.sender_key, alice.publicKey);
        activity.findViewById(R.id.check_sender).performClick();
        android.app.AlertDialog question = dialog();
        assertTrue(shadowOf(question).getMessage().toString().contains(alice.fingerprint));
        assertEquals("Alice", ((EditText) question.findViewById(R.id.sender_name)).getText().toString());
        assertTrue("not before the question is answered", app.senders().list().isEmpty());
        question.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
        assertFalse(question.isShowing());

        type(activity, R.id.sender_key, bob.publicKey);
        activity.findViewById(R.id.check_sender).performClick();
        question = dialog();
        confirm(question, "alice");
        assertTrue("the name is taken", question.isShowing());
        confirm(question, "Bob");
        assertEquals(2, app.senders().list().size());

        saveRequireSignature(true);
        assertTrue(app.settings().requireSignature);
        android.view.ViewGroup list = activity.findViewById(R.id.senders_list);
        list.getChildAt(1).findViewById(R.id.rename_sender).performClick();
        confirm(dialog(), "Robert");
        assertEquals("Robert", ((TextView) list.getChildAt(1).findViewById(R.id.sender_name)).getText().toString());
        list.getChildAt(0).findViewById(R.id.remove_sender).performClick();
        assertEquals(2, app.senders().list().size());
        dialog().getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
        shadowOf(Looper.getMainLooper()).idle();
        assertEquals(1, app.senders().list().size());
        assertEquals("Robert", app.senders().list().get(0).name);
        assertEquals(app.getString(R.string.only_approved), text(activity, R.id.senders_state));
    }

    /** Behaves like Android's own storage provider: a taken name gets a number. */
    public static final class Storage extends android.content.ContentProvider {
        static File root;

        private static File at(Uri document) {
            String id = document.getPath().contains("/document/") ? DocumentsContract.getDocumentId(document)
                : DocumentsContract.getTreeDocumentId(document);
            return new File(root, id.substring("primary:Drop".length()));
        }

        private static String id(File file) {
            return "primary:Drop" + file.getPath().substring(root.getPath().length());
        }

        @Override
        public boolean onCreate() {
            return true;
        }

        @Override
        public Cursor query(Uri uri, String[] projection, String where, String[] values, String order) {
            MatrixCursor cursor = new MatrixCursor(projection);
            boolean children = uri.getPath().endsWith("/children");
            for (File file : children ? at(uri).listFiles() : new File[] {at(uri)}) {
                Object[] row = new Object[projection.length];
                for (int i = 0; i < row.length; i++) {
                    row[i] = projection[i].equals(Document.COLUMN_DOCUMENT_ID) ? id(file)
                        : projection[i].equals(Document.COLUMN_DISPLAY_NAME) ? file.getName()
                        : file.isDirectory() ? Document.MIME_TYPE_DIR : "application/octet-stream";
                }
                cursor.addRow(row);
            }
            return cursor;
        }

        @Override
        public Bundle call(String method, String argument, Bundle extras) {
            Uri parent = extras.getParcelable("uri");
            if (method.equals("android:deleteDocument")) {
                assertTrue(at(parent).delete());
                return new Bundle();
            }
            assertEquals("android:createDocument", method);
            String name = extras.getString(Document.COLUMN_DISPLAY_NAME);
            File file = new File(at(parent), name);
            for (int n = 1; file.exists(); n++) {
                file = new File(at(parent), name + " (" + n + ")");
            }
            try {
                assertTrue(Document.MIME_TYPE_DIR.equals(extras.getString(Document.COLUMN_MIME_TYPE))
                    ? file.mkdir() : file.createNewFile());
            } catch (java.io.IOException e) {
                throw new IllegalStateException(e);
            }
            Bundle result = new Bundle();
            result.putParcelable("uri", DocumentsContract.buildDocumentUriUsingTree(parent, id(file)));
            return result;
        }

        @Override
        public ParcelFileDescriptor openFile(Uri uri, String mode) throws java.io.FileNotFoundException {
            return ParcelFileDescriptor.open(at(uri), ParcelFileDescriptor.parseMode(mode));
        }

        @Override
        public String getType(Uri uri) {
            return null;
        }

        @Override
        public Uri insert(Uri uri, android.content.ContentValues values) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int delete(Uri uri, String where, String[] values) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int update(Uri uri, android.content.ContentValues values, String where, String[] arguments) {
            throw new UnsupportedOperationException();
        }
    }

    private Uri tree() throws Exception {
        Storage.root = java.nio.file.Files.createTempDirectory("tree").toFile();
        String authority = "com.android.externalstorage.documents";
        ProviderInfo info = new ProviderInfo();
        info.authority = authority;
        Robolectric.buildContentProvider(Storage.class).create(info);
        Uri tree = Uri.parse("content://" + authority + "/tree/primary%3ADrop");
        app.getContentResolver().takePersistableUriPermission(tree,
            Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        return tree;
    }

    @Test
    public void submittedKeysAreApprovedOrDeleted() throws Exception {
        org.deaddrop.core.Settings settings = app.settings();
        settings.outputFolder = tree().toString();
        settings.acceptKeys = true;
        app.save(settings);
        SigningKey.Created alice = SigningKey.create("Alice", "12345678".toCharArray());
        File folder = new File(Storage.root, "Pending_Public_Key");
        assertTrue(folder.mkdir());
        File good = new File(folder, "a_" + alice.fingerprint.replace(" ", "") + ".asc");
        File odd = new File(folder, "b.asc");
        java.nio.file.Files.write(good.toPath(), alice.publicKey.getBytes());
        java.nio.file.Files.write(odd.toPath(), "nonsense".getBytes());

        SendersActivity activity = Robolectric.setupActivity(SendersActivity.class);
        android.view.ViewGroup list = activity.findViewById(R.id.waiting_list);
        waitFor(() -> list.getChildCount() == 2);
        assertFalse(list.getChildAt(1).findViewById(R.id.rename_sender).isEnabled());
        assertTrue(((TextView) list.getChildAt(0).findViewById(R.id.sender_details)).getText().toString()
            .contains(alice.fingerprint));
        list.getChildAt(0).findViewById(R.id.rename_sender).performClick();
        android.app.AlertDialog question = dialog();
        assertTrue(shadowOf(question).getMessage().toString().contains(alice.fingerprint));
        assertTrue("not before the question is answered", app.senders().list().isEmpty());
        confirm(question, "Alice A");
        waitFor(() -> list.getChildCount() == 1);
        assertEquals("Alice A", app.senders().list().get(0).name);
        assertFalse(good.exists());
        assertTrue(odd.exists());
        list.getChildAt(0).findViewById(R.id.remove_sender).performClick();
        assertTrue(odd.exists());
        dialog().getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
        waitFor(() -> list.getChildCount() == 0);
        assertFalse(odd.exists());
        assertEquals(app.getString(R.string.waiting_none), text(activity, R.id.waiting_state));
    }

    private static void waitFor(java.util.function.BooleanSupplier condition) throws Exception {
        for (int i = 0; i < 400 && !condition.getAsBoolean(); i++) {
            Thread.sleep(25);
            shadowOf(Looper.getMainLooper()).idle();
        }
        assertTrue(condition.getAsBoolean());
    }

    @Test
    public void everySenderGetsTheirOwnFolder() throws Exception {
        TreeFolder folder = new TreeFolder(app, tree().toString());
        File clear = File.createTempFile("clear", ".tmp");
        java.nio.file.Files.write(clear.toPath(), "hello".getBytes());
        assertEquals("a.txt", folder.save(clear, "Zo\u00eb", "a.txt"));
        assertEquals("b.txt", folder.save(clear, "Zo\u00eb", "b.txt"));
        assertEquals("b.txt", folder.save(clear, "Bob", "b.txt"));
        assertEquals("a.txt", folder.save(clear, null, "a.txt"));
        String[] top = Storage.root.list();
        java.util.Arrays.sort(top);
        assertArrayEquals(new String[] {"Bob", "Zo\u00eb", "a.txt"}, top);
        assertEquals(2, new File(Storage.root, "Zo\u00eb").list().length);
        assertEquals("hello", new String(java.nio.file.Files.readAllBytes(new File(Storage.root, "Bob/b.txt").toPath())));
    }
}
