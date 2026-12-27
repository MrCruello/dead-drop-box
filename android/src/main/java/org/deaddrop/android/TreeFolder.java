package org.deaddrop.android;

import android.content.ContentResolver;
import android.content.Context;
import android.content.UriPermission;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import org.deaddrop.core.OutputFolder;

/** Saves into the folder picked with the system's folder chooser. The system renames instead of overwriting. */
final class TreeFolder implements OutputFolder {
    private final ContentResolver resolver;
    private final Uri tree;
    private final Uri folder;

    TreeFolder(Context context, String location) throws IOException {
        if (location.isEmpty()) {
            throw new IOException(context.getString(R.string.choose_folder_first));
        }
        resolver = context.getContentResolver();
        tree = Uri.parse(location);
        folder = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree));
        if (!canWrite(resolver, tree)) {
            throw new IOException(context.getString(R.string.choose_folder_first));
        }
    }

    static boolean canWrite(ContentResolver resolver, Uri tree) {
        for (UriPermission permission : resolver.getPersistedUriPermissions()) {
            if (permission.getUri().equals(tree) && permission.isWritePermission()) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String save(File verified, String safeName) throws IOException {
        Uri target;
        try {
            // The generic type keeps the provider from appending an extension of its own.
            target = DocumentsContract.createDocument(resolver, folder, "application/octet-stream", safeName);
        } catch (FileNotFoundException | RuntimeException e) {
            throw new IOException("The chosen folder is not available: " + e.getMessage(), e);
        }
        if (target == null) {
            throw new IOException("The chosen folder refused the file");
        }
        boolean complete = false;
        try (OutputStream out = resolver.openOutputStream(target, "w")) {
            if (out == null) {
                throw new IOException("The chosen folder refused the file");
            }
            Files.copy(verified.toPath(), out);
            complete = true;
        } catch (SecurityException e) {
            throw new IOException("Access to the chosen folder was withdrawn", e);
        } finally {
            if (!complete) {
                delete(resolver, target);
            }
        }
        return name(resolver, target, safeName);
    }

    static void delete(ContentResolver resolver, Uri document) {
        try {
            DocumentsContract.deleteDocument(resolver, document);
        } catch (FileNotFoundException | RuntimeException e) {
            android.util.Log.w("DeadDrop", "Could not delete an incomplete file", e);
        }
    }

    static String name(ContentResolver resolver, Uri document, String fallback) {
        try (Cursor c = resolver.query(document,
            new String[] {DocumentsContract.Document.COLUMN_DISPLAY_NAME}, null, null, null)) {
            return c != null && c.moveToFirst() && c.getString(0) != null ? c.getString(0) : fallback;
        } catch (RuntimeException e) {
            return fallback;
        }
    }
}
