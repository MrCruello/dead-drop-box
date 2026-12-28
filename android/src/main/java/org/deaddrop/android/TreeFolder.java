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
import org.deaddrop.android.sender.Documents;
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

    /** Finds or creates it. Android would answer a second creation with a folder named "Alice (1)". */
    private Uri subfolder(String name) throws IOException {
        synchronized (TreeFolder.class) {
            return findOrCreate(name);
        }
    }

    private Uri findOrCreate(String name) throws IOException {
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree));
        try (Cursor c = resolver.query(children, new String[] {DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE}, null, null, null)) {
            if (c == null) {
                throw new IOException("The chosen folder is not available");
            }
            while (c.moveToNext()) {
                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(c.getString(2)) && name.equalsIgnoreCase(c.getString(1))) {
                    return DocumentsContract.buildDocumentUriUsingTree(tree, c.getString(0));
                }
            }
            Uri created = DocumentsContract.createDocument(resolver, folder, DocumentsContract.Document.MIME_TYPE_DIR, name);
            if (created == null) {
                throw new IOException("The chosen folder refused a folder for " + name);
            }
            return created;
        } catch (FileNotFoundException | RuntimeException e) {
            throw new IOException("The chosen folder is not available: " + e.getMessage(), e);
        }
    }

    @Override
    public String save(File verified, String sender, String safeName) throws IOException {
        Uri folder = sender == null ? this.folder : subfolder(sender);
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
                Documents.delete(resolver, target);
            }
        }
        return Documents.name(resolver, target, safeName);
    }
}
