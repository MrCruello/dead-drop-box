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
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import org.deaddrop.android.sender.Documents;
import org.deaddrop.core.Files2;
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
        try {
            Uri found = find(name);
            if (found == null) {
                found = DocumentsContract.createDocument(resolver, folder, DocumentsContract.Document.MIME_TYPE_DIR, name);
            }
            if (found == null) {
                throw new IOException("The chosen folder refused a folder for " + name);
            }
            return found;
        } catch (FileNotFoundException | RuntimeException e) {
            throw new IOException("The chosen folder is not available: " + e.getMessage(), e);
        }
    }

    /** @return the subfolder, or null when there is none */
    private Uri find(String name) throws IOException {
        for (Child child : children(folder)) {
            if (child.isFolder && name.equalsIgnoreCase(child.name)) {
                return child.uri;
            }
        }
        return null;
    }

    private static final class Child {
        final Uri uri;
        final String name;
        final boolean isFolder;

        Child(Uri uri, String name, boolean isFolder) {
            this.uri = uri;
            this.name = name;
            this.isFolder = isFolder;
        }
    }

    private List<Child> children(Uri parent) throws IOException {
        List<Child> found = new ArrayList<>();
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, DocumentsContract.getDocumentId(parent));
        try (Cursor c = resolver.query(children, new String[] {DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE}, null, null, null)) {
            if (c == null) {
                throw new IOException("The chosen folder is not available");
            }
            while (c.moveToNext()) {
                if (c.getString(1) != null) {
                    found.add(new Child(DocumentsContract.buildDocumentUriUsingTree(tree, c.getString(0)), c.getString(1),
                        DocumentsContract.Document.MIME_TYPE_DIR.equals(c.getString(2))));
                }
            }
            return found;
        } catch (RuntimeException e) {
            throw new IOException("The chosen folder is not available: " + e.getMessage(), e);
        }
    }

    @Override
    public List<String> list(String subfolder) throws IOException {
        List<String> names = new ArrayList<>();
        Uri parent = find(subfolder);
        if (parent != null) {
            for (Child child : children(parent)) {
                if (!child.isFolder) {
                    names.add(child.name);
                }
            }
        }
        return names;
    }

    /** @return the file, or null when it is gone */
    private Uri file(String subfolder, String name) throws IOException {
        Uri parent = find(subfolder);
        if (parent != null) {
            for (Child child : children(parent)) {
                if (!child.isFolder && child.name.equals(name)) {
                    return child.uri;
                }
            }
        }
        return null;
    }

    @Override
    public byte[] read(String subfolder, String name, int limit) throws IOException {
        Uri file = file(subfolder, name);
        try (InputStream in = file == null ? null : resolver.openInputStream(file)) {
            if (in == null) {
                throw new FileNotFoundException(name);
            }
            byte[] content = Files2.readUpTo(in, limit + 1);
            if (content.length > limit) {
                throw new IOException("This file is too large");
            }
            return content;
        } catch (SecurityException e) {
            throw new IOException("Access to the chosen folder was withdrawn", e);
        }
    }

    @Override
    public void delete(String subfolder, String name) throws IOException {
        Uri file = file(subfolder, name);
        try {
            if (file != null && !DocumentsContract.deleteDocument(resolver, file)) {
                throw new IOException("The chosen folder refused to delete " + name);
            }
        } catch (FileNotFoundException | RuntimeException e) {
            throw new IOException("Could not delete " + name + ": " + e.getMessage(), e);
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
