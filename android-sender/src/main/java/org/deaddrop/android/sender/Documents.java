package org.deaddrop.android.sender;

import android.content.ContentResolver;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;
import java.io.FileNotFoundException;

/** Helpers for files picked with the system's file chooser. */
public final class Documents {
    private Documents() {
    }

    public static void delete(ContentResolver resolver, Uri document) {
        try {
            DocumentsContract.deleteDocument(resolver, document);
        } catch (FileNotFoundException | RuntimeException e) {
            android.util.Log.w("DeadDrop", "Could not delete an incomplete file", e);
        }
    }

    public static String name(ContentResolver resolver, Uri document, String fallback) {
        try (Cursor c = resolver.query(document,
            new String[] {DocumentsContract.Document.COLUMN_DISPLAY_NAME}, null, null, null)) {
            return c != null && c.moveToFirst() && c.getString(0) != null ? c.getString(0) : fallback;
        } catch (RuntimeException e) {
            return fallback;
        }
    }
}
