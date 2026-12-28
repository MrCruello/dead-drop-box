package org.deaddrop.core;

import java.io.File;
import java.io.IOException;
import java.util.List;

/** The folder the user selected for decrypted files. */
public interface OutputFolder {
    /**
     * Stores a complete, verified file. Must never overwrite an existing one.
     *
     * @param sender name of a subfolder for this sender, safe to use as such, or null for none
     * @return the name actually used
     */
    String save(File verified, String sender, String safeName) throws IOException;

    /** Names of the files in a subfolder. Empty when there is no such subfolder. */
    List<String> list(String subfolder) throws IOException;

    /** Reads a listed file. Throws when it is larger than the limit. */
    byte[] read(String subfolder, String name, int limit) throws IOException;

    /** Deletes a listed file. It is fine when it is already gone. */
    void delete(String subfolder, String name) throws IOException;
}
