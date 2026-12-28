package org.deaddrop.core;

import java.io.File;
import java.io.IOException;

/** The folder the user selected for decrypted files. */
public interface OutputFolder {
    /**
     * Stores a complete, verified file. Must never overwrite an existing one.
     *
     * @param sender name of a subfolder for this sender, safe to use as such, or null for none
     * @return the name actually used
     */
    String save(File verified, String sender, String safeName) throws IOException;
}
