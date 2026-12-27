package org.deaddrop.core;

import java.io.File;
import java.io.IOException;

/** The folder the user selected for decrypted files. */
public interface OutputFolder {
    /**
     * Stores a complete, verified file. Must never overwrite an existing one.
     *
     * @return the name actually used
     */
    String save(File verified, String safeName) throws IOException;
}
