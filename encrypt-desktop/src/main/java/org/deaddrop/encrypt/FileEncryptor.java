package org.deaddrop.encrypt;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import org.deaddrop.core.Encryptor;
import org.deaddrop.core.Signer;

final class FileEncryptor {
    private FileEncryptor() {
    }

    /**
     * Never overwrites, and leaves nothing behind when it fails.
     *
     * @param signer or null
     */
    static void encrypt(Path file, Path out, Encryptor.Recipient recipient, Signer signer) throws IOException {
        if (!Files.isRegularFile(file)) {
            throw new IOException("There is no file " + file);
        }
        try (InputStream in = new BufferedInputStream(Files.newInputStream(file))) {
            OutputStream created;
            try {
                created = Files.newOutputStream(out, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            } catch (FileAlreadyExistsException e) {
                throw new IOException(out + " already exists", e);
            }
            boolean complete = false;
            try {
                try (OutputStream target = new BufferedOutputStream(created)) {
                    Encryptor.encrypt(in, file.getFileName().toString(), recipient, signer, target);
                }
                complete = true;
            } finally {
                if (!complete) {
                    Files.deleteIfExists(out);
                }
            }
        }
    }
}
