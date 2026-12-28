package org.deaddrop.desktop;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.deaddrop.core.OutputFolder;
import org.deaddrop.core.SafeName;

/** Saves into an ordinary folder. A file appears under its final name only once it is complete. */
final class DiskFolder implements OutputFolder {
    private final Path folder;

    DiskFolder(Path folder) throws IOException {
        this.folder = Files.createDirectories(folder);
        if (!Files.isWritable(folder)) {
            throw new IOException("Cannot write to " + folder);
        }
    }

    @Override
    public List<String> list(String subfolder) throws IOException {
        Path folder = this.folder.resolve(subfolder);
        if (!Files.isDirectory(folder)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(folder)) {
            // Hidden files are ours, still being written.
            return files.filter(Files::isRegularFile).map(file -> file.getFileName().toString())
                .filter(name -> !name.startsWith(".")).collect(Collectors.toList());
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
    }

    @Override
    public byte[] read(String subfolder, String name, int limit) throws IOException {
        try (InputStream in = Files.newInputStream(folder.resolve(subfolder).resolve(name))) {
            byte[] content = in.readNBytes(limit + 1);
            if (content.length > limit) {
                throw new IOException("This file is too large");
            }
            return content;
        }
    }

    @Override
    public void delete(String subfolder, String name) throws IOException {
        Files.deleteIfExists(folder.resolve(subfolder).resolve(name));
    }

    @Override
    public String save(File verified, String sender, String safeName) throws IOException {
        Path folder = this.folder;
        if (sender != null) {
            folder = folder.resolve(sender);
            try {
                Files.createDirectories(folder);
            } catch (FileAlreadyExistsException e) {
                throw new IOException("There is a file in the place of the folder " + folder, e);
            }
        }
        Path partial = Files.createTempFile(folder, ".incoming-", ".part");
        try {
            Files.copy(verified.toPath(), partial, StandardCopyOption.REPLACE_EXISTING);
            for (int n = 1; n < 10_000; n++) {
                Path target = folder.resolve(n == 1 ? safeName : SafeName.numbered(safeName, n));
                try {
                    // Creating the empty file claims the name, so replacing it can only replace our own.
                    Files.createFile(target);
                } catch (FileAlreadyExistsException e) {
                    continue;
                }
                try {
                    Files.move(partial, target, StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException e) {
                    Files.deleteIfExists(target);
                    throw e;
                }
                return target.getFileName().toString();
            }
            throw new IOException("Too many files named " + safeName);
        } finally {
            Files.deleteIfExists(partial);
        }
    }
}
