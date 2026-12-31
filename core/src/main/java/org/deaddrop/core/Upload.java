package org.deaddrop.core;

import io.netty.buffer.ByteBuf;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.codec.http.multipart.DefaultHttpDataFactory;
import io.netty.handler.codec.http.multipart.FileUpload;
import io.netty.handler.codec.http.multipart.HttpPostMultipartRequestDecoder;
import io.netty.handler.codec.http.multipart.HttpPostRequestDecoder;
import io.netty.handler.codec.http.multipart.InterfaceHttpData;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;

/** Collects one upload on disk and refuses it as soon as its first bytes show it is not for us. */
abstract class Upload implements AutoCloseable {
    static final class TooLargeException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    /** Takes the complete upload. */
    interface Receiver {
        void receive(File file, String name) throws RejectedException, IOException;
    }

    final DropBox box;
    final Receiver receiver;
    private final MessageInspector inspector;
    private final long limit;
    private boolean accepted;
    private long total;
    private long nextSpaceCheck;

    /** @param inspector looks at the first bytes, or null when only the whole upload can be judged */
    private Upload(DropBox box, MessageInspector inspector, long limit, Receiver receiver) {
        this.box = box;
        this.receiver = receiver;
        this.inspector = inspector;
        this.accepted = inspector == null;
        this.limit = limit;
    }

    static boolean isForm(HttpRequest request) {
        return HttpPostRequestDecoder.isMultipart(request)
            && request.headers().get(HttpHeaderNames.CONTENT_TYPE).toLowerCase(java.util.Locale.ROOT)
                .startsWith("multipart/form-data");
    }

    static Upload raw(String name, DropBox box, MessageInspector inspector, long limit, Receiver receiver)
        throws IOException {
        return new Raw(name, box, inspector, limit, receiver);
    }

    static Upload form(HttpRequest request, DropBox box, MessageInspector inspector, long limit, Receiver receiver) {
        return new Form(request, box, inspector, limit, receiver);
    }

    abstract void add(HttpContent content) throws RejectedException, IOException;

    abstract void finish() throws RejectedException, IOException;

    /** Deletes everything still on disk. */
    @Override
    public abstract void close();

    void count(long bytes, long allowance) throws IOException {
        total += bytes;
        if (total > limit + allowance) {
            throw new TooLargeException();
        }
        if (total >= nextSpaceCheck) {
            if (!box.hasSpaceFor(0)) {
                throw new IOException("Not enough free space");
            }
            nextSpaceCheck = total + 16L * 1024 * 1024;
        }
    }

    void inspect(byte[] prefix, boolean complete) throws RejectedException {
        if (accepted) {
            return;
        }
        MessageInspector.Verdict verdict = inspector.inspect(prefix, complete);
        if (verdict == MessageInspector.Verdict.REJECT) {
            box.explainRefusal(prefix, complete);
            throw new RejectedException("not an OpenPGP message for one of our keys");
        }
        accepted = verdict == MessageInspector.Verdict.ACCEPT;
    }

    boolean isAccepted() {
        return accepted;
    }

    /** HTTP PUT: the body is the file. */
    private static final class Raw extends Upload {
        private final String name;
        private final File file;
        private final OutputStream out;
        private final java.io.ByteArrayOutputStream prefix = new java.io.ByteArrayOutputStream();

        Raw(String name, DropBox box, MessageInspector inspector, long limit, Receiver receiver) throws IOException {
            super(box, inspector, limit, receiver);
            this.name = name;
            this.file = File.createTempFile("upload", ".tmp", box.tempDir());
            this.out = new BufferedOutputStream(new FileOutputStream(file));
        }

        @Override
        void add(HttpContent content) throws RejectedException, IOException {
            ByteBuf data = content.content();
            count(data.readableBytes(), 0);
            if (!isAccepted()) {
                int wanted = Math.min(data.readableBytes(), MessageInspector.PREFIX_LIMIT - prefix.size());
                data.getBytes(data.readerIndex(), prefix, wanted);
                inspect(prefix.toByteArray(), content instanceof LastHttpContent);
            }
            data.readBytes(out, data.readableBytes());
        }

        @Override
        void finish() throws RejectedException, IOException {
            out.close();
            receiver.receive(file, name);
        }

        @Override
        public void close() {
            try {
                out.close();
            } catch (IOException e) {
                // The file is deleted next, so unwritten data does not matter.
            }
            delete(box, file);
        }
    }

    /** A browser form with exactly one file. */
    private static final class Form extends Upload {
        /** Room for boundaries, part headers and small extra fields. */
        private static final int OVERHEAD = 64 * 1024;

        private final HttpPostMultipartRequestDecoder decoder;
        private final DefaultHttpDataFactory factory;
        private final HttpRequest request;
        private FileUpload file;

        Form(HttpRequest request, DropBox box, MessageInspector inspector, long limit, Receiver receiver) {
            super(box, inspector, limit, receiver);
            this.request = request;
            factory = new DefaultHttpDataFactory(true);
            factory.setBaseDir(box.tempDir().getPath());
            factory.setDeleteOnExit(false);
            factory.setMaxLimit(limit);
            decoder = new HttpPostMultipartRequestDecoder(factory, request);
        }

        @Override
        void add(HttpContent content) throws RejectedException, IOException {
            count(content.content().readableBytes(), OVERHEAD);
            try {
                decoder.offer(content);
                while (decoder.hasNext()) {
                    InterfaceHttpData part = decoder.next();
                    if (part instanceof FileUpload) {
                        if (file != null) {
                            throw new RejectedException("more than one file in the form");
                        }
                        file = (FileUpload) part;
                        inspect(Files2.readPrefix(file.getFile(), MessageInspector.PREFIX_LIMIT), true);
                    }
                }
            } catch (HttpPostRequestDecoder.EndOfDataDecoderException e) {
                // Netty's way of saying that all parts were read.
            } catch (HttpPostRequestDecoder.ErrorDataDecoderException e) {
                throw new RejectedException("malformed form: " + e.getMessage(), e);
            }
            InterfaceHttpData partial = decoder.currentPartialHttpData();
            if (!isAccepted() && partial instanceof FileUpload
                && ((FileUpload) partial).length() >= MessageInspector.PREFIX_LIMIT) {
                inspect(Files2.readPrefix(((FileUpload) partial).getFile(), MessageInspector.PREFIX_LIMIT), false);
            }
        }

        @Override
        void finish() throws RejectedException, IOException {
            if (file == null) {
                throw new RejectedException("no file in the form");
            }
            receiver.receive(file.getFile(), file.getFilename());
        }

        @Override
        public void close() {
            decoder.destroy();
            factory.cleanRequestHttpData(request);
        }
    }

    private static void delete(DropBox box, File file) {
        try {
            Files.deleteIfExists(file.toPath());
        } catch (IOException e) {
            box.log("Could not erase a temporary file: " + e.getMessage());
        }
    }
}
