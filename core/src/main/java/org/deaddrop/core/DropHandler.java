package org.deaddrop.core;

import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.DefaultHttpContent;
import io.netty.handler.codec.http.DefaultHttpResponse;
import io.netty.handler.codec.http.DefaultLastHttpContent;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpObject;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponse;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.codec.http.QueryStringDecoder;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/** Handles one connection. Netty calls it from one thread at a time. */
final class DropHandler extends SimpleChannelInboundHandler<HttpObject> {
    private enum State { WAITING, RECEIVING, SENDING, DISCARDING }

    private static final String REJECTED = "The file is not encrypted to one of this drop box's keys, or is damaged."
        + " It was erased.";
    private static final String REJECTED_SIGNED = "The file is not encrypted to one of this drop box's keys, is"
        + " damaged, or is not signed by an approved sender. It was erased.";
    /** After an early refusal, keep reading briefly so the sender sees the answer instead of a broken connection. */
    private static final long DISCARD_SECONDS = 5;
    private static final int CHUNK_BYTES = 64 * 1024;

    private final DropServer server;
    private final Settings settings;
    private State state = State.WAITING;
    private Upload upload;
    private int limitMb;
    /** Fingerprint of the public key that this upload turned out to be, or null. */
    private String receivedKey;
    private boolean holdsUploadSlot;
    /** The app being sent, or null. Its download slot is held as long as this is set. */
    private InputStream download;
    private long unsent;
    private boolean wantsHtml;
    private boolean headOnly;
    /** Whether this request is an upload, whose answer a saved copy of the encryption page may read. */
    private boolean isUpload;

    DropHandler(DropServer server) {
        this.server = server;
        this.settings = server.box.settings();
    }

    @Override
    public void channelActive(ChannelHandlerContext ctx) {
        ctx.read();
    }

    @Override
    public void channelReadComplete(ChannelHandlerContext ctx) {
        ctx.read();
    }

    @Override
    protected void channelRead0(ChannelHandlerContext ctx, HttpObject message) throws IOException {
        if (message.decoderResult().isFailure()) {
            if (state != State.DISCARDING) {
                refuse(ctx, HttpResponseStatus.BAD_REQUEST, "Bad request", "The request could not be understood.");
            }
            return;
        }
        if (message instanceof HttpRequest && state == State.WAITING) {
            onRequest(ctx, (HttpRequest) message);
        }
        if (message instanceof HttpContent && state == State.RECEIVING) {
            onContent(ctx, (HttpContent) message);
        }
    }

    private void onRequest(ChannelHandlerContext ctx, HttpRequest request) throws IOException {
        HttpHeaders headers = request.headers();
        String accept = headers.get(HttpHeaderNames.ACCEPT, "");
        wantsHtml = accept.contains("text/html");
        headOnly = request.method().equals(HttpMethod.HEAD);

        String path = path(request.uri());
        isUpload = path != null && (isIn(path, "/upload") || isIn(path, "/key"));
        if (isUpload && request.method().equals(HttpMethod.OPTIONS)) {
            // Browsers ask without the login whether a page may send. This says nothing about the drop box.
            FullHttpResponse response = response(HttpResponseStatus.OK, "text/plain; charset=utf-8", "");
            response.headers().set(HttpHeaderNames.ACCESS_CONTROL_ALLOW_METHODS, "HEAD, PUT")
                .set(HttpHeaderNames.ACCESS_CONTROL_ALLOW_HEADERS, "authorization, content-type")
                .set(HttpHeaderNames.ACCESS_CONTROL_MAX_AGE, "600");
            send(ctx, request, response);
            return;
        }
        LoginGuard.Outcome login = server.login.check(clientAddress(ctx, headers),
            headers.get(HttpHeaderNames.AUTHORIZATION), System.nanoTime() / 1_000_000);
        if (login == LoginGuard.Outcome.TOO_MANY) {
            refuse(ctx, HttpResponseStatus.TOO_MANY_REQUESTS, "Too many attempts", "Wait a minute and try again.");
            return;
        }
        if (login == LoginGuard.Outcome.DENIED) {
            refuse(ctx, HttpResponseStatus.UNAUTHORIZED, "Login required", "A username and password are required.");
            return;
        }

        if (path == null) {
            // "/drop" without the final slash.
            redirectHome(ctx, request);
            return;
        }
        if (isIn(path, "/upload")) {
            beginUpload(ctx, request, path, false);
            return;
        }
        if (isIn(path, "/key")) {
            if (settings.acceptKeys) {
                beginUpload(ctx, request, path, true);
            } else {
                refuse(ctx, HttpResponseStatus.NOT_FOUND, "Not found", "There is nothing here.");
            }
            return;
        }
        if (!request.method().equals(HttpMethod.GET) && !headOnly) {
            refuse(ctx, HttpResponseStatus.METHOD_NOT_ALLOWED, "Not allowed", "Only GET is allowed here.");
            return;
        }
        if (path.equals("/")) {
            reply(ctx, request, HttpResponseStatus.OK, "text/html; charset=utf-8", server.homePage);
            return;
        }
        for (SenderApps.App app : server.apps) {
            if (path.equals("/apps/" + app.name)) {
                beginDownload(ctx, app);
                return;
            }
        }
        String key = keyText(path);
        if (key == null) {
            refuse(ctx, HttpResponseStatus.NOT_FOUND, "Not found", "There is nothing here.");
        } else {
            reply(ctx, request, HttpResponseStatus.OK, "application/pgp-keys", key);
        }
    }

    private static boolean isIn(String path, String folder) {
        return path.equals(folder) || path.startsWith(folder + "/");
    }

    private String keyText(String path) {
        StringBuilder text = new StringBuilder();
        for (DropKey key : server.box.keys()) {
            if (path.equals("/keys/all.asc") || path.equals("/keys/" + key.kind.id + ".asc")) {
                text.append(key.armoredPublicKey);
            }
        }
        return text.length() == 0 ? null : text.toString();
    }

    private void beginDownload(ChannelHandlerContext ctx, SenderApps.App app) throws IOException {
        HttpResponse response = headOnly
            ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, Unpooled.EMPTY_BUFFER)
            : new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        setHeaders(response, app.type(), app.size);
        response.headers().set(HttpHeaderNames.CONTENT_DISPOSITION, "attachment; filename=\"" + app.name + "\"");
        if (headOnly) {
            closeAfter(ctx, response);
            return;
        }
        if (!server.downloads.tryAcquire()) {
            refuse(ctx, HttpResponseStatus.SERVICE_UNAVAILABLE, "Busy", "Too many downloads. Try again in a minute.");
            return;
        }
        try {
            download = app.open();
        } finally {
            if (download == null) {
                server.downloads.release();
            }
        }
        unsent = app.size;
        state = State.SENDING;
        // The visitor sends nothing now. What counts is whether data still flows out, however slowly.
        ctx.pipeline().replace(IdleStateHandler.class, null,
            new IdleStateHandler(true, 0, DropServer.idleSeconds, 0, TimeUnit.SECONDS));
        response.headers().set(HttpHeaderNames.CONNECTION, "close");
        ctx.write(response);
        sendChunk(ctx);
    }

    /** Sends one piece, and the next only when the network has taken it. No thread waits in between. */
    private void sendChunk(ChannelHandlerContext ctx) {
        if (download == null) {
            return;
        }
        HttpContent content;
        try {
            byte[] chunk = Files2.readUpTo(download, (int) Math.min(CHUNK_BYTES, unsent));
            if (chunk.length == 0) {
                throw new EOFException();
            }
            unsent -= chunk.length;
            content = unsent == 0 ? new DefaultLastHttpContent(Unpooled.wrappedBuffer(chunk))
                : new DefaultHttpContent(Unpooled.wrappedBuffer(chunk));
        } catch (IOException e) {
            server.box.log("Could not send an app: " + e.getMessage());
            endDownload();
            ctx.close();
            return;
        }
        if (unsent == 0) {
            endDownload();
            closeAfter(ctx, content);
            return;
        }
        ctx.writeAndFlush(content).addListener(sent -> {
            if (sent.isSuccess()) {
                sendChunk(ctx);
            } else {
                endDownload();
                ctx.close();
            }
        });
    }

    private void endDownload() {
        if (download != null) {
            try {
                download.close();
            } catch (IOException e) {
                // Nothing is lost: this only reads.
            }
            download = null;
            server.downloads.release();
        }
    }

    /** Removes the query and the prefix. Gateways differ in whether they strip the prefix, so both forms work. */
    private String path(String uri) {
        int end = uri.indexOf('?');
        String path = end < 0 ? uri : uri.substring(0, end);
        String prefix = settings.pathPrefix;
        if (!prefix.isEmpty()) {
            if (path.equals(prefix)) {
                return null;
            }
            if (path.startsWith(prefix + "/")) {
                return path.substring(prefix.length());
            }
        }
        return path;
    }

    private void beginUpload(ChannelHandlerContext ctx, HttpRequest request, String path, boolean key) throws IOException {
        boolean put = request.method().equals(HttpMethod.PUT);
        boolean form = request.method().equals(HttpMethod.POST) && Upload.isForm(request);
        if (!put && !form) {
            refuse(ctx, HttpResponseStatus.METHOD_NOT_ALLOWED, "Not allowed",
                "Upload with the form on the home page or with HTTP PUT.");
            return;
        }
        String name;
        try {
            int slash = path.indexOf('/', 1);
            name = slash < 0 ? "" : QueryStringDecoder.decodeComponent(path.substring(slash + 1));
        } catch (IllegalArgumentException e) {
            refuse(ctx, HttpResponseStatus.BAD_REQUEST, "Bad request", "The file name is not encoded correctly.");
            return;
        }
        limitMb = key ? ApprovedSenders.MAX_KEY_BYTES >> 20 : settings.maxUploadMb;
        long limit = limitMb * 1024L * 1024;
        long announced = HttpUtil.getContentLength(request, 0L);
        // The form itself adds a little around the file.
        if (announced > limit + (form ? 64 * 1024 : 0)) {
            refuse(ctx, HttpResponseStatus.REQUEST_ENTITY_TOO_LARGE, "Too large", tooLarge());
            return;
        }
        // The upload and its decrypted copy exist side by side for a moment.
        if (!server.box.hasSpaceFor(2 * announced)) {
            refuse(ctx, HttpResponseStatus.INSUFFICIENT_STORAGE, "No space", "The drop box is full.");
            return;
        }
        if (!server.uploads.tryAcquire()) {
            refuse(ctx, HttpResponseStatus.SERVICE_UNAVAILABLE, "Busy", "Too many uploads. Try again in a minute.");
            return;
        }
        holdsUploadSlot = true;
        receivedKey = null;
        MessageInspector inspector = key ? null : new MessageInspector(server.box.keys());
        Upload.Receiver receiver = key
            ? (file, given) -> receivedKey = server.box.receiveKey(file, given) : server.box::receive;
        upload = form ? Upload.form(request, server.box, inspector, limit, receiver)
            : Upload.raw(name, server.box, inspector, limit, receiver);
        state = State.RECEIVING;
        if (HttpUtil.is100ContinueExpected(request)) {
            ctx.writeAndFlush(new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.CONTINUE,
                Unpooled.EMPTY_BUFFER));
        }
    }

    private void onContent(ChannelHandlerContext ctx, HttpContent content) {
        try {
            upload.add(content);
            if (content instanceof LastHttpContent) {
                upload.finish();
                answerUpload(ctx, HttpResponseStatus.OK, "Received", receivedKey == null
                    ? "The file was accepted and decrypted."
                    : "Your public key was received and is waiting for approval. Its fingerprint, for comparing with"
                        + " the owner through another channel: " + receivedKey);
            }
        } catch (PublicKeyException e) {
            server.box.log("Rejected and erased a submitted public key: " + e.getMessage());
            answerUpload(ctx, HttpResponseStatus.UNPROCESSABLE_ENTITY, "Rejected", explain(e.reason));
        } catch (PendingKeys.FullException e) {
            server.box.log("Did not take a public key: " + e.getMessage());
            answerUpload(ctx, HttpResponseStatus.SERVICE_UNAVAILABLE, "Not taken",
                "Too many public keys are waiting for approval. Try again later.");
        } catch (Upload.TooLargeException e) {
            answerUpload(ctx, HttpResponseStatus.REQUEST_ENTITY_TOO_LARGE, "Too large", tooLarge());
        } catch (UnusedKeyException e) {
            server.box.log("Rejected and erased an upload: " + e.getMessage());
            answerUpload(ctx, HttpResponseStatus.UNPROCESSABLE_ENTITY, "Rejected", e.answer);
        } catch (RejectedException e) {
            server.box.log("Rejected and erased an upload: " + e.getMessage());
            answerUpload(ctx, HttpResponseStatus.UNPROCESSABLE_ENTITY, "Rejected",
                server.box.settings().requireSignature ? REJECTED_SIGNED : REJECTED);
        } catch (IOException | RuntimeException e) {
            server.box.log("Could not store an upload: " + e.getMessage());
            answerUpload(ctx, HttpResponseStatus.INTERNAL_SERVER_ERROR, "Not stored",
                "The drop box could not store the file. It was erased. Try again later.");
        }
    }

    private static String explain(PublicKeyException.Reason reason) {
        switch (reason) {
            case PRIVATE:
                return "This is a PRIVATE key. It was erased here, but it has travelled over the network: create a new"
                    + " key, and submit only its public key.";
            case SEVERAL:
                return "Submit one public key at a time, with nothing else in the file. It was erased.";
            case OUTDATED:
                return "This public key is of an old kind that is no longer approved, such as Ed25519, P-256, or RSA with"
                    + " fewer than 3072 bits. It was erased. Create a new signing key, for example with Dead Drop Encrypt.";
            case UNUSABLE:
                return "This public key cannot be used for signing files: it is expired, revoked, too weak or damaged,"
                    + " or not made for signing. It was erased.";
            default:
                return "This is not a readable OpenPGP public key. It was erased.";
        }
    }

    private String tooLarge() {
        return "At most " + limitMb + " MB are accepted. Nothing was kept.";
    }

    private void answerUpload(ChannelHandlerContext ctx, HttpResponseStatus status, String heading, String text) {
        endUpload();
        refuse(ctx, status, heading, text);
    }

    private void endUpload() {
        if (upload != null) {
            upload.close();
            upload = null;
        }
        if (holdsUploadSlot) {
            holdsUploadSlot = false;
            server.uploads.release();
        }
    }

    private void redirectHome(ChannelHandlerContext ctx, HttpRequest request) {
        FullHttpResponse response = response(HttpResponseStatus.PERMANENT_REDIRECT, "text/plain; charset=utf-8", "");
        response.headers().set(HttpHeaderNames.LOCATION, settings.pathPrefix + "/");
        send(ctx, request, response);
    }

    private void reply(ChannelHandlerContext ctx, HttpRequest request, HttpResponseStatus status, String type,
                       String body) {
        send(ctx, request, response(status, type, body));
    }

    private void send(ChannelHandlerContext ctx, HttpRequest request, FullHttpResponse response) {
        // A body on a request that needs none is not worth reading.
        boolean hasBody = HttpUtil.isTransferEncodingChunked(request) || HttpUtil.getContentLength(request, 0L) > 0;
        boolean keepAlive = HttpUtil.isKeepAlive(request) && !hasBody;
        if (!keepAlive) {
            closeAfter(ctx, response);
            return;
        }
        if (request.protocolVersion().equals(HttpVersion.HTTP_1_0)) {
            response.headers().set(HttpHeaderNames.CONNECTION, "keep-alive");
        }
        ctx.writeAndFlush(response);
    }

    /** Sends a final answer and closes the connection once the sender has had a chance to read it. */
    private void refuse(ChannelHandlerContext ctx, HttpResponseStatus status, String heading, String text) {
        FullHttpResponse response = wantsHtml
            ? response(status, "text/html; charset=utf-8", WebPage.message(settings, heading, text))
            : response(status, "text/plain; charset=utf-8", heading + ": " + text + "\n");
        if (status.equals(HttpResponseStatus.UNAUTHORIZED)) {
            response.headers().set(HttpHeaderNames.WWW_AUTHENTICATE, "Basic realm=\"Dead drop\", charset=\"UTF-8\"");
        }
        if (status.equals(HttpResponseStatus.TOO_MANY_REQUESTS)
            || status.equals(HttpResponseStatus.SERVICE_UNAVAILABLE)) {
            response.headers().set(HttpHeaderNames.RETRY_AFTER, "60");
        }
        closeAfter(ctx, response);
    }

    private void closeAfter(ChannelHandlerContext ctx, HttpObject last) {
        state = State.DISCARDING;
        if (last instanceof HttpResponse) {
            ((HttpResponse) last).headers().set(HttpHeaderNames.CONNECTION, "close");
        }
        ctx.writeAndFlush(last).addListener((ChannelFutureListener) sent -> {
            if (!sent.isSuccess()) {
                sent.channel().close();
                return;
            }
            // Half-close first; the sender closes its side after reading the answer.
            ((io.netty.channel.socket.SocketChannel) sent.channel()).shutdownOutput();
            sent.channel().eventLoop().schedule(() -> sent.channel().close(), DISCARD_SECONDS, TimeUnit.SECONDS);
        });
    }

    private FullHttpResponse response(HttpResponseStatus status, String type, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, status,
            headOnly ? Unpooled.EMPTY_BUFFER : Unpooled.wrappedBuffer(bytes));
        setHeaders(response, type, bytes.length);
        if (isUpload) {
            // Any page may send and read the answer, but browsers never add a stored login to such requests.
            response.headers().set(HttpHeaderNames.ACCESS_CONTROL_ALLOW_ORIGIN, "*");
        }
        return response;
    }

    private static void setHeaders(HttpResponse response, String type, long length) {
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, type)
            .set(HttpHeaderNames.CONTENT_LENGTH, length)
            .set(HttpHeaderNames.CACHE_CONTROL, "no-store")
            .set("X-Content-Type-Options", "nosniff")
            .set("Referrer-Policy", "no-referrer")
            .set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self';"
                + " base-uri 'none'; frame-ancestors 'none'");
    }

    /** The peer, or the nearest untrusted hop in X-Forwarded-For when the peer is a trusted gateway. */
    private String clientAddress(ChannelHandlerContext ctx, HttpHeaders headers) {
        InetAddress client = ((InetSocketAddress) ctx.channel().remoteAddress()).getAddress();
        String[] hops = String.join(",", headers.getAll("X-Forwarded-For")).split(",");
        for (int i = hops.length - 1; i >= 0 && isTrusted(client); i--) {
            InetAddress hop = IpRange.numeric(hops[i].trim());
            if (hop == null) {
                break;
            }
            client = hop;
        }
        return client.getHostAddress();
    }

    private boolean isTrusted(InetAddress address) {
        for (IpRange range : server.proxies) {
            if (range.contains(address)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public void userEventTriggered(ChannelHandlerContext ctx, Object event) {
        if (event instanceof IdleStateEvent) {
            ctx.close();
        }
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) {
        endUpload();
        endDownload();
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        // Mostly connections reset by the other side.
        endUpload();
        endDownload();
        ctx.close();
    }
}
