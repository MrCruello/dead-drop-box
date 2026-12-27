package org.deaddrop.core;

import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpObject;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.codec.http.QueryStringDecoder;
import io.netty.handler.timeout.IdleStateEvent;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/** Handles one connection. Netty calls it from one thread at a time. */
final class DropHandler extends SimpleChannelInboundHandler<HttpObject> {
    private enum State { WAITING, RECEIVING, DISCARDING }

    private static final String REJECTED = "The file is not encrypted to one of this drop box's keys, or is damaged."
        + " It was erased.";
    /** After an early refusal, keep reading briefly so the sender sees the answer instead of a broken connection. */
    private static final long DISCARD_SECONDS = 5;

    private final DropServer server;
    private final Settings settings;
    private State state = State.WAITING;
    private Upload upload;
    private boolean holdsUploadSlot;
    private boolean wantsHtml;
    private boolean headOnly;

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

        String path = path(request.uri());
        if (path == null) {
            // "/drop" without the final slash.
            redirectHome(ctx, request);
            return;
        }
        if (path.equals("/upload") || path.startsWith("/upload/")) {
            beginUpload(ctx, request, path);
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
        String key = keyText(path);
        if (key == null) {
            refuse(ctx, HttpResponseStatus.NOT_FOUND, "Not found", "There is nothing here.");
        } else {
            reply(ctx, request, HttpResponseStatus.OK, "application/pgp-keys", key);
        }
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

    private void beginUpload(ChannelHandlerContext ctx, HttpRequest request, String path) throws IOException {
        boolean put = request.method().equals(HttpMethod.PUT);
        boolean form = request.method().equals(HttpMethod.POST) && Upload.isForm(request);
        if (!put && !form) {
            refuse(ctx, HttpResponseStatus.METHOD_NOT_ALLOWED, "Not allowed",
                "Upload with the form on the home page or with HTTP PUT.");
            return;
        }
        String name;
        try {
            name = path.length() > 8 ? QueryStringDecoder.decodeComponent(path.substring(8)) : "";
        } catch (IllegalArgumentException e) {
            refuse(ctx, HttpResponseStatus.BAD_REQUEST, "Bad request", "The file name is not encoded correctly.");
            return;
        }
        long limit = settings.maxUploadMb * 1024L * 1024;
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
        MessageInspector inspector = new MessageInspector(server.box.keys());
        upload = form ? Upload.form(request, server.box, inspector, limit)
            : Upload.raw(name, server.box, inspector, limit);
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
                answerUpload(ctx, HttpResponseStatus.OK, "Received", "The file was accepted and decrypted.");
            }
        } catch (Upload.TooLargeException e) {
            answerUpload(ctx, HttpResponseStatus.REQUEST_ENTITY_TOO_LARGE, "Too large", tooLarge());
        } catch (RejectedException e) {
            server.box.log("Rejected and erased an upload: " + e.getMessage());
            answerUpload(ctx, HttpResponseStatus.UNPROCESSABLE_ENTITY, "Rejected", REJECTED);
        } catch (IOException | RuntimeException e) {
            server.box.log("Could not store an upload: " + e.getMessage());
            answerUpload(ctx, HttpResponseStatus.INTERNAL_SERVER_ERROR, "Not stored",
                "The drop box could not store the file. It was erased. Try again later.");
        }
    }

    private String tooLarge() {
        return "At most " + settings.maxUploadMb + " MB are accepted. Nothing was kept.";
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

    private void closeAfter(ChannelHandlerContext ctx, FullHttpResponse response) {
        state = State.DISCARDING;
        response.headers().set(HttpHeaderNames.CONNECTION, "close");
        ctx.writeAndFlush(response).addListener((ChannelFutureListener) sent -> {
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
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, type)
            .set(HttpHeaderNames.CONTENT_LENGTH, bytes.length)
            .set(HttpHeaderNames.CACHE_CONTROL, "no-store")
            .set("X-Content-Type-Options", "nosniff")
            .set("Referrer-Policy", "no-referrer")
            .set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self';"
                + " base-uri 'none'; frame-ancestors 'none'");
        return response;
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
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        // Mostly connections reset by the other side.
        endUpload();
        ctx.close();
    }
}
