package org.deaddrop.send;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.deaddrop.core.Courier;
import org.deaddrop.core.DropAddress;
import org.deaddrop.core.SigningKey;

/**
 * Speaks just enough HTTP itself. Java's own client may look up .onion names in the ordinary DNS, and can lose the
 * answer when a server refuses a file before all of it has arrived.
 */
public final class Delivery implements Courier {
    private static final int CONNECT_MS = 20_000;
    private static final int TOR_CONNECT_MS = 120_000;
    /** The drop box decrypts the whole file before it answers. */
    private static final int ANSWER_MS = 600_000;
    private static final int PROBE_MS = 60_000;
    private static final int CONTINUE_MS = 3_000;
    private static final int MAX_HEAD = 64 * 1024;
    private static final int MAX_BODY = 16 * 1024;
    private static final int MAX_SHOWN = 400;
    /** Tor and Orbot, then Tor Browser. */
    static int[] torPorts = {9050, 9150};

    private static final class Reply {
        int status;
        String location = "";
        String text = "";
    }

    /** A failure whose message is written for the user. */
    private static final class Problem extends IOException {
        private static final long serialVersionUID = 1L;

        Problem(String message) {
            super(message);
        }
    }

    private volatile boolean stopped;
    private volatile Socket socket;
    /** Whether the server may have received everything. */
    private boolean allSent;

    @Override
    public void stop() {
        stopped = true;
        close(socket);
    }

    @Override
    public Answer sendFile(String address, Source file, long size, Login login, Progress progress) {
        // The real name travels inside the encryption only.
        return deliver(address, "/upload/", "message.pgp", file, size, login, progress, null);
    }

    @Override
    public Answer sendPublicKey(String address, SigningKey key, Login login) {
        byte[] text;
        try {
            text = key.publicKey().getBytes(StandardCharsets.US_ASCII);
        } catch (IOException e) {
            return new Answer(Status.NOT_ACCEPTED, "Not sent: " + e.getMessage());
        }
        String name = (key.name.isEmpty() ? "key" : key.name) + " public key.asc";
        return deliver(address, "/key/", name, () -> new ByteArrayInputStream(text), text.length, login,
            (done, total) -> { }, key.fingerprint);
    }

    /** @param fingerprint of the public key being sent, or null for a file */
    private Answer deliver(String address, String folder, String name, Source source, long size, Login login,
                           Progress progress, String fingerprint) {
        stopped = false;
        allSent = false;
        boolean key = fingerprint != null;
        try {
            URI target = URI.create(address + folder);
            // Tells whether a login is needed, before a large file is on its way.
            Reply probe = exchange(target, "HEAD", target.getRawPath(), login, null, 0, null);
            if (probe.status != 405) {
                return probe.status == 200 ? notADropBox() : refused(probe, key, login);
            }
            Reply reply = exchange(target, "PUT", target.getRawPath() + encode(name), login, source, size, progress);
            if (reply.status != 200) {
                return refused(reply, key, login);
            }
            if (!reply.text.startsWith("Received:")) {
                return notADropBox();
            }
            if (key && !reply.text.replace(" ", "").contains(fingerprint.replace(" ", ""))) {
                return new Answer(Status.UNKNOWN, "The drop box confirmed a different key than yours. Someone may have"
                    + " replaced it on the way. Tell the owner your fingerprint:\n" + fingerprint);
            }
            return new Answer(Status.ACCEPTED, key
                ? "The drop box received your public key. The owner still has to approve it, and will compare this"
                    + " fingerprint with you:\n" + fingerprint
                : "The drop box accepted the file.");
        } catch (IOException | RuntimeException e) {
            String reason = stopped ? "You stopped it." : explain(e);
            return allSent
                ? new Answer(Status.UNKNOWN, "Everything was sent, but no answer came back. " + reason
                    + " Ask the owner whether it arrived, or send it again.")
                : new Answer(Status.NOT_ACCEPTED, "Not sent. " + reason);
        } finally {
            close(socket);
            socket = null;
        }
    }

    private static Answer notADropBox() {
        return new Answer(Status.UNKNOWN, "Not confirmed: the answer does not come from a drop box. A Wi-Fi login page"
            + " may be in between, or the address has changed.");
    }

    private static Answer refused(Reply reply, boolean key, Login login) {
        if (reply.status == 401) {
            return new Answer(Status.LOGIN_NEEDED, login == null ? "This drop box asks for a username and password."
                : "The username or password is wrong.");
        }
        String said = reply.text.isEmpty() ? "" : " It says: " + reply.text;
        String message;
        if (reply.status >= 300 && reply.status < 400) {
            message = "The server points to another address"
                + (reply.location.isEmpty() ? "" : ", " + reply.location) + ". Ask the owner for the current public key.";
        } else if (reply.status == 404) {
            message = key ? "This drop box does not take public keys. Give yours to the owner in another way."
                : "There is no drop box at this address.";
        } else if (reply.status == 413) {
            message = "The file is too large for this drop box." + said;
        } else if (reply.status == 429) {
            message = "Too many login attempts. Wait a minute and try again.";
        } else {
            message = "The server refused with code " + reply.status + "." + said;
        }
        return new Answer(Status.NOT_ACCEPTED, "Not accepted. " + message);
    }

    private static String explain(Exception e) {
        if (e instanceof Problem) {
            return e.getMessage();
        }
        if (e instanceof UnknownHostException) {
            return "The address cannot be found. Check your internet connection.";
        }
        if (e instanceof SSLException) {
            return "The secure connection failed, so the server cannot be trusted: " + e.getMessage() + ".";
        }
        if (e instanceof SocketTimeoutException) {
            return "The server did not answer in time.";
        }
        return "The connection failed: " + e.getMessage() + ".";
    }

    private static String encode(String name) {
        try {
            return URLEncoder.encode(name, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- One request on its own connection

    /** @param source or null for a request without content */
    private Reply exchange(URI target, String method, String path, Login login, Source source, long size,
                           Progress progress) throws IOException {
        close(socket);
        Socket connection = connect(target);
        InputStream in = new java.io.BufferedInputStream(connection.getInputStream());
        OutputStream out = connection.getOutputStream();
        StringBuilder head = new StringBuilder(method).append(' ').append(path).append(" HTTP/1.1\r\nHost: ")
            .append(target.getRawAuthority()).append("\r\nConnection: close\r\nAccept: text/plain\r\n");
        if (login != null) {
            head.append("Authorization: Basic ").append(
                Base64.getEncoder().encodeToString(login.text().getBytes(StandardCharsets.UTF_8))).append("\r\n");
        }
        if (source != null) {
            head.append("Content-Type: application/octet-stream\r\nContent-Length: ").append(size)
                .append("\r\nExpect: 100-continue\r\n");
        }
        out.write(head.append("\r\n").toString().getBytes(StandardCharsets.US_ASCII));
        out.flush();
        if (source == null) {
            connection.setSoTimeout(PROBE_MS);
            return read(in, true);
        }
        if (hasAnswer(connection, in)) {
            Reply early = read(in, false);
            if (early != null) {
                return early;
            }
        }
        IOException broken = null;
        try (InputStream content = source.open()) {
            Reply early = send(content, in, out, size, progress);
            if (early != null) {
                return early;
            }
            allSent = true;
        } catch (Problem e) {
            throw e;
        } catch (IOException e) {
            // The server may have refused and closed. Its answer is then still waiting here.
            broken = e;
        }
        connection.setSoTimeout(broken == null ? ANSWER_MS : CONTINUE_MS);
        try {
            Reply reply;
            do {
                reply = read(in, false);
            } while (reply == null);
            return reply;
        } catch (IOException e) {
            throw broken == null ? e : broken;
        }
    }

    /** Waits a moment for "100 Continue" or a refusal. Servers that know neither just get the content. */
    private static boolean hasAnswer(Socket connection, InputStream in) throws IOException {
        connection.setSoTimeout(CONTINUE_MS);
        in.mark(1);
        try {
            if (in.read() < 0) {
                throw new EOFException("the server closed it");
            }
            in.reset();
            return true;
        } catch (SocketTimeoutException e) {
            return false;
        }
    }

    /** @return the answer when the server refuses before it has everything, otherwise null */
    private Reply send(InputStream content, InputStream in, OutputStream out, long size, Progress progress)
        throws IOException {
        byte[] buffer = new byte[64 * 1024];
        long done = 0;
        for (int n = next(content, buffer); n >= 0; n = next(content, buffer)) {
            if (stopped || done + n > size) {
                throw new Problem(stopped ? "You stopped it." : "The file changed in the meantime.");
            }
            out.write(buffer, 0, n);
            done += n;
            progress.sent(done, size);
            if (done < size && in.available() > 0) {
                Reply early = read(in, false);
                if (early != null) {
                    return early;
                }
            }
        }
        if (done != size) {
            throw new Problem("The file changed in the meantime.");
        }
        out.flush();
        return null;
    }

    private static int next(InputStream content, byte[] buffer) throws IOException {
        try {
            return content.read(buffer);
        } catch (IOException e) {
            throw new Problem("The file cannot be read: " + e.getMessage());
        }
    }

    /** @return null for an interim answer such as "100 Continue" */
    private static Reply read(InputStream in, boolean headOnly) throws IOException {
        int[] left = {MAX_HEAD};
        String[] first = line(in, left).split(" ", 3);
        Reply reply = new Reply();
        if (first.length < 2 || !first[0].startsWith("HTTP/1.") || !first[1].matches("[1-5][0-9][0-9]")) {
            throw new Problem("The server does not speak HTTP.");
        }
        reply.status = Integer.parseInt(first[1]);
        boolean chunked = false;
        long length = Long.MAX_VALUE;
        for (String line = line(in, left); !line.isEmpty(); line = line(in, left)) {
            int colon = line.indexOf(':');
            String name = colon < 0 ? "" : line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            if (name.equals("transfer-encoding")) {
                chunked = value.toLowerCase(Locale.ROOT).contains("chunked");
            } else if (name.equals("content-length") && value.matches("[0-9]{1,18}")) {
                length = Long.parseLong(value);
            } else if (name.equals("location")) {
                reply.location = printable(value);
            }
        }
        if (reply.status < 200) {
            return null;
        }
        if (!headOnly) {
            reply.text = printable(new String(body(in, chunked, length), StandardCharsets.UTF_8));
        }
        return reply;
    }

    private static byte[] body(InputStream in, boolean chunked, long length) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (!chunked) {
            copy(in, body, length);
            return body.toByteArray();
        }
        int[] left = {MAX_HEAD};
        while (body.size() < MAX_BODY) {
            String size = line(in, left).split(";")[0].trim();
            if (!size.matches("[0-9a-fA-F]{1,8}")) {
                throw new Problem("The answer is damaged.");
            }
            long chunk = Long.parseLong(size, 16);
            if (chunk == 0) {
                break;
            }
            copy(in, body, chunk);
            line(in, left);
        }
        return body.toByteArray();
    }

    /** Copies up to the length, the end, or what is worth reading. */
    private static void copy(InputStream in, ByteArrayOutputStream body, long length) throws IOException {
        for (long i = 0; i < length && body.size() < MAX_BODY; i++) {
            int b = in.read();
            if (b < 0) {
                return;
            }
            body.write(b);
        }
    }

    private static String line(InputStream in, int[] left) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        for (int b = in.read(); b != '\n'; b = in.read()) {
            if (b < 0) {
                throw new EOFException("the server closed it");
            }
            if (left[0]-- == 0) {
                throw new Problem("The answer is too long.");
            }
            line.write(b);
        }
        return new String(line.toByteArray(), StandardCharsets.ISO_8859_1).trim();
    }

    /** The text comes from a stranger: one short line without anything that could change how it is displayed. */
    private static String printable(String text) {
        String clean = text.replaceAll("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}\\s]+", " ").trim();
        return clean.length() <= MAX_SHOWN ? clean : clean.substring(0, MAX_SHOWN) + "\u2026";
    }

    // ---- Connections

    private Socket connect(URI target) throws IOException {
        boolean secure = target.getScheme().equals("https");
        String host = target.getHost().replaceAll("[\\[\\]]", "");
        int port = target.getPort() > 0 ? target.getPort() : secure ? 443 : 80;
        Socket plain = host.endsWith(".onion") ? throughTor(host, port) : directly(host, port);
        if (!secure) {
            return plain;
        }
        plain.setSoTimeout(PROBE_MS);
        SSLSocket tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
            .createSocket(plain, host, port, true);
        track(tls);
        SSLParameters parameters = tls.getSSLParameters();
        // Without this, any valid certificate would do, whoever it belongs to.
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        tls.setSSLParameters(parameters);
        tls.startHandshake();
        return tls;
    }

    private Socket directly(String host, int port) throws IOException {
        IOException last = null;
        for (InetAddress address : InetAddress.getAllByName(host)) {
            Socket attempt = track(new Socket());
            try {
                attempt.connect(new InetSocketAddress(address, port), CONNECT_MS);
                return attempt;
            } catch (IOException e) {
                close(attempt);
                last = e;
            }
        }
        throw last == null ? new UnknownHostException(host) : last;
    }

    /** Hands the name itself to Tor (SOCKS 5, RFC 1928). It must never reach the ordinary DNS. */
    private Socket throughTor(String host, int port) throws IOException {
        for (int torPort : torPorts) {
            Socket tor = track(new Socket());
            try {
                tor.connect(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), torPort), CONNECT_MS);
            } catch (IOException e) {
                close(tor);
                if (stopped) {
                    throw e;
                }
                continue;
            }
            tor.setSoTimeout(TOR_CONNECT_MS);
            OutputStream out = tor.getOutputStream();
            DataInputStream in = new DataInputStream(tor.getInputStream());
            out.write(new byte[] {5, 1, 0});
            if (in.readUnsignedByte() != 5 || in.readUnsignedByte() != 0) {
                throw new Problem("The program on port " + torPort + " of this device is not Tor.");
            }
            byte[] name = host.getBytes(StandardCharsets.US_ASCII);
            ByteArrayOutputStream request = new ByteArrayOutputStream();
            request.write(new byte[] {5, 1, 0, 3, (byte) name.length}, 0, 5);
            request.write(name, 0, name.length);
            request.write(port >> 8);
            request.write(port);
            out.write(request.toByteArray());
            byte[] reply = new byte[4];
            in.readFully(reply);
            if (reply[1] != 0) {
                throw new Problem("Tor cannot reach this drop box. It may be switched off.");
            }
            int address = reply[3] == 1 ? 4 : reply[3] == 4 ? 16 : in.readUnsignedByte();
            in.readFully(new byte[address + 2]);
            return tor;
        }
        throw new Problem("This drop box is only reachable through Tor. Start Tor, Tor Browser or Orbot on this device,"
            + " then try again.");
    }

    private Socket track(Socket next) throws IOException {
        socket = next;
        if (stopped) {
            close(next);
            throw new Problem("You stopped it.");
        }
        return next;
    }

    private static void close(Socket old) {
        if (old != null) {
            try {
                old.close();
            } catch (IOException e) {
                // It is not used any more.
            }
        }
    }
}
