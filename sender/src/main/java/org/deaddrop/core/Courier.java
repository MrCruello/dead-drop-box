package org.deaddrop.core;

import java.io.IOException;
import java.io.InputStream;
import java.util.Iterator;
import java.util.ServiceLoader;

/** Sends to a drop box. The offline copies of the apps contain no implementation, so they cannot send at all. */
public interface Courier {
    enum Status {
        ACCEPTED,
        /** Nothing was sent: the drop box wants a username and password, or others than those given. */
        LOGIN_NEEDED,
        NOT_ACCEPTED,
        /** Everything was sent, but no answer arrived that proves acceptance. */
        UNKNOWN
    }

    final class Answer {
        public final Status status;
        /** Complete sentences for the user. */
        public final String message;

        public Answer(Status status, String message) {
            this.status = status;
            this.message = message;
        }
    }

    final class Login {
        final String username;
        final char[] password;

        public Login(String username, char[] password) {
            this.username = username;
            this.password = password;
        }

        public String text() {
            return username + ":" + new String(password);
        }
    }

    interface Source {
        InputStream open() throws IOException;
    }

    interface Progress {
        void sent(long done, long total);
    }

    /** @param login or null */
    Answer sendFile(String address, Source file, long size, Login login, Progress progress);

    /** Sends the public part only. @param login or null */
    Answer sendPublicKey(String address, SigningKey key, Login login);

    /** Ends the running delivery. May be called from any thread. */
    void stop();

    /** @return a courier for one delivery at a time, or null in the offline copies */
    static Courier find() {
        Iterator<Courier> found = ServiceLoader.load(Courier.class, Courier.class.getClassLoader()).iterator();
        return found.hasNext() ? found.next() : null;
    }
}
