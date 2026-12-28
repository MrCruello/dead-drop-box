package org.deaddrop.android.sender;

import android.os.Handler;
import android.os.Looper;
import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.deaddrop.core.Courier;

/** The running delivery. It outlives the screen, which Android recreates on rotation, so that no answer gets lost. */
final class Outbox {
    interface Job {
        Courier.Answer run(Courier courier, Courier.Login login, Courier.Progress progress) throws IOException;
    }

    /** Null in the offline copy. */
    static final Courier COURIER = Courier.find();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();

    // All of these belong to the main thread.
    static String address;
    static boolean running;
    /** -1 before the first piece is sent. */
    static int percent;
    /** Not yet shown, or null. */
    static Courier.Answer answer;
    static Job job;
    private static Runnable listener;

    private Outbox() {
    }

    static void listen(Runnable next) {
        listener = next;
        changed();
    }

    /** @param old ignored when another screen listens by now */
    static void leave(Runnable old) {
        if (listener == old) {
            listener = null;
        }
    }

    static void send(String to, Job next, Courier.Login login) {
        if (running) {
            return;
        }
        address = to;
        job = next;
        running = true;
        percent = -1;
        answer = null;
        changed();
        int[] shown = {-1};
        WORKER.execute(() -> {
            Courier.Answer result;
            try {
                result = next.run(COURIER, login, (done, total) -> {
                    int now = (int) (done * 100 / total);
                    if (now != shown[0]) {
                        shown[0] = now;
                        MAIN.post(() -> {
                            percent = now;
                            changed();
                        });
                    }
                });
            } catch (IOException | RuntimeException e) {
                result = new Courier.Answer(Courier.Status.NOT_ACCEPTED, "Not sent. " + e.getMessage());
            }
            Courier.Answer finished = result;
            MAIN.post(() -> {
                running = false;
                answer = finished;
                changed();
            });
        });
    }

    private static void changed() {
        if (listener != null) {
            listener.run();
        }
    }
}
