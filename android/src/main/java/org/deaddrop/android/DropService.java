package org.deaddrop.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import java.io.IOException;
import org.deaddrop.core.Runner;
import org.deaddrop.core.Settings;

/** Keeps the server running while the app is closed. */
public class DropService extends Service {
    private static final String CHANNEL = "status";
    private static final int NOTIFICATION = 1;
    private static final long UPDATE_MS = 2000;
    static final String STOP = "org.deaddrop.android.STOP";

    private final Handler handler = new Handler(Looper.getMainLooper());
    private PowerManager.WakeLock wakeLock;
    private String shown = "";

    static void start(Context context) {
        context.startForegroundService(new Intent(context, DropService.class));
    }

    static void stop(Context context) {
        context.stopService(new Intent(context, DropService.class));
    }

    @Override
    public void onCreate() {
        super.onCreate();
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL, getString(R.string.channel), NotificationManager.IMPORTANCE_LOW));
        // Without this the phone sleeps with the screen off and uploads stall. Held only while the server runs.
        wakeLock = getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DeadDrop:server");
        wakeLock.setReferenceCounted(false);
    }

    @android.annotation.SuppressLint("WakelockTimeout")
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        shown = statusText(this);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION, notification());
        }
        if (intent != null && STOP.equals(intent.getAction())) {
            stopSelf();
            return START_NOT_STICKY;
        }
        wakeLock.acquire();
        App.of(this).startServer();
        handler.removeCallbacksAndMessages(null);
        handler.postDelayed(this::update, UPDATE_MS);
        return START_STICKY;
    }

    private void update() {
        String now = statusText(this);
        if (!now.equals(shown)) {
            shown = now;
            getSystemService(NotificationManager.class).notify(NOTIFICATION, notification());
        }
        handler.postDelayed(this::update, UPDATE_MS);
    }

    static String statusText(Context context) {
        Runner runner = App.of(context).runner();
        if (runner.isListening()) {
            try {
                Settings s = App.of(context).settings();
                return context.getString(R.string.status_running, s.bindAddress, s.port);
            } catch (IOException e) {
                return context.getString(R.string.status_problem, e.getMessage());
            }
        }
        if (runner.isActive()) {
            return runner.problem().isEmpty() ? context.getString(R.string.status_starting)
                : context.getString(R.string.status_problem, runner.problem());
        }
        return context.getString(R.string.status_stopped);
    }

    private Notification notification() {
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
            PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, DropService.class).setAction(STOP),
            PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.app_name)).setContentText(shown).setContentIntent(open)
            .setOngoing(true).setOnlyAlertOnce(true)
            .addAction(new Notification.Action.Builder(null, getString(R.string.stop), stop).build()).build();
    }

    @Override
    public void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        PowerManager.WakeLock lock = wakeLock;
        App.of(this).stopServer(lock::release);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
