package org.deaddrop.android;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import java.io.IOException;
import org.deaddrop.core.StartMode;

/** Starts the server after a reboot or an app update, if the user asked for that. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            return;
        }
        try {
            if (App.of(context).settings().startMode == StartMode.BOOT) {
                DropService.start(context);
            }
        } catch (IOException | IllegalStateException e) {
            App.of(context).log("Could not start at boot: " + e.getMessage());
        }
    }
}
