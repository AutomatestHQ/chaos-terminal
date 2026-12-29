package io.shafthq.chaosterm.android;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Restores background ChaosTerminal watch connectivity after device reboot
 * ({@link Intent#ACTION_BOOT_COMPLETED}) or in-place APK update
 * ({@link Intent#ACTION_MY_PACKAGE_REPLACED}) when the user is already paired and
 * auto-watch notifications are enabled. Fails closed on Android 14/15 FGS restrictions.
 */
public final class TerminalBootAndUpdateReceiver extends BroadcastReceiver {

    static boolean isSupportedAction(String action) {
        return Intent.ACTION_BOOT_COMPLETED.equals(action)
                || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        String action = intent.getAction();
        if (!isSupportedAction(action)) {
            return;
        }
        final PendingResult pendingResult = goAsync();
        final java.util.concurrent.atomic.AtomicBoolean finished =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        final Runnable finishOnce =
                () -> {
                    if (finished.compareAndSet(false, true) && pendingResult != null) {
                        pendingResult.finish();
                    }
                };
        boolean dispatchedAsync = false;
        try {
            TerminalWatchController.getInstance(context)
                    .onBootOrPackageReplaced(action, finishOnce);
            dispatchedAsync = true;
        } catch (RuntimeException ex) {
            DiagnosticRetrospectiveStore.recordEvent(
                    context,
                    "boot_receiver",
                    "Boot/update restore failed: " + ex.getClass().getSimpleName());
        } finally {
            if (!dispatchedAsync) {
                finishOnce.run();
            }
        }
    }
}
