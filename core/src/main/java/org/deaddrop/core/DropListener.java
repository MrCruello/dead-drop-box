package org.deaddrop.core;

/** Receives short, human readable events for the application's activity list. Called from server threads. */
public interface DropListener {
    void onEvent(String message);
}
