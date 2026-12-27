package org.deaddrop.core;

/** The uploaded data is not something this drop box accepts. The detail is for local logs, never for senders. */
public class RejectedException extends Exception {
    private static final long serialVersionUID = 1L;

    public RejectedException(String detail) {
        super(detail);
    }

    public RejectedException(String detail, Throwable cause) {
        super(detail, cause);
    }
}
