package org.deaddrop.core;

/** The file is encrypted to a key that this drop box has, but does not accept files for. */
final class UnusedKeyException extends RejectedException {
    private static final long serialVersionUID = 1L;

    /** Unlike the detail, this may be shown to the sender: the key was public. */
    final String answer;

    /** @param others the numbers of the keys to use instead */
    UnusedKeyException(String id, String others) {
        super("encrypted to key " + id + ", which is no longer accepted. The sender needs key " + others);
        answer = "The file is encrypted to key " + id + ", which this drop box no longer accepts. It was erased. Get the"
            + " current public key from the drop box page and encrypt the file again, with key " + others + ".";
    }
}
