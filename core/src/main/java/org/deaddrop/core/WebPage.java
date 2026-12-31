package org.deaddrop.core;

import java.util.List;
import java.util.Locale;

/** Renders the public page. No scripts, no external resources. */
final class WebPage {
    private static final String STYLE = ":root{color-scheme:light dark;--line:#8886;--soft:#8881}"
        + "body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:0 auto;padding:1.5rem 1rem}"
        + "h1{margin:0 0 .5rem}h2{margin:2rem 0 .5rem;font-size:1.25rem}h3{margin:0;font-size:1.05rem}"
        + "section.key,form{border:1px solid var(--line);border-radius:.6rem;padding:1rem;margin:.8rem 0}"
        + "code,pre{font-family:ui-monospace,monospace;font-size:.85rem}"
        + "code.fp{display:block;overflow-wrap:anywhere;background:var(--soft);padding:.5rem;border-radius:.4rem}"
        + "pre{overflow:auto;max-height:18rem;background:var(--soft);padding:.6rem;border-radius:.4rem}"
        + "input[type=file]{display:block;width:100%;margin:.6rem 0}"
        + "button{font:inherit;padding:.6rem 1.2rem;border-radius:.4rem;border:1px solid var(--line);cursor:pointer}"
        + "p{margin:.5rem 0}";

    private static final String SIGNED_ONLY = "<p><strong>This drop box accepts only signed files from approved senders."
        + "</strong> Sign your file while you encrypt it. If you are new here, create a signing key first, and ";
    private static final String GIVE_KEY = "give its public key to the owner, never the private key.</p>";
    private static final String SUBMIT_KEY = "<a href=\"#key\">submit its public key</a>, never the private key.</p>";

    private WebPage() {
    }

    static String home(Settings settings, List<DropKey> keys, List<SenderApps.App> apps) {
        String base = settings.pathPrefix;
        String url = settings.publicUrl.isEmpty() ? "http://ADDRESS" + base + "/"
            : settings.publicUrl.replaceAll("/+$", "") + "/";
        StringBuilder html = new StringBuilder(256 * 1024);
        html.append("<h1>").append(escape(settings.title)).append("</h1>")
            .append("<p>Encrypt your file to <strong>one</strong> of the public keys below, then upload the encrypted")
            .append(" file. Anything else is rejected and erased.</p>")
            .append(!settings.requireSignature ? "" : SIGNED_ONLY + (settings.acceptKeys ? SUBMIT_KEY : GIVE_KEY))
            .append("<h2>1. Choose a public key</h2><p>Use the first key your OpenPGP software supports. Check the")
            .append(" fingerprint with the owner through another channel.</p>");
        for (DropKey key : keys) {
            html.append("<section class=key><h3>").append(key.kind.id).append(". ").append(escape(key.kind.title))
                .append("</h3><p>").append(escape(key.kind.algorithms)).append("</p><code class=fp>")
                .append(key.fingerprint).append("</code><p><a href=\"").append(base).append("/keys/")
                .append(key.kind.id).append(".asc\">Download key ").append(key.kind.id)
                .append("</a></p><details><summary>Show key text</summary><pre>")
                .append(escape(key.armoredPublicKey)).append("</pre></details></section>");
        }
        html.append("<p><a href=\"").append(base).append("/keys/all.asc\">Download all keys in one file</a> (GnuPG cannot read this file")
            .append(settings.offerP521 ? "; use key 4)</p>" : ")</p>");
        apps(html, base, apps);
        html.append("<h2>").append(apps.isEmpty() ? 2 : 3).append(". Upload the encrypted file</h2><form method=post enctype=\"multipart/form-data\" action=\"")
            .append(base).append("/upload\"><label for=f>Encrypted file (.pgp, .gpg or .asc), at most ")
            .append(settings.maxUploadMb).append(" MB</label><input id=f type=file name=file required>")
            .append("<button>Upload</button></form><p>Or from a command line:</p><pre>curl -T file.pgp ")
            .append(escape(url)).append("upload/</pre>");
        if (settings.acceptKeys) {
            html.append("<h2 id=key>Submit your public key</h2><p>For senders who sign their files. Submit the public key")
                .append(" as it is, without encrypting it, and never your private key. The owner compares its fingerprint")
                .append(" with you before approving it.</p><form method=post enctype=\"multipart/form-data\" action=\"")
                .append(base).append("/key\"><label for=k>Your OpenPGP public key (.asc, .gpg, .pgp or .key), at most ")
                .append(ApprovedSenders.MAX_KEY_BYTES >> 20)
                .append(" MB</label><input id=k type=file name=file required><button>Submit public key</button></form>")
                .append("<p>Or from a command line:</p><pre>curl -T key.asc ").append(escape(url)).append("key/</pre>");
        }
        return page(settings.title, html.toString());
    }

    private static void apps(StringBuilder html, String base, List<SenderApps.App> apps) {
        if (apps.isEmpty()) {
            return;
        }
        html.append("<h2>2. Encrypt your file</h2><p>Use your own OpenPGP software, or one of these programs. They")
            .append(" work offline, can sign your file, and can send it here if the keys above contain this address.</p><section class=key>");
        for (SenderApps.App app : apps) {
            html.append("<p><a href=\"").append(base).append("/apps/").append(app.name).append("\">")
                .append(app.name).append("</a> (").append(size(app.size)).append(")<br>").append(escape(app.title()))
                .append("</p><details><summary>SHA-256</summary><code class=fp>").append(app.sha256)
                .append("</code></details>");
        }
        html.append("</section><p>To be sure that nobody changed a program on its way to you, compare its SHA-256 with")
            .append(" SHA256SUMS on the <a href=\"").append(SenderApps.RELEASES)
            .append("\">project's release page</a>, or get it there. That page also has copies that cannot use the network at all.</p>");
    }

    private static String size(long bytes) {
        return String.format(Locale.ROOT, "%.1f MB", bytes / 1e6);
    }

    static String message(Settings settings, String heading, String text) {
        return page(heading, "<h1>" + escape(heading) + "</h1><p>" + escape(text) + "</p><p><a href=\""
            + settings.pathPrefix + "/\">Back</a></p>");
    }

    private static String page(String title, String body) {
        return "<!DOCTYPE html><html lang=en><head><meta charset=utf-8>"
            + "<meta name=viewport content=\"width=device-width,initial-scale=1\"><title>" + escape(title)
            + "</title><style>" + STYLE + "</style></head><body>" + body + "</body></html>";
    }

    static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
            .replace("'", "&#39;");
    }
}
